package main

// R21: read-only admission of a private evidence image. Reuse shipping
// decoders, never call openSecurityHistory/configurePersistence (which recover
// or initialize). No live restore, delivery, migration or deletion.
import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const evidenceAdmissionSchema = "waf-evidence-admission-v1"

var errEvidenceAdmission = errors.New("evidence admission refused")

type evidenceAdmission struct {
	Schema                string            `json:"schema"`
	HistoryRows           int               `json:"history_rows"`
	HistorySegments       int               `json:"history_segments"`
	GovernanceRevisions   int               `json:"governance_revisions"`
	ReceiptRecords        int               `json:"receipt_records"`
	SourcePrefixMatches   int               `json:"source_prefix_matches"`
	AuditRows             int               `json:"audit_rows"`
	AuditSegments         int               `json:"audit_segments"`
	RegistryReferences    int               `json:"registry_references"`
	ExactReferences       int               `json:"exact_references"`
	UnindexedRows         int               `json:"unindexed_rows"`
	HistoricalUnknownTime int               `json:"historical_unknown_time"`
	ExternalReceipt       string            `json:"external_receipt"`
	Activation            string            `json:"activation"`
	Delivery              *deliveryEvidence `json:"delivery,omitempty"`
}

// Exact inventory, including metadata names outside the archive namespace.
func evidenceExactNames(dir string, names map[string]bool) error {
	entries, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	if len(entries) != len(names) {
		return errEvidenceAdmission
	}
	for _, p := range entries {
		if !names[p.Name()] {
			return errEvidenceAdmission
		}
	}
	return nil
}

// An export's source was the complete segment at its export instant. Later
// appends can extend that file, so require an exact complete-batch prefix,
// not equality to the current final file digest. No quadratic prefix rehash.
func evidenceReceiptSources(h *securityHistory, g *retentionGovernance, s receiptSnapshot) error {
	heads := map[string]bool{}
	for _, r := range g.view.Revisions {
		heads[r.Digest] = true
	}
	wanted := map[int]map[string]int{}
	for _, p := range s.Records {
		if !heads[p.Head] || p.Segment < 0 || p.Segment > len(h.archives) {
			return errEvidenceAdmission
		}
		if wanted[p.Segment] == nil {
			wanted[p.Segment] = map[string]int{}
		}
		if p.Rows > wanted[p.Segment][p.Source] {
			wanted[p.Segment][p.Source] = p.Rows
		}
	}
	for index, digests := range wanted {
		expected := h.observed
		if index < len(h.archives) {
			expected = h.archives[index].data
		}
		path := filepath.Join(filepath.Dir(h.path), historySegmentName(index))
		if err := evidencePrefixScan(path, expected, digests); err != nil {
			return err
		}
	}
	return nil
}
func evidencePrefixScan(path string, expected os.FileInfo, wanted map[string]int) error {
	f, e := openAuditHistorySegment(path)
	if e != nil {
		return e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !validSecurityHistoryFile(st) || !sameAuditHistoryObservation(st, expected) || st.Size() > securityHistoryBytes {
		return errEvidenceAdmission
	}
	r := bufio.NewReaderSize(io.NewSectionReader(f, 0, st.Size()), securityHistoryLine+1)
	sum := sha256.New()
	rows := 0
	for {
		line, e := r.ReadSlice('\n')
		if e == io.EOF && len(line) == 0 {
			break
		}
		if e != nil || len(line) >= securityHistoryLine {
			return errEvidenceAdmission
		}
		var batch securityHistoryBatch
		if json.Unmarshal(line, &batch) != nil || !validSecurityHistoryBatch(batch) {
			return errEvidenceAdmission
		}
		rows += len(batch.Events)
		if rows > securityHistoryRows {
			return errEvidenceAdmission
		}
		sum.Write(line)
		if n, ok := wanted[hex.EncodeToString(sum.Sum(nil))]; ok {
			if n > rows {
				return errEvidenceAdmission
			}
			delete(wanted, hex.EncodeToString(sum.Sum(nil)))
		}
	}
	after, e := f.Stat()
	named, n := os.Lstat(path)
	if e != nil || n != nil || !sameAuditHistoryObservation(st, after) || !sameAuditHistoryObservation(st, named) || len(wanted) != 0 {
		return errEvidenceAdmission
	}
	return nil
}

func verifyEvidenceDirectory(root string) (evidenceAdmission, error) {
	return verifyEvidenceProfile(root, false)
}
func verifyEvidenceProfile(root string, delivery bool) (evidenceAdmission, error) {
	return verifyEvidenceProfileRetention(root, delivery, nil, false)
}
func verifyEvidenceProfileRetention(root string, delivery bool, plan *retentionRehearsalPlan, reclaim bool) (evidenceAdmission, error) {
	return verifyEvidenceProfileScope(root, delivery, plan, reclaim, false)
}

// The full managed package image contains other independent state stores.
// Only this package compatibility caller may scope the top-level inventory;
// evidence-only backup and retention profiles keep exact whole-root checks.
func verifyPackageEvidenceLinks(root string) error {
	_, err := verifyEvidenceProfileScope(root, false, nil, false, true)
	return err
}

func evidencePackageRootNames(root string, names map[string]bool) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if name != "security-event-history" && !strings.HasPrefix(name, "admin-audit.jsonl") {
			continue
		}
		if !names[name] {
			return errEvidenceAdmission
		}
		seen[name] = true
	}
	if len(seen) != len(names) {
		return errEvidenceAdmission
	}
	return nil
}

func verifyEvidenceProfileScope(root string, delivery bool, plan *retentionRehearsalPlan, reclaim, packageScope bool) (evidenceAdmission, error) {
	checkTop := evidenceExactNames
	if packageScope {
		if delivery || plan != nil || reclaim {
			return evidenceAdmission{}, errEvidenceAdmission
		}
		checkTop = evidencePackageRootNames
	}
	fail := func() (evidenceAdmission, error) { return evidenceAdmission{}, errEvidenceAdmission }
	if !filepath.IsAbs(root) {
		return fail()
	}
	dir := filepath.Join(root, "security-event-history")
	ds, e := os.Lstat(dir)
	if e != nil || !ds.IsDir() || ds.Mode().Perm() != 0700 || !securityHistoryOwned(ds) {
		return fail()
	}
	// Same lock order as the live receipt/audit transaction. Read-only descriptors.
	hl, e := lockExistingEvidence(filepath.Join(dir, "history.lock"))
	if e != nil {
		return fail()
	}
	defer hl.Close()
	base := filepath.Join(root, "admin-audit.jsonl")
	al, e := lockExistingEvidence(base + ".lock")
	if e != nil {
		return fail()
	}
	defer al.Close()
	var il, ol *os.File
	if delivery {
		if !evidencePrivateDir(filepath.Join(root, "active-incidents")) || !evidencePrivateDir(filepath.Join(root, "notification-outbox")) {
			return fail()
		}
		il, e = lockExistingEvidence(filepath.Join(root, "active-incidents", "incident.lock"))
		if e != nil {
			return fail()
		}
		defer il.Close()
		ol, e = lockExistingEvidence(filepath.Join(root, "notification-outbox", "outbox.lock"))
		if e != nil {
			return fail()
		}
		defer ol.Close()
	}
	h := &securityHistory{path: filepath.Join(dir, historySegmentName(0)), lock: hl, archiveFirst: -1}
	marker, e := h.clockMarker()
	if e != nil || marker == "" || !h.governanceBound {
		return fail()
	}
	active, first, ok := historyParseMarker(marker)
	if !ok {
		return fail()
	}
	h.archiveFirst = first
	if historyArchiveInventory(dir, active, first, false) != nil || h.loadArchives(active) != nil {
		return fail()
	}
	names := map[string]bool{"history.lock": true, historyClockFile: true, "retention-governance.v1": true, "retention-governance.journal": true, "retention-governance.head": true, "retention-governance.custody": true}
	for i := 0; i <= active; i++ {
		names[historySegmentName(i)] = true
		if i < active {
			names[historySealName(i)] = true
			if first >= 0 && i >= first {
				names[historyTransitionName(i)] = true
			}
		}
	}
	h.path = filepath.Join(dir, historySegmentName(active))
	f, e := openAuditHistorySegment(h.path)
	if e != nil {
		return fail()
	}
	defer f.Close()
	st, e := h.loadHistoryRows(f, h.path)
	if e != nil {
		return fail()
	}
	// Active file has no authenticated seal; check observation and valid rows only.
	h.file = f
	h.observed = st
	h.bytes = st.Size()
	high, _, e := readHistoryClock(filepath.Join(dir, historyClockFile))
	if e != nil || high.After(time.Now().UTC()) {
		return fail()
	}
	g := &retentionGovernance{dir: dir}
	c, _, e := g.readCustody()
	if e != nil || c.Pending != "" || g.load(false) != nil || c.Head != g.view.Head {
		return fail()
	}
	s := emptyReceipts()
	if h.receiptBound {
		if !h.receiptCustodyBound {
			return fail()
		}
		var raw []byte
		s, _, raw, e = readReceipts(h.receiptPath(receiptFile))
		if e != nil || len(raw) == 0 {
			return fail()
		}
		rc, _, e := h.readReceiptCustody()
		if e != nil || rc.Pending != "" || rc.Head != s.Digest || h.verifyReceiptArchives(s, false) != nil {
			return fail()
		}
		names[receiptFile] = true
		names[receiptCustodyFile] = true
		for i := range s.Archives {
			names[receiptArchiveName(i)] = true
		}
	}
	if packageScope && !h.receiptBound {
		return fail()
	}
	if evidenceReceiptSources(h, g, s) != nil {
		return fail()
	}
	// No unbound, pending, unknown or temporary files may enter a restore stage.
	if evidenceExactNames(dir, names) != nil || h.checkArchiveCustody() != nil {
		return fail()
	}
	raw, e := auditLockRaw(al, base)
	if e != nil || len(raw) == 0 {
		return fail()
	}
	cat, e := decodeAuditCatalog(raw)
	if e != nil || cat.Pending != "" || auditCatalogNames(base, cat) != nil {
		return fail()
	}
	top := map[string]bool{"security-event-history": true, "admin-audit.jsonl.lock": true}
	for _, p := range cat.paths(base) {
		top[filepath.Base(p)] = true
	}
	if delivery {
		top["active-incidents"] = true
		top["notification-outbox"] = true
	}
	if checkTop(root, top) != nil {
		return fail()
	}
	result := evidenceAdmission{Schema: evidenceAdmissionSchema, HistoryRows: len(h.rows), HistorySegments: active + 1, GovernanceRevisions: len(g.view.Revisions), ReceiptRecords: len(s.Records), SourcePrefixMatches: len(s.Records), AuditSegments: len(cat.paths(base)), ExternalReceipt: "not_verified", Activation: "not_approved"}
	// Reuse canonical audit/receipt identity. Missing/conflicting indexed evidence
	// is not admitted. Unindexed historical preparations remain diagnostic only.
	type ref struct {
		digest  string
		matches int
	}
	refs := map[string]*ref{}
	for _, p := range s.Records {
		refs[p.Preparation.EventID] = &ref{digest: p.PreparationSHA}
		if p.Local != nil {
			refs[p.Local.EventID] = &ref{digest: receiptAuditSHA(*p.Local)}
		}
		if p.ExternalSignature != nil {
			e := p.ExternalSignature.Audit
			refs[e.EventID] = &ref{digest: receiptAuditSHA(e)}
		}
	}
	result.RegistryReferences = len(refs)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	observed := map[string]os.FileInfo{}
	preservationAudit := false
	for _, p := range cat.paths(base) {
		st, _, e := auditSegmentRead(ctx, p, cat.seal(base, p), true, func(line []byte) error {
			var row auditEntry
			if json.Unmarshal(line, &row) != nil || row.Time == "" || row.Action == "" || (row.EventID != "" && !validDeliveryEventID(row.EventID)) {
				return errEvidenceAdmission
			}
			if row.EventID != "" {
				canonical, _ := json.Marshal(row)
				if !bytes.Equal(canonical, line) {
					return errEvidenceAdmission
				}
			}
			result.AuditRows++
			if strings.HasPrefix(row.Action, "retention_preservation.") {
				preservationAudit = true
			}
			if auditSearchTime(row.CreatedAt) == nil {
				result.HistoricalUnknownTime++
			}
			if r := refs[row.EventID]; r != nil {
				canonical, _ := json.Marshal(row)
				if !bytes.Equal(canonical, line) || receiptAuditSHA(row) != r.digest || r.matches != 0 {
					return errEvidenceAdmission
				}
				r.matches++
				result.ExactReferences++
			} else if (row.Action == "retention_preservation.export_prepared" || row.Action == "retention_preservation.local_receipt_reported" || row.Action == externalPreservationAction) && validReceiptAudit(row, row.Action, row.Detail) {
				result.UnindexedRows++
			}
			return nil
		})
		if e != nil || !auditSegmentSizeOK(base, p, st) {
			return fail()
		}
		observed[p] = st
	}
	if result.ExactReferences != result.RegistryReferences {
		return fail()
	}
	for p, old := range observed {
		st, e := checkedAuditFile(p)
		if e != nil || !sameAuditHistoryObservation(st, old) {
			return fail()
		}
	}
	last, e := auditLockRaw(al, base)
	if e != nil || !bytes.Equal(raw, last) || checkTop(root, top) != nil || evidenceExactNames(dir, names) != nil || h.checkArchiveCustody() != nil {
		return fail()
	}
	if delivery {
		v, e := verifyDeliveryEvidence(root, il, ol, time.Now().UTC())
		if e != nil {
			return fail()
		}
		result.Schema = "waf-evidence-admission-v2"
		result.Delivery = &v
	}
	if plan != nil {
		if !delivery || result.Delivery == nil {
			return fail()
		}
		p, err := retentionRehearsal(h, g.view, result, preservationAudit, high, time.Now().UTC(), reclaim)
		if err != nil {
			return fail()
		}
		*plan = p
	}
	return result, nil
}
