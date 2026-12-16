package main

// R12: bind governance initialization to the existing history lock; a separate
// bounded checkpoint pins the committed head and at most one authorized intent.
import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
)

const retentionBoundMarker = "governance-v1\n"
const retentionCustodyLimit = 320

type retentionCustody struct {
	Head    string `json:"head"`
	Pending string `json:"pending,omitempty"`
	Digest  string `json:"digest"`
}

func custodyBytes(c retentionCustody) []byte {
	c.Digest = ""
	raw, _ := json.Marshal(c)
	sum := sha256.Sum256(raw)
	c.Digest = hex.EncodeToString(sum[:])
	raw, _ = json.Marshal(c)
	return append(raw, '\n')
}
func (g *retentionGovernance) readCustody() (retentionCustody, os.FileInfo, error) {
	var c retentionCustody
	raw, st, e := retentionRead(g.path("custody"), retentionCustodyLimit)
	if e != nil {
		return c, nil, e
	}
	if json.Unmarshal(raw, &c) != nil || !scopeDigest(c.Head) || (c.Pending != "" && (!scopeDigest(c.Pending) || c.Pending == c.Head)) || !bytes.Equal(raw, custodyBytes(c)) {
		return c, nil, errSecurityHistory
	}
	return c, st, nil
}

// Same private metadata staging discipline as the existing head checkpoint.
// Only the temporary file created here is removed; no journal evidence is removed.
func (g *retentionGovernance) replaceMetadata(path string, old, raw []byte, expected os.FileInfo) error {
	t, e := os.CreateTemp(g.dir, ".retention-meta-")
	if e != nil {
		return e
	}
	name := t.Name()
	defer os.Remove(name)
	n, e := t.Write(raw)
	if e == nil && n != len(raw) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = t.Sync()
	}
	ce := t.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	before, st, e := retentionRead(path, retentionCustodyLimit)
	if e != nil || !bytes.Equal(before, old) || !sameAuditHistoryObservation(st, expected) {
		return errSecurityHistory
	}
	staged, stageInfo, e := retentionRead(name, retentionCustodyLimit)
	if e != nil || !bytes.Equal(staged, raw) {
		return errSecurityHistory
	}
	if e = os.Rename(name, path); e != nil {
		return e
	}
	if e = syncDeliveryDir(g.dir); e != nil {
		return e
	}
	after, as, e := retentionRead(path, retentionCustodyLimit)
	if e != nil || !bytes.Equal(after, raw) || !os.SameFile(stageInfo, as) {
		return errSecurityHistory
	}
	return nil
}
func (g *retentionGovernance) publishHead(old, new string) error {
	return g.replaceMetadata(g.path("head"), []byte(old+"\n"), []byte(new+"\n"), g.head)
}
func (g *retentionGovernance) writeCustody(next retentionCustody) error {
	if e := g.replaceMetadata(g.path("custody"), custodyBytes(g.custody), custodyBytes(next), g.custodyInfo); e != nil {
		return e
	}
	c, st, e := g.readCustody()
	if e != nil || c.Head != next.Head || c.Pending != next.Pending {
		return errSecurityHistory
	}
	g.custody, g.custodyInfo = c, st
	return nil
}
func (g *retentionGovernance) checkCustody() error {
	c, st, e := g.readCustody()
	if e != nil || c != g.custody || !sameAuditHistoryObservation(st, g.custodyInfo) || c.Pending != "" || c.Head != g.view.Head {
		return errSecurityHistory
	}
	return nil
}
func (h *securityHistory) writeHistoryMarker(base string, bound bool) error {
	raw := base
	if bound {
		raw += retentionBoundMarker
		if h.receiptBound {
			raw += receiptMarker
			if h.receiptCustodyBound {
				raw += receiptCustodyMarker
			}
		}
	}
	if !h.ownsLock() {
		return errSecurityHistory
	}
	n, e := h.lock.WriteAt([]byte(raw), 0)
	if e != nil || n != len(raw) || h.lock.Sync() != nil || !h.ownsLock() {
		return errSecurityHistory
	}
	return nil
}
func (h *securityHistory) openRetentionCustody(dir string) (*retentionGovernance, error) {
	g := &retentionGovernance{dir: dir}
	c, st, e := g.readCustody()
	if os.IsNotExist(e) {
		if h.governanceBound {
			return nil, errSecurityHistory
		}
		// Only pristine legacy or fully committed R11 is eligible for migration.
		g, e = openRetentionGovernance(dir)
		if e != nil {
			return nil, e
		}
		if e = retentionCreate(g.path("custody"), custodyBytes(retentionCustody{Head: g.view.Head})); e != nil {
			return nil, e
		}
		c, st, e = g.readCustody()
	}
	if e != nil {
		return nil, errSecurityHistory
	}
	g.custody, g.custodyInfo = c, st
	if e = g.loadJournal(false, true); e != nil {
		return nil, e
	}
	head, hs, e := retentionRead(g.path("head"), 65)
	if e != nil || !sameAuditHistoryObservation(hs, g.head) {
		return nil, errSecurityHistory
	}
	if c.Pending == "" {
		if g.view.Head != c.Head || string(head) != c.Head+"\n" {
			return nil, errSecurityHistory
		}
	} else {
		// A valid but unproven tail or an intent-only state is never adopted.
		// Exactly one canonical revision must extend the committed head, matching
		// the durable authorized intent. A published head is not republished.
		if !h.governanceBound || len(g.view.Revisions) == 0 || g.view.Head != c.Pending {
			return nil, errSecurityHistory
		}
		r := g.view.Revisions[len(g.view.Revisions)-1]
		if r.Change.ExpectedHead != c.Head || r.Digest != c.Pending {
			return nil, errSecurityHistory
		}
		if !syncHistoryTransitionFile(g.path("journal"), g.journal) {
			return nil, errSecurityHistory
		}
		if string(head) == c.Head+"\n" {
			if e = g.publishHead(c.Head, c.Pending); e != nil {
				return nil, e
			}
		} else if string(head) != c.Pending+"\n" {
			return nil, errSecurityHistory
		}
		if e = g.load(false); e != nil || g.view.Head != c.Pending || !syncHistoryTransitionFile(g.path("head"), g.head) || syncDeliveryDir(g.dir) != nil {
			return nil, errSecurityHistory
		}
		if e = g.writeCustody(retentionCustody{Head: c.Pending}); e != nil {
			return nil, e
		}
		g.recovered = true
	}
	if g.checkCustody() != nil {
		return nil, errSecurityHistory
	}
	if !h.governanceBound {
		base, e := h.clockMarker()
		if e != nil || base != h.expectedArchiveMarker() {
			return nil, errSecurityHistory
		}
		if e = h.writeHistoryMarker(base, true); e != nil {
			return nil, e
		}
		h.governanceBound = true
		if _, e = h.clockMarker(); e != nil {
			return nil, e
		}
	}
	return g, nil
}
