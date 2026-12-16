package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"path"
	"strings"
	"sync/atomic"
	"time"
)

// E11.2: ENFORCE boundary. An optional local startup contract binds
// one or more dedicated sites to the existing gate. For enabled sites: all
// body-bearing requests; no method/path/content-type bypass on that site.
// Memory spool only; the one slot is shared across runtime reloads and held
// until the protected handler returns. No disk spool or retry for forwarding;
// detected infections may use the separate E11.3 quarantine custody policy.
const (
	uploadMaxParts      = 16
	uploadMaxEntries    = 32
	uploadMaxDepth      = 2
	uploadMaxRatio      = 20
	uploadExpandedLimit = 8 << 20
	uploadGateTimeout   = 30 * time.Second
)

type uploadScanGate struct {
	site       string
	drain      *uploadRequestDrain // stable per-site admission across runtime generations
	limits     *uploadSitePolicy   // immutable reviewed runtime override
	scanner    *scannerAdapter
	slot       chan struct{}
	failure    *uploadPolicyState         // nil retains E11.2 strict contract
	boundSites []string                   // root only; immutable startup order
	children   map[string]*uploadScanGate // root only; exact distinct site identities
}

func newUploadScanGate(site string, scanner *scannerAdapter) (*uploadScanGate, error) {
	if site == "" || !scanner.configured() {
		return nil, errors.New("invalid upload gate binding")
	}
	return &uploadScanGate{site: site, drain: &uploadRequestDrain{}, scanner: scanner, slot: make(chan struct{}, 1)}, nil
}
func (g *uploadScanGate) forSite(site string) *uploadScanGate {
	if g == nil {
		return nil
	}
	if g.site == site {
		return g
	}
	return g.children[site]
}
func (g *uploadScanGate) matches(site string) bool { return g.forSite(site) != nil }
func (g *uploadScanGate) siteNames() []string {
	if g == nil {
		return nil
	}
	if len(g.boundSites) == 0 {
		return []string{g.site}
	}
	return append([]string(nil), g.boundSites...)
}

type uploadReceiptKey struct{}
type uploadReceipt struct {
	gate                           *uploadScanGate
	body                           []byte
	digest                         [32]byte
	method, uri, host, contentType string
	deadline                       time.Time
	outcome                        string
	used                           atomic.Bool // single-use, never exported or reused
}

type uploadBudget struct {
	entries  int
	expanded int64
}

func uploadReject(w http.ResponseWriter, status int) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "protected upload not admitted", status)
}
func uploadHeadersOK(r *http.Request) bool {
	if r.URL == nil || r.Method == http.MethodConnect || len(r.Header.Values("Upgrade")) != 0 || len(r.Trailer) != 0 || len(r.Header.Values("Trailer")) != 0 || len(r.Header.Values("Content-Transfer-Encoding")) != 0 {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		for _, token := range strings.Split(v, ",") {
			switch strings.ToLower(strings.TrimSpace(token)) {
			case "close", "keep-alive":
			default:
				return false
			}
		}
	}
	enc := r.Header.Values("Content-Encoding")
	if len(enc) > 1 || (len(enc) == 1 && !strings.EqualFold(enc[0], "identity")) {
		return false
	}
	return len(r.Header.Values("Content-Type")) <= 1 && (len(r.TransferEncoding) == 0 || (len(r.TransferEncoding) == 1 && r.TransferEncoding[0] == "chunked"))
}

type uploadContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r uploadContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func uploadRead(ctx context.Context, body io.Reader, limit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(uploadContextReader{ctx, body}, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("upload limit")
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}
func uploadSetBody(r *http.Request, data []byte) {
	if len(data) == 0 {
		r.Body = http.NoBody
	} else {
		r.Body = io.NopCloser(bytes.NewReader(data))
	}
	r.ContentLength = int64(len(data))
	r.TransferEncoding = nil
	r.GetBody = nil
	r.Header.Del("Content-Length")
	r.Header.Del("Transfer-Encoding")
}

// Capture before shared body-prefix, AI, Coraza and policy middleware. The
// existing listener ReadTimeout bounds blocked socket reads; context checks
// bound cooperative work, not an arbitrary noncooperative Reader/engine.
func (g *uploadScanGate) capture(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !uploadHeadersOK(r) {
			g.reject(w, http.StatusUnsupportedMediaType)
			return
		}
		if r.Body != nil {
			defer r.Body.Close()
		}
		budget, cancel := context.WithTimeout(r.Context(), g.entityTimeout())
		defer cancel()
		deadline, _ := budget.Deadline()
		var data []byte
		if r.Body != nil && r.Body != http.NoBody {
			select {
			case g.slot <- struct{}{}:
				defer func() { <-g.slot }()
			default:
				g.reject(w, http.StatusServiceUnavailable)
				return
			}
			if r.ContentLength > int64(g.maxEntityBytes()) {
				g.reject(w, http.StatusRequestEntityTooLarge)
				return
			}
			var err error
			data, err = uploadRead(budget, r.Body, int64(g.maxEntityBytes()))
			if err != nil || (r.ContentLength >= 0 && r.ContentLength != int64(len(data))) || len(r.Trailer) != 0 {
				g.reject(w, http.StatusBadRequest)
				return
			}
		} else if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			g.reject(w, http.StatusBadRequest)
			return
		}
		digest := sha256.Sum256(data)
		if len(data) == 0 && r.Header.Get("Content-Type") != "" {
			g.reject(w, http.StatusUnsupportedMediaType)
			return
		}
		outcome := uploadNoBody
		if len(data) > 0 {
			verdict, decision := g.inspection(budget, r.Header.Get("Content-Type"), data)
			outcome = decision
			if verdict == scannerInfected && budget.Err() == nil && sha256.Sum256(data) == digest {
				g.quarantine(data)
			}
			if verdict != scannerClean && decision != uploadUnscanned {
				if g.failure != nil {
					g.auditUpload("(upload)", "scan_rejected", "verdict="+string(verdict))
				}
				status := http.StatusServiceUnavailable
				if verdict == scannerInfected {
					status = http.StatusForbidden
				}
				g.reject(w, status)
				return
			}
		}
		if budget.Err() != nil || sha256.Sum256(data) != digest {
			g.reject(w, http.StatusServiceUnavailable)
			return
		}
		receipt := &uploadReceipt{gate: g, body: data, digest: digest, method: r.Method, uri: r.URL.RequestURI(), host: r.Host, contentType: r.Header.Get("Content-Type"), deadline: deadline, outcome: outcome}
		if g.failure != nil && len(data) > 0 {
			w.Header().Set(uploadOutcomeHeader, uploadBlocked)
			w.Header().Set("Cache-Control", "no-store")
		}
		clone := r.Clone(context.WithValue(r.Context(), uploadReceiptKey{}, receipt))
		if g.failure != nil {
			clone.Header.Del(uploadOutcomeHeader)
		}
		uploadSetBody(clone, data)
		next.ServeHTTP(w, clone)
		if g.failure != nil && len(data) > 0 && !receipt.used.Load() {
			g.auditUpload("(upload)", "downstream_not_admitted", "outcome=BLOCKED")
		}
	})
}

// Last handler before the existing ReverseProxy (including exception WAF
// paths). Re-read the exact downstream body and reject mutation, missing or
// reused receipts; forward only the original memory spool, never a filename,
// reopened file, parsed/re-encoded multipart or a different byte slice.
func (g *uploadScanGate) forward(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receipt, _ := r.Context().Value(uploadReceiptKey{}).(*uploadReceipt)
		if receipt == nil || receipt.gate != g || receipt.used.Load() || !uploadHeadersOK(r) || r.Method != receipt.method || r.URL.RequestURI() != receipt.uri || r.Host != receipt.host || r.Header.Get("Content-Type") != receipt.contentType || r.ContentLength != int64(len(receipt.body)) || len(r.TransferEncoding) != 0 {
			g.reject(w, http.StatusServiceUnavailable)
			return
		}
		if !receipt.used.CompareAndSwap(false, true) {
			g.reject(w, http.StatusServiceUnavailable)
			return
		}
		budget, cancel := context.WithDeadline(r.Context(), receipt.deadline)
		defer cancel()
		var observed []byte
		if r.Body != nil {
			defer r.Body.Close()
			var err error
			observed, err = uploadRead(budget, r.Body, int64(len(receipt.body)))
			if err != nil {
				g.reject(w, http.StatusBadRequest)
				return
			}
		}
		if budget.Err() != nil || len(r.Trailer) != 0 || sha256.Sum256(observed) != receipt.digest || sha256.Sum256(receipt.body) != receipt.digest || !bytes.Equal(observed, receipt.body) {
			g.reject(w, http.StatusServiceUnavailable)
			return
		}
		if g.failure != nil {
			switch receipt.outcome {
			case uploadNoBody:
				if len(receipt.body) != 0 {
					g.reject(w, http.StatusServiceUnavailable)
					return
				}
			case uploadScanned, uploadUnscanned:
				if len(receipt.body) == 0 || (receipt.outcome == uploadUnscanned && g.effectiveFailurePolicy().mode != uploadAllowUnavailable) || !g.auditUpload("(upload)", "admission", "outcome="+receipt.outcome) || budget.Err() != nil {
					g.reject(w, http.StatusServiceUnavailable)
					return
				}
			default:
				g.reject(w, http.StatusServiceUnavailable)
				return
			}
			if receipt.outcome != uploadNoBody {
				ow := &uploadOutcomeWriter{ResponseWriter: w, outcome: receipt.outcome}
				ow.reserveHeader()
				defer func() {
					for k := range ow.Header() {
						if strings.EqualFold(k, http.TrailerPrefix+uploadOutcomeHeader) {
							delete(ow.Header(), k)
						}
					}
				}()
				w = ow
			}
		}
		clone := r.Clone(r.Context())
		if g.failure != nil {
			clone.Header.Del(uploadOutcomeHeader)
		}
		uploadSetBody(clone, receipt.body)
		next.ServeHTTP(w, clone)
	})
}

func uploadUnknown() scannerVerdict { return scannerUnknown }

// Scan the original wire entity as well as every decoded part and ZIP member.
// Only octet-stream and a deliberately narrow multipart/form-data subset are
// admitted. Unsupported encodings/formats are UNKNOWN, never silently clean.
func (g *uploadScanGate) inspect(ctx context.Context, contentType string, data []byte) scannerVerdict {
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil || strings.Contains(contentType, "*") || mime.FormatMediaType(mt, params) != contentType {
		return uploadUnknown()
	}
	b := &uploadBudget{}
	switch mt {
	case "application/octet-stream":
		if len(params) != 0 {
			return uploadUnknown()
		}
		return g.inspectFile(ctx, data, "", mt, 0, b)
	case "multipart/form-data":
		boundary := params["boundary"]
		if len(params) != 1 || !uploadBoundaryOK(boundary) || !bytes.HasPrefix(data, []byte("--"+boundary+"\r\n")) || !bytes.HasSuffix(data, []byte("\r\n--"+boundary+"--\r\n")) {
			return uploadUnknown()
		}
		// The raw entity must itself be fully scanned, not only selected files.
		if v := g.scanExact(ctx, data); v != scannerClean && v != uploadScanSkipped {
			return v
		}
		mr := multipart.NewReader(bytes.NewReader(data), boundary)
		// Require exact canonical framing; parser-tolerated alternate framing,
		// hidden epilogues and folded headers do not acquire a clean receipt.
		var canonical bytes.Buffer
		mw := multipart.NewWriter(&canonical)
		if mw.SetBoundary(boundary) != nil {
			return uploadUnknown()
		}
		for count := 0; ; count++ {
			if ctx.Err() != nil {
				return uploadUnknown()
			}
			part, e := mr.NextRawPart()
			if e == io.EOF {
				if count == 0 || mw.Close() != nil || !bytes.Equal(canonical.Bytes(), data) {
					return uploadUnknown()
				}
				return scannerClean
			}
			if e != nil || count >= uploadMaxParts {
				return uploadUnknown()
			}
			name, typ, ok := uploadPartMetadata(part)
			if !ok {
				return uploadUnknown()
			}
			payload, e := uploadRead(ctx, part, int64(g.maxEntityBytes()))
			if e != nil {
				return uploadUnknown()
			}
			out, e := mw.CreatePart(part.Header)
			if e != nil {
				return uploadUnknown()
			}
			if _, e = out.Write(payload); e != nil || canonical.Len() > len(data) {
				return uploadUnknown()
			}
			// Empty form fields are covered by the full entity scan; empty files
			// are explicitly refused by the inherited scanner input contract.
			if len(payload) == 0 {
				if name != "" {
					return uploadUnknown()
				}
				continue
			}
			if v := g.inspectFile(ctx, payload, name, typ, 0, b); v != scannerClean && v != uploadScanSkipped {
				return v
			}
		}
	default:
		return uploadUnknown()
	}
}
func uploadBoundaryOK(s string) bool {
	if len(s) == 0 || len(s) > 70 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("'()+_,-./:=?", c)) {
			return false
		}
	}
	return true
}
func uploadPartMetadata(p *multipart.Part) (string, string, bool) {
	for k, v := range p.Header {
		if (k != "Content-Disposition" && k != "Content-Type") || len(v) != 1 {
			return "", "", false
		}
	}
	raw := p.Header.Get("Content-Disposition")
	// No RFC2231 extended/continued parameters or folded/ambiguous disposition.
	if strings.Contains(raw, "*") || strings.ContainsAny(raw, "\r\n\\") {
		return "", "", false
	}
	disposition, params, e := mime.ParseMediaType(raw)
	if e != nil || disposition != "form-data" || !uploadSimpleName(params["name"]) {
		return "", "", false
	}
	for k := range params {
		if k != "name" && k != "filename" {
			return "", "", false
		}
	}
	name, hasFile := params["filename"]
	if hasFile && !uploadSimpleName(name) {
		return "", "", false
	}
	expected := `form-data; name="` + params["name"] + `"`
	if hasFile {
		expected += `; filename="` + name + `"`
	}
	if raw != expected {
		return "", "", false
	}
	typ := ""
	if raw := p.Header.Get("Content-Type"); raw != "" {
		var extra map[string]string
		typ, extra, e = mime.ParseMediaType(raw)
		if e != nil || len(extra) != 0 || raw != typ || strings.HasPrefix(typ, "multipart/") {
			return "", "", false
		}
	}
	return name, typ, true
}
func uploadSimpleName(s string) bool {
	if len(s) == 0 || len(s) > 128 || s == "." || s == ".." {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c)) {
			return false
		}
	}
	return true
}

// ZIP is the only explicitly decoded archive. Other recognizable archive
// formats/encryption are UNKNOWN. This is not a universal file-type detector;
// arbitrary opaque/polyglot formats still depend on the approved engine.
func uploadArchiveKind(data []byte, name, typ string) string {
	ext := strings.ToLower(path.Ext(name))
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) || bytes.HasPrefix(data, []byte("PK\x05\x06")) || ext == ".zip" || typ == "application/zip" {
		return "zip"
	}
	switch ext {
	case ".7z", ".rar", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".zst", ".cab", ".iso", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".odt", ".epub":
		return "unsupported"
	}
	switch typ {
	case "application/x-7z-compressed", "application/vnd.rar", "application/x-rar-compressed", "application/gzip", "application/x-tar", "application/x-bzip2", "application/x-xz", "application/zstd":
		return "unsupported"
	}
	for _, magic := range []string{"7z\xbc\xaf\x27\x1c", "Rar!", "\x1f\x8b", "BZh", "\xfd7zXZ\x00", "\x28\xb5\x2f\xfd", "MSCF", "PK\x07\x08"} {
		if bytes.HasPrefix(data, []byte(magic)) {
			return "unsupported"
		}
	}
	if len(data) >= 262 && string(data[257:262]) == "ustar" {
		return "unsupported"
	}
	return "plain"
}
func (g *uploadScanGate) inspectFile(ctx context.Context, data []byte, name, typ string, depth int, b *uploadBudget) scannerVerdict {
	if ctx.Err() != nil || len(data) == 0 || len(data) > g.maxEntityBytes() {
		return uploadUnknown()
	}
	kind := uploadArchiveKind(data, name, typ)
	if kind == "unsupported" {
		return uploadUnknown()
	}
	if kind == "zip" {
		if depth >= uploadMaxDepth || !uploadZIPEnvelope(data, uploadMaxEntries-b.entries) {
			return uploadUnknown()
		}
		zr, e := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if e != nil || len(zr.File) == 0 || len(zr.File) > uploadMaxEntries-b.entries {
			return uploadUnknown()
		}
		// Preflight all central entries before expansion. Only regular files with
		// simple unique names, no encryption, unsupported methods or empty entries.
		seen := map[string]bool{}
		for _, f := range zr.File {
			key := strings.ToLower(f.Name)
			if ctx.Err() != nil || !uploadSimpleName(f.Name) || seen[key] || !f.Mode().IsRegular() || f.Flags&(1|64|8192) != 0 || (f.Method != zip.Store && f.Method != zip.Deflate) || f.UncompressedSize64 == 0 || f.UncompressedSize64 > uint64(g.maxEntityBytes()) || f.CompressedSize64 == 0 || f.CompressedSize64 > uint64(len(data)) || (f.Method == zip.Store && f.CompressedSize64 != f.UncompressedSize64) || f.UncompressedSize64 > f.CompressedSize64*uploadMaxRatio {
				return uploadUnknown()
			}
			seen[key] = true
		}
		b.entries += len(zr.File)
		for _, f := range zr.File {
			size := int64(f.UncompressedSize64)
			if size > uploadExpandedLimit-b.expanded {
				return uploadUnknown()
			}
			b.expanded += size
			rc, e := f.Open()
			if e != nil {
				return uploadUnknown()
			}
			payload, e := uploadRead(ctx, rc, size)
			closeErr := rc.Close()
			if e != nil || closeErr != nil || int64(len(payload)) != size {
				return uploadUnknown()
			}
			if v := g.inspectFile(ctx, payload, f.Name, "", depth+1, b); v != scannerClean && v != uploadScanSkipped {
				return v
			}
		}
	}
	// The exact original bytes (not only extracted members) must be CLEAN.
	return g.scanExact(ctx, data)
}

// File/member digest is ephemeral, not a persisted identifier. The adapter
// gives its engine a separate private copy; check our original before and after.
func (g *uploadScanGate) scanExact(ctx context.Context, data []byte) scannerVerdict {
	before := sha256.Sum256(data)
	result := g.scanner.scan(ctx, data)
	if ctx.Err() != nil || sha256.Sum256(data) != before {
		return scannerUnknown
	}
	if st, ok := ctx.Value(uploadInspectionKey{}).(*uploadInspectionState); ok && g.maySkipScan(result) {
		st.skipped = true
		// Internal continuation ONLY: complete format/size checks and remaining
		// scans. Never return CLEAN for the skipped call.
		return uploadScanSkipped
	}
	return result.Verdict
}

// Admit a strict, single-disk, non-ZIP64 ZIP subset. Check entry count before
// archive/zip allocates its file table, and bind central metadata to contiguous
// local headers/data. Reject extras/comments, ambiguous gaps, overlays, local/
// central mismatch, and unsigned data descriptors. No filesystem extraction.
func uploadZIPEnvelope(data []byte, remaining int) bool {
	if len(data) < 22 || remaining <= 0 {
		return false
	}
	u16 := binary.LittleEndian.Uint16
	u32 := binary.LittleEndian.Uint32
	end := len(data) - 22
	e := data[end:]
	if u32(e) != 0x06054b50 || u16(e[4:]) != 0 || u16(e[6:]) != 0 || u16(e[20:]) != 0 {
		return false
	}
	count := int(u16(e[10:]))
	if count == 0 || count > remaining || int(u16(e[8:])) != count {
		return false
	}
	offset := uint64(u32(e[16:]))
	length := uint64(u32(e[12:]))
	if offset+length != uint64(end) {
		return false
	}
	central, local := int(offset), 0
	for i := 0; i < count; i++ {
		if central > end-46 || u32(data[central:]) != 0x02014b50 {
			return false
		}
		c := data[central : central+46]
		flags, method := u16(c[8:]), u16(c[10:])
		crc, compressed, expanded := u32(c[16:]), u32(c[20:]), u32(c[24:])
		// Only UTF-8 and the signed descriptor flag. Deflate tuning bits allowed.
		if flags & ^uint16(0x080e) != 0 || u16(c[30:]) != 0 || u16(c[32:]) != 0 || u16(c[34:]) != 0 || uint64(u32(c[42:])) != uint64(local) {
			return false
		}
		n := int(u16(c[28:]))
		if n == 0 || central+46+n > end || local > int(offset)-30 {
			return false
		}
		h := data[local : local+30]
		if u32(h) != 0x04034b50 || u16(h[6:]) != flags || u16(h[8:]) != method || u16(h[26:]) != uint16(n) || u16(h[28:]) != 0 || local+30+n > int(offset) || !bytes.Equal(data[local+30:local+30+n], data[central+46:central+46+n]) {
			return false
		}
		finish := uint64(local+30+n) + uint64(compressed)
		if finish > offset {
			return false
		}
		if flags&8 != 0 {
			if (u32(h[14:]) != 0 && u32(h[14:]) != crc) || (u32(h[18:]) != 0 && u32(h[18:]) != compressed) || (u32(h[22:]) != 0 && u32(h[22:]) != expanded) || finish+16 > offset {
				return false
			}
			d := data[int(finish) : int(finish)+16]
			if u32(d) != 0x08074b50 || u32(d[4:]) != crc || u32(d[8:]) != compressed || u32(d[12:]) != expanded {
				return false
			}
			finish += 16
		} else if u32(h[14:]) != crc || u32(h[18:]) != compressed || u32(h[22:]) != expanded {
			return false
		}
		local = int(finish)
		central += 46 + n
	}
	return central == end && local == int(offset)
}
