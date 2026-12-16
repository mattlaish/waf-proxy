package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func r27Sign(t *testing.T, p preservationReceipt, challenge string) (externalPreservationRequest, ed25519.PrivateKey) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKIXPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	q := externalPreservationRequest{Challenge: challenge, PublicKey: hex.EncodeToString(der), Receiver: "independent-lab", KeyPin: preservationSHA(der)}
	b := externalPreservationBody{Activation: "not_approved", Assertion: "receiver_verified_exact_masked_zip", Bundle: p.Bundle, Challenge: q.Challenge, Head: p.Head, IssuedAt: time.Now().UTC().Format("2006-01-02T15:04:05Z"), Payload: p.Payload, PreparationID: p.Preparation.EventID, PreparationSHA: p.PreparationSHA, Receiver: q.Receiver, KeyPin: q.KeyPin, Restore: "not_established", Persistence: "not_established", Rows: p.Rows, Schema: externalPreservationSchema, Segment: p.Segment, Source: p.Source}
	q.Receipt = string(externalCanonical(externalPreservationEnvelope{Body: b, Signature: hex.EncodeToString(ed25519.Sign(key, externalCanonical(b)))}))
	return q, key
}
func r27Resign(q externalPreservationRequest, key ed25519.PrivateKey, mutate func(*externalPreservationBody)) externalPreservationRequest {
	var v externalPreservationEnvelope
	_ = json.Unmarshal([]byte(q.Receipt), &v)
	mutate(&v.Body)
	v.Signature = hex.EncodeToString(ed25519.Sign(key, externalCanonical(v.Body)))
	q.Receipt = string(externalCanonical(v))
	return q
}
func TestE062R27StrictVerification(t *testing.T) {
	h, _, p, _ := r17Fixture(t)
	defer r6Stop(t, h)
	q, key := r27Sign(t, p, strings.Repeat("a", 64))
	if !q.verify(p) {
		t.Fatal("valid signature refused")
	}
	raw := bytes.TrimSuffix(externalCanonical(q), []byte("\n"))
	if got, e := decodeExternalPreservationRequest(raw); e != nil || got != q {
		t.Fatal(e)
	}
	for _, bad := range [][]byte{append([]byte(" "), raw...), append(append([]byte{}, raw...), []byte("{}")...), bytes.Replace(raw, []byte(`"challenge":`), []byte(`"challenge":"x","challenge":`), 1), []byte(`{}`), []byte(`{"challenge":null}`)} {
		if _, e := decodeExternalPreservationRequest(bad); e == nil {
			t.Fatal("accepted noncanonical request")
		}
	}
	tests := map[string]func(*externalPreservationBody){"bundle": func(b *externalPreservationBody) { b.Bundle = strings.Repeat("1", 64) }, "head": func(b *externalPreservationBody) { b.Head = strings.Repeat("1", 64) }, "source": func(b *externalPreservationBody) { b.Source = strings.Repeat("1", 64) }, "payload": func(b *externalPreservationBody) { b.Payload = strings.Repeat("1", 64) }, "prep": func(b *externalPreservationBody) { b.PreparationID = strings.Repeat("1", 32) }, "prep_hash": func(b *externalPreservationBody) { b.PreparationSHA = strings.Repeat("1", 64) }, "count": func(b *externalPreservationBody) { b.Rows++ }, "segment": func(b *externalPreservationBody) { b.Segment++ }, "persistence": func(b *externalPreservationBody) { b.Persistence = "established" }, "activation": func(b *externalPreservationBody) { b.Activation = "approved" }, "restore": func(b *externalPreservationBody) { b.Restore = "established" }, "time": func(b *externalPreservationBody) { b.IssuedAt = "invalid" }, "assertion": func(b *externalPreservationBody) { b.Assertion = "receiver_verified_exact_backup_bytes" }, "challenge": func(b *externalPreservationBody) { b.Challenge = strings.Repeat("b", 64) }}
	for name, fn := range tests {
		t.Run(name, func(t *testing.T) {
			if r27Resign(q, key, fn).verify(p) {
				t.Fatal("accepted signed mismatch")
			}
		})
	}
	for _, mutate := range []func(*externalPreservationRequest){func(q *externalPreservationRequest) { q.KeyPin = strings.Repeat("0", 64) }, func(q *externalPreservationRequest) { q.Receiver = "wrong" }, func(q *externalPreservationRequest) { q.PublicKey = strings.Repeat("0", 88) }, func(q *externalPreservationRequest) { q.Receipt = " " + q.Receipt }, func(q *externalPreservationRequest) {
		q.Receipt = strings.Replace(q.Receipt, `"signature":"`, `"signature":"00`, 1)
	}} {
		bad := q
		mutate(&bad)
		if bad.verify(p) {
			t.Fatal("accepted invalid receipt")
		}
	}
}
func TestE062R27ShippingExternalRegistry(t *testing.T) {
	cfg := e052Config()
	s := e062RequestServer()
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	s.securityHistory = h
	s.rt.Store(&runtimeState{cfg: cfg})
	now := time.Now().UTC()
	h.append(r9Batch(now, strings.Repeat("a", 32)))
	r14Hold(t, h, now, "all", "")
	a := &adminServer{srv: s, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: newAuditLog(), log: slog.New(slog.NewTextHandler(io.Discard, nil)), scopeRequired: true, scopePolicy: e052Policy(t, cfg), oidcRequired: true, oidc: &adminOIDC{host: "admin.invalid"}}
	if e := a.audit.configurePersistence(filepath.Join(t.TempDir(), "audit.jsonl"), nil); e != nil {
		t.Fatal(e)
	}
	defer a.audit.persistLock.Close()
	tok := func(u, r string) string {
		v, e := a.sessions.createOIDC(u, r, time.Now().Add(time.Minute))
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	admin := tok(e052User("d"), roleAdmin)
	reviewer := tok(e052User("d"), roleReviewer)
	scoped := tok(e052User("b"), roleAdmin)
	mux := a.handler()
	call := func(method, path, token string, body []byte, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://admin.invalid/api/audit/retention/"+path, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d wanted %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w
	}
	req, _ := json.Marshal(r14Request(r14Inventory(t, h, now), 0))
	zip := call("POST", "export", admin, req, 200).Body.Bytes()
	bundle := preservationSHA(zip)
	lookup := "receipt?bundle_sha256=" + bundle
	path := "receipt?external=1&bundle_sha256=" + bundle
	var p preservationReceipt
	if json.Unmarshal(call("GET", lookup, admin, nil, 200).Body.Bytes(), &p) != nil {
		t.Fatal("missing prep")
	}
	q, key := r27Sign(t, p, strings.Repeat("c", 64)) // exercise actual offline signer when component harness supplies source path
	if issuer := os.Getenv("WAF_R27_ISSUER"); issuer != "" {
		remote := t.TempDir()
		if e := os.Chmod(remote, 0700); e != nil {
			t.Fatal(e)
		}
		pk, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			t.Fatal(e)
		}
		for n, b := range map[string][]byte{"received.zip": zip, "private.der": pk} {
			if e = os.WriteFile(filepath.Join(remote, n), b, 0600); e != nil {
				t.Fatal(e)
			}
		}
		out := filepath.Join(remote, "receipt.json")
		cmd := exec.Command("python3", issuer, filepath.Join(remote, "received.zip"), "--sha256", p.Bundle, "--preparation-event-id", p.Preparation.EventID, "--preparation-sha256", p.PreparationSHA, "--receiver-id", q.Receiver, "--receiver-key-sha256", q.KeyPin, "--challenge", q.Challenge, "--receiver-private-key", filepath.Join(remote, "private.der"), "--receipt", out)
		if b, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("offline issue: %v %s", e, b)
		}
		q.Receipt = string(r9Read(t, out))
		if !q.verify(p) {
			t.Fatal("Python/Go interoperability")
		}

		// Real receiver-side refusal: never sign modified bytes, and never
		// overwrite a previously issued assertion.
		original := r9Read(t, out)
		if e := exec.Command(cmd.Path, cmd.Args[1:]...).Run(); e == nil || !bytes.Equal(original, r9Read(t, out)) {
			t.Fatal("receiver overwrote an issued receipt")
		}
		if e := os.WriteFile(filepath.Join(remote, "received.zip"), append(append([]byte{}, zip...), byte('x')), 0600); e != nil {
			t.Fatal(e)
		}
		args := append([]string{}, cmd.Args[1:]...)
		args[len(args)-1] = filepath.Join(remote, "bad-receipt.json")
		if e := exec.Command(cmd.Path, args...).Run(); e == nil || !receiptAbsent(args[len(args)-1]) {
			t.Fatal("receiver signed modified ZIP")
		}
	}
	raw := bytes.TrimSuffix(externalCanonical(q), []byte("\n"))
	for _, token := range []string{reviewer, scoped, a.token} {
		call("POST", path, token, raw, 403)
	}
	bad := q
	bad.KeyPin = strings.Repeat("0", 64)
	call("POST", path, admin, bytes.TrimSuffix(externalCanonical(bad), []byte("\n")), 400)
	cfg.HA.SyncConfig = true
	s.rt.Store(&runtimeState{cfg: cfg})
	call("POST", path, admin, raw, 403)
	cfg.HA.SyncConfig = false
	s.rt.Store(&runtimeState{cfg: cfg})
	gotRaw := call("POST", path, admin, raw, 200).Body.Bytes()
	var got preservationReceipt
	if json.Unmarshal(gotRaw, &got) != nil || got.ExternalSignature == nil || got.Local != nil || got.External != "not_verified" || !got.valid() {
		t.Fatal("bad external state")
	}
	same := r9Read(t, filepath.Join(dir, receiptFile))
	call("POST", path, admin, raw, 200)
	if !bytes.Equal(same, r9Read(t, filepath.Join(dir, receiptFile))) {
		t.Fatal("retry changed registry")
	}
	other, _ := r27Sign(t, p, strings.Repeat("d", 64))
	call("POST", path, admin, bytes.TrimSuffix(externalCanonical(other), []byte("\n")), 409)
	report, _ := json.Marshal(receiptRequest{p.Bundle, p.Preparation.EventID})
	call("POST", "receipt", admin, report, 200)
	r6Stop(t, h)
	h = r6Open(t, dir)
	defer r6Stop(t, h)
	s.securityHistory = h
	final := call("GET", lookup, admin, nil, 200).Body.Bytes()
	var v preservationReceipt
	if json.Unmarshal(final, &v) != nil || v.Local == nil || v.ExternalSignature == nil || *v.ExternalSignature != *got.ExternalSignature {
		t.Fatal("missing independent proofs after restart")
	}
	if dest := os.Getenv("WAF_R14_SYNTHETIC_EXPORT_DIR"); dest != "" {
		pub, _ := hex.DecodeString(q.PublicKey)
		for n, b := range map[string][]byte{"r27-export.zip": zip, "r27-preparation.json": externalCanonical(p), "r27-receipt.json": []byte(q.Receipt), "r27-public.der": pub, "r27-request.json": externalCanonical(q), "r27-registry.json": final} {
			if e := os.WriteFile(filepath.Join(dest, n), b, 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
}
func TestE062R27ArchivedAndBackup(t *testing.T) {
	root, h, a, p := r21Fixture(t, true)
	arc := filepath.Join(root, "security-event-history", receiptArchiveName(0))
	old := r9Read(t, arc)
	q, _ := r27Sign(t, p, strings.Repeat("e", 64))
	got, e := h.recordExternalSignature(p.Bundle, q, p.Preparation.User, a, func() bool { return true })
	if e != nil || got.Local == nil || got.ExternalSignature == nil {
		t.Fatal(e)
	}
	s, _, _, e := readReceipts(h.receiptPath(receiptFile))
	if e != nil {
		t.Fatal(e)
	}
	p2 := s.Records[1]
	other, _ := r27Sign(t, p2, q.Challenge)
	if _, e = h.recordExternalSignature(p2.Bundle, other, p.Preparation.User, a, func() bool { return true }); !errors.Is(e, errRetentionConflict) {
		t.Fatal("challenge reused", e)
	}
	if !bytes.Equal(old, r9Read(t, arc)) {
		t.Fatal("archive changed")
	}
	v, e := h.auditOrphanView(context.Background(), a)
	if e != nil || v.MissingReferences != 0 || v.ConflictingReferences != 0 || v.ExactReferences != 515 {
		t.Fatal(v, e)
	}
	r21Close(t, h, a)
	ad, e := verifyEvidenceDirectory(root)
	if e != nil || ad.ExactReferences != 515 {
		t.Fatal(ad, e)
	}
}
func TestE062R27PendingRecovery(t *testing.T) {
	for _, phase := range []string{"staged", "published"} {
		t.Run(phase, func(t *testing.T) {
			h, a, p, dir := r17Fixture(t)
			q, _ := r27Sign(t, p, strings.Repeat("e", 64))
			h.mu.Lock()
			s, _, e := h.loadReceipts(time.Now().UTC(), false)
			if e != nil {
				t.Fatal(e)
			}
			p.ExternalSignature = &externalPreservationProof{Request: q, Audit: a.addEntry(p.Preparation.User, externalPreservationAction, q.detail(p))}
			s.Records[0] = p
			raw := receiptRaw(s)
			if e = retentionCreate(h.receiptPath(receiptStageFile), raw); e != nil {
				t.Fatal(e)
			}
			n, _, _, e := readReceipts(h.receiptPath(receiptStageFile))
			if e != nil {
				t.Fatal(e)
			}
			if e = h.writeReceiptCustody(retentionCustody{Head: h.receiptDigest, Pending: n.Digest}); e != nil {
				t.Fatal(e)
			}
			h.mu.Unlock()
			count := a.persisted
			r6Stop(t, h)
			if phase == "published" {
				if e = os.Rename(filepath.Join(dir, receiptStageFile), filepath.Join(dir, receiptFile)); e != nil {
					t.Fatal(e)
				}
			}
			h = r6Open(t, dir)
			defer r6Stop(t, h)
			v, ok, e := h.findReceipt(p.Bundle)
			if e != nil || !ok || v.ExternalSignature == nil || a.persisted != count {
				t.Fatal(fmt.Sprint("recovery ", ok, " ", e))
			}
		})
	}
}

func TestE062R27CommitRefusal(t *testing.T) {
	h, a, p, dir := r17Fixture(t)
	q, _ := r27Sign(t, p, strings.Repeat("a", 64))
	before := r9Read(t, filepath.Join(dir, receiptFile))
	if _, e := h.recordExternalSignature(p.Bundle, q, p.Preparation.User, newAuditLog(), func() bool { return true }); !errors.Is(e, errSecurityHistory) {
		t.Fatal("accepted nondurable audit", e)
	}
	n := 0
	if _, e := h.recordExternalSignature(p.Bundle, q, p.Preparation.User, a, func() bool { n++; return n == 1 }); !errors.Is(e, errSecurityHistory) {
		t.Fatal("accepted expired authorization", e)
	}
	if !bytes.Equal(before, r9Read(t, filepath.Join(dir, receiptFile))) {
		t.Fatal("failed commit mutated registry")
	}
	v, e := h.auditOrphanView(context.Background(), a)
	if e != nil || v.UnindexedRows != 1 {
		t.Fatal(v, e)
	}
}
func TestE062R27SealedProofCopyForward(t *testing.T) {
	h, a, p, dir, _ := r18FullGroup(t)
	q, _ := r27Sign(t, p, strings.Repeat("a", 64))
	got, e := h.recordExternalSignature(p.Bundle, q, p.Preparation.User, a, func() bool { return true })
	if e != nil {
		t.Fatal(e)
	}
	old := r9Read(t, filepath.Join(dir, receiptFile))
	r18Append(t, h, a, p)
	arc := filepath.Join(dir, receiptArchiveName(0))
	if !bytes.Equal(old, r9Read(t, arc)) {
		t.Fatal("sealed proof lost")
	}
	if _, e = h.reportReceipt(receiptRequest{p.Bundle, p.Preparation.EventID}, p.Preparation.User, a, func() bool { return true }); e != nil {
		t.Fatal(e)
	}
	r6Stop(t, h)
	h = r6Open(t, dir)
	v, ok, e := h.findReceipt(p.Bundle)
	if !ok || e != nil || v.Local == nil || v.ExternalSignature == nil || *v.ExternalSignature != *got.ExternalSignature {
		t.Fatal("copy forward refused", e)
	}
	if !bytes.Equal(old, r9Read(t, arc)) {
		t.Fatal("sealed proof changed")
	}
}

func TestE062R27TamperedStoredProofRefused(t *testing.T) {
	h, a, p, dir := r17Fixture(t)
	q, key := r27Sign(t, p, strings.Repeat("a", 64))
	if _, e := h.recordExternalSignature(p.Bundle, q, p.Preparation.User, a, func() bool { return true }); e != nil {
		t.Fatal(e)
	}
	s, _, _, e := readReceipts(h.receiptPath(receiptFile))
	if e != nil {
		t.Fatal(e)
	}
	v := s.Records[0].ExternalSignature
	v.Request = r27Resign(q, key, func(b *externalPreservationBody) { b.Persistence = "established" })
	v.Audit.Detail = v.Request.detail(p)
	raw := receiptRaw(s)
	path := filepath.Join(dir, "tampered-receipt.fixture")
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e = readReceipts(path); e == nil {
		t.Fatal("rehashed snapshot accepted overclaim")
	}
}
