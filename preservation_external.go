package main

// R27: a separately pinned receiver assertion, not external storage proof.
import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"time"
)

const externalPreservationSchema = "waf.external-preservation-receipt.v1"
const externalPreservationAction = "retention_preservation.external_signature_recorded"

var externalReceiverPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// Alphabetical ASCII fields match the offline canonical signer. All string
// values are exact constants, hex, bounded identifiers or canonical UTC time.
type externalPreservationBody struct {
	Activation     string `json:"activation"`
	Assertion      string `json:"assertion"`
	Bundle         string `json:"bundle_sha256"`
	Challenge      string `json:"challenge"`
	Head           string `json:"head"`
	IssuedAt       string `json:"issued_at"`
	Payload        string `json:"payload_sha256"`
	PreparationID  string `json:"preparation_event_id"`
	PreparationSHA string `json:"preparation_sha256"`
	Receiver       string `json:"receiver_id"`
	KeyPin         string `json:"receiver_key_sha256"`
	Restore        string `json:"restore_admission"`
	Persistence    string `json:"retention_persistence"`
	Rows           int    `json:"rows"`
	Schema         string `json:"schema"`
	Segment        int    `json:"segment"`
	Source         string `json:"source_sha256"`
}
type externalPreservationEnvelope struct {
	Body      externalPreservationBody `json:"body"`
	Signature string                   `json:"signature"`
}
type externalPreservationRequest struct {
	Challenge string `json:"challenge"`
	PublicKey string `json:"public_key_der"`
	Receiver  string `json:"receiver_id"`
	KeyPin    string `json:"receiver_key_sha256"`
	Receipt   string `json:"receipt"`
}
type externalPreservationProof struct {
	Request externalPreservationRequest `json:"request"`
	Audit   auditEntry                  `json:"audit"`
}

func externalCanonical(v any) []byte { b, _ := json.Marshal(v); return append(b, '\n') }
func externalHex(s string, n int) ([]byte, bool) {
	if len(s) != 2*n {
		return nil, false
	}
	b, e := hex.DecodeString(s)
	return b, e == nil && hex.EncodeToString(b) == s
}
func decodeExternalPreservationRequest(raw []byte) (externalPreservationRequest, error) {
	var q externalPreservationRequest
	// A single canonical encoding also excludes duplicate, unknown, null and
	// case-aliased keys. No normalization of the signed envelope.
	if len(raw) > 8192 || json.Unmarshal(raw, &q) != nil || !bytes.Equal(raw, bytes.TrimSuffix(externalCanonical(q), []byte("\n"))) {
		return q, errRetentionInput
	}
	return q, nil
}
func (q externalPreservationRequest) verify(p preservationReceipt) bool {
	if !scopeDigest(q.Challenge) || q.Challenge == fmt.Sprintf("%064d", 0) || !scopeDigest(q.KeyPin) || !externalReceiverPattern.MatchString(q.Receiver) || len(q.Receipt) > 4096 {
		return false
	}
	pub, ok := externalHex(q.PublicKey, 44)
	if !ok || !bytes.Equal(pub[:12], []byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}) || preservationSHA(pub) != q.KeyPin {
		return false
	}
	var env externalPreservationEnvelope
	if json.Unmarshal([]byte(q.Receipt), &env) != nil || !bytes.Equal([]byte(q.Receipt), externalCanonical(env)) {
		return false
	}
	b := env.Body
	stamp, e := time.Parse("2006-01-02T15:04:05Z", b.IssuedAt)
	if e != nil || stamp.Year() < 1 || stamp.IsZero() || stamp.UTC().Format("2006-01-02T15:04:05Z") != b.IssuedAt {
		return false
	}
	want := externalPreservationBody{Activation: "not_approved", Assertion: "receiver_verified_exact_masked_zip", Bundle: p.Bundle, Challenge: q.Challenge, Head: p.Head, IssuedAt: b.IssuedAt, Payload: p.Payload, PreparationID: p.Preparation.EventID, PreparationSHA: p.PreparationSHA, Receiver: q.Receiver, KeyPin: q.KeyPin, Restore: "not_established", Persistence: "not_established", Rows: p.Rows, Schema: externalPreservationSchema, Segment: p.Segment, Source: p.Source}
	sig, ok := externalHex(env.Signature, 64)
	return ok && b == want && ed25519.Verify(ed25519.PublicKey(pub[12:]), externalCanonical(b), sig)
}
func (q externalPreservationRequest) detail(p preservationReceipt) string {
	return fmt.Sprintf("bundle_sha256=%s preparation_event_id=%s receipt_sha256=%s receiver_key_sha256=%s challenge=%s", p.Bundle, p.Preparation.EventID, preservationSHA([]byte(q.Receipt)), q.KeyPin, q.Challenge)
}
func (v externalPreservationProof) valid(p preservationReceipt) bool {
	a, _ := time.Parse(time.RFC3339Nano, p.Preparation.CreatedAt)
	b, _ := time.Parse(time.RFC3339Nano, v.Audit.CreatedAt)
	return v.Request.verify(p) && validReceiptAudit(v.Audit, externalPreservationAction, v.Request.detail(p)) && !b.Before(a) && v.Audit.EventID != p.Preparation.EventID && (p.Local == nil || v.Audit.EventID != p.Local.EventID)
}
func (h *securityHistory) recordExternalSignature(bundle string, q externalPreservationRequest, actor string, a *auditLog, authorized func() bool) (preservationReceipt, error) {
	if h == nil || !h.mu.TryLock() {
		return preservationReceipt{}, errSecurityHistory
	}
	defer h.mu.Unlock()
	s, old, e := h.loadReceipts(time.Now().UTC(), false)
	if e != nil {
		return preservationReceipt{}, e
	}
	i := receiptIndex(s, bundle)
	if i < 0 {
		return preservationReceipt{}, errRetentionConflict
	}
	p := s.Records[i]
	if !authorized() || !validPolicyReviewActor(actor) {
		return preservationReceipt{}, errRetentionDenied
	}
	if !q.verify(p) {
		return preservationReceipt{}, errRetentionInput
	}
	if p.ExternalSignature != nil {
		if p.ExternalSignature.Request == q && p.ExternalSignature.Audit.User == actor {
			return p, nil
		}
		return preservationReceipt{}, errRetentionConflict
	}
	for _, r := range s.Records {
		if r.ExternalSignature != nil && r.ExternalSignature.Request.Challenge == q.Challenge {
			return preservationReceipt{}, errRetentionConflict
		}
	}
	if a == nil {
		return preservationReceipt{}, errSecurityHistory
	}
	entry := a.addEntry(actor, externalPreservationAction, q.detail(p))
	p.ExternalSignature = &externalPreservationProof{Request: q, Audit: entry}
	if !p.valid() || !authorized() {
		return preservationReceipt{}, errSecurityHistory
	}
	s.Records[i] = p
	if e = h.saveReceipts(s, old); e != nil {
		return preservationReceipt{}, e
	}
	return p, nil
}
