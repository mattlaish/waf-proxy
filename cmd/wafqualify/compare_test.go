package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"waf-proxy/internal/rulebundle"
)

// Deferred implementation-first cases. Do not run until the owner opens testing.
func TestE012CompareRequestDelta(t *testing.T) {
	base := []byte("SecRuleEngine On\nSecRule REQUEST_URI \"@streq /blocked\" \"id:1001,phase:1,deny,status:403,t:none\"\n")
	candidate := []byte("SecRuleEngine On\nSecRule REQUEST_URI \"@streq /new\" \"id:1002,phase:1,deny,status:403,t:none\"\n")
	samples := []sample{{Name: "old", Method: "GET", URI: "/blocked"}, {Name: "new", Method: "GET", URI: "/new"}}
	r, e := compareReplays(base, candidate, samples)
	if e != nil {
		t.Fatal(e)
	}
	if r.Status != "COMPARED_NOT_APPROVED" || r.Changed != 2 || r.NewlyInterrupted != 1 || r.NoLongerInterrupted != 1 || r.Samples != 2 {
		t.Fatalf("unexpected delta: %+v", r)
	}
}
func TestE012InputPinsAndCorpusBounds(t *testing.T) {
	p := filepath.Join(t.TempDir(), "corpus")
	b := []byte("{\"name\":\"a\",\"uri\":\"/\"}\n")
	if e := os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(b)
	pin := hex.EncodeToString(h[:])
	if _, e := replayInput(p, pin, 1024); e != nil {
		t.Fatal(e)
	}
	if _, e := replayInput(p, pin, 1); e == nil {
		t.Fatal("size limit bypass")
	}
	if _, e := replaySamples(append(append([]byte{}, b...), b...)); e == nil {
		t.Fatal("duplicate identity accepted")
	}
	if _, e := replayWAF([]byte("Include /etc/waf/coraza.conf\n")); e == nil {
		t.Fatal("include accepted")
	}
}

// Deferred: actual response phase comparison from the same immutable source.
func TestE012BundledResponseReplay(t *testing.T) {
	entry := "/etc/waf/coraza.conf"
	build := func(word string) string {
		b := rulebundle.Bundle{Entry: entry, Files: map[string][]byte{entry: []byte("SecRuleEngine On\nSecAuditEngine Off\nSecResponseBodyAccess On\nSecResponseBodyMimeType text/plain\nSecRule RESPONSE_BODY \"@contains " + word + "\" \"id:12345,phase:4,deny,status:403\"\n")}, Globs: map[string][]string{}}
		text, e := rulebundle.Encode(b)
		if e != nil {
			t.Fatal(e)
		}
		return text
	}
	a, b := build("old"), build("new")
	samples := []sample{{Name: "response", Method: "GET", URI: "/", Response: &replayResponse{Status: 200, Headers: map[string]string{"Content-Type": "text/plain"}, Body: "new"}}}
	rep, e := compareReplays([]byte(a), []byte(b), samples, "SecRuleEngine On\n")
	if e != nil {
		t.Fatal(e)
	}
	if rep.Schema != "waf-e012-effective-replay-v2" || rep.NewlyInterrupted != 1 || rep.Details[0].Candidate.Phase != "response_body" {
		t.Fatal("response phase not compared")
	}
}
