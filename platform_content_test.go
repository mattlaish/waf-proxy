package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"waf-proxy/internal/rulebundle"
)

// Captured from the Signature Platform itself (throwaway signing key), with a
// title holding characters that JSON encoders escape differently.
const (
	platformSampleSigner = "00ec2da0d851dba88482d1ab2f10516a1c79867416c9799fd4e62aba1ba52cc3"
	platformSampleExport = `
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
`
	platformSampleCorpus = `
H4sIAAAAAAAC/7WUbWsTQRDHv8tC3yV29nk3IBJKbPPCNpBQBJGwD7MmEHPhbiMpxe/unGmhohUblbsXd7szs7O//8zcMzzsmrYuu1UQ2rAR81KFCDFg4Dxln5QR0pSsrNHcCI3ZB5XQRihc2BBRSB4cD9wmnY3R
wAasW3/ahrpvcbnOFHE+vRzOYHhxO/lh7wu23brZshEfsNS0lEVgow/3rOI2bOvR9fg93PVRe5t9d1xfXAyt5GC9S44rR1npk8+lmKvQrcgBY0hOeuUTKB6jcIoWpBfZWBV1wSAkJmEN2clkOKikAW2SgUP0Xig6
ZkNENs8mmFoMFfMy3pFJ2NdV0z5ZDZVyIg8HXkr7CqT13JoBK+tDn3j3WzoPRseNt9P3w2QpM54EGFSiJPVHBB+j1LsdktHsZj5dTI/8QsF6t0yb0HXrsk6hfmfIZuP5/Gjx6PsA0/qoTNSgAxZA0MKCK8ooaRQv
ShYQQmepE4F0LthSMNrkRZRgZXHQ34lKE1NPhi6/3xAd9m68uLh6clbTZmzZCP4SLRvds89IPj2Zy8mCPHeh9rc4x0NItf9vm9qkptf2arGYsa9fBy8Qg2BQ6XjNC3JqIHGKGNeTy/GpYqhos6fCVWB1LplbSNaD
jhgzCZRKlqIIkWVIOihQEqTj1irUYCBwo38pxvXN8hk9+L/Ug4rwZ0Fehh+5oYZVNMqSkTbqU/BPbsfz6c31KfQL1bc1ifpAUhMA0dUFNE0XIRzxVcrRgPVEAoyL1KwyO2eLdQiGe1LjJa0g/l8rHM7PBNJ7fmZ0
L8Kb8JqTEB/p+QblDKLMRwYAAA==
`
)

const platformTestRules = "SecRuleEngine On\nSecRule ARGS \"@contains evil\" \"id:1001,phase:2,deny,status:403,log\"\n"

func platformSample(t *testing.T, packed string) any {
	t.Helper()
	b, e := base64.StdEncoding.DecodeString(strings.ReplaceAll(packed, "\n", ""))
	if e != nil {
		t.Fatal(e)
	}
	z, e := gzip.NewReader(bytes.NewReader(b))
	if e != nil {
		t.Fatal(e)
	}
	raw, e := io.ReadAll(z)
	if e != nil {
		t.Fatal(e)
	}
	v, e := platformDecode(raw)
	if e != nil {
		t.Fatal(e)
	}
	return v
}

func TestPlatformContentAcceptsRealPlatformPackage(t *testing.T) {
	v := platformSample(t, platformSampleExport)
	sha := v.(map[string]any)["export_sha256"].(string)
	pins := map[string]bool{platformSampleSigner: true}
	p, e := platformVerifyExport(v, sha, "waf-p0", pins, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if p.Rule != (platformRule{Method: "GET", Literal: "/exact", Exact: true, CaseSens: true}) || p.EngineVersion != "3.8.1" {
		t.Fatalf("%+v", p)
	}
	// Verification must leave the package unchanged, so it can be repeated.
	if _, e = platformVerifyExport(v, sha, "waf-p0", pins, time.Now()); e != nil {
		t.Fatal(e)
	}
	c, e := platformVerifyCorpus(platformSample(t, platformSampleCorpus), p, "")
	if e != nil || len(c.Fixtures) != 3 {
		t.Fatal(e)
	}
	results, cases, _, e := platformReplay(platformTestRules, "", platformCompile(p), "localhost", c.Fixtures)
	if e != nil {
		t.Fatal(e)
	}
	for _, k := range []string{"COMPILE", "POSITIVE_REPLAY", "NEGATIVE_REPLAY", "EVASION_REPLAY"} {
		if results[k] != platformPass {
			t.Fatalf("%s: %v %+v", k, results, cases)
		}
	}
	if results["ROLLBACK_VERIFICATION"] != platformNotRun {
		t.Fatal("rollback was never tested")
	}
}

// platformForge signs arbitrary content, standing in for the platform.
type platformForge struct {
	key       ed25519.PrivateKey
	sigID     string
	rule      string
	observe   map[string]any
	expires   any
	engine    string
	version   int
	editFinal func(map[string]any)
	fixtures  []map[string]any
}

func newPlatformForge() *platformForge {
	return &platformForge{key: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)), sigID: "SIG-1", engine: "3.8.1", version: 2,
		rule:    `{"if":{"case_sensitive":false,"field":"request.uri","method":"GET","operator":"contains","value":"/A.action"},"then":{"mode":"LOG_ONLY","tag":"SIG-1"}}`,
		observe: map[string]any{"protocol": "HTTP", "method": "get", "uri_contains": "/A.action"},
		fixtures: []map[string]any{
			{"t": "POSITIVE", "e": "MATCH", "f": map[string]any{"method": "GET", "path": "/x/a.action"}},
			{"t": "NEGATIVE", "e": "NO_MATCH", "f": map[string]any{"method": "GET", "path": "/"}},
		}}
}
func platformText(v any) string {
	b, _ := json.Marshal(v)
	x, _ := platformDecode(b)
	var s strings.Builder
	_ = platformCanonical(&s, x)
	return s.String()
}
func (f *platformForge) pin() string { return reviewHash(f.key.Public().(ed25519.PublicKey)) }
func (f *platformForge) signing(text string) map[string]any {
	der, _ := x509.MarshalPKIXPublicKey(f.key.Public())
	return map[string]any{"algorithm": "Ed25519", "key_id": "k", "public_fingerprint": f.pin(),
		"public_key_pem":  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		"signature_value": base64.StdEncoding.EncodeToString(ed25519.Sign(f.key, []byte(text)))}
}
func (f *platformForge) export(t *testing.T) (map[string]any, string) {
	t.Helper()
	canonical := platformText(map[string]any{"signature_id": f.sigID, "observable": f.observe})
	export := map[string]any{"schema": platformExportSchema,
		"signature":      map[string]any{"signature_id": f.sigID, "signature_version": f.version, "canonical_json": canonical, "canonical_signature_hash": reviewHash([]byte(canonical)), "signing": f.signing(canonical)},
		"translation":    map[string]any{"translation_id": "TR-1", "product_instance_id": "waf-1", "target_format": "GENERIC_WAF", "translated_rule": f.rule, "translated_rule_hash": reviewHash([]byte(f.rule))},
		"truth_boundary": map[string]any{"export_purpose": "ENGINE_VALIDATION"}}
	sha := reviewHash([]byte(platformText(export)))
	export["truth_boundary"].(map[string]any)["export_manifest"] = map[string]any{"schema": platformManifestSchema, "canonicalization": "c", "hash_algorithm": "SHA-256", "export_sha256": sha}
	env := platformText(map[string]any{"schema": platformEnvelopeSchema, "audience": map[string]any{"product_instance_id": "waf-1"}, "export_schema": platformExportSchema, "export_sha256": sha,
		"signature_id": f.sigID, "signature_version": f.version, "translation_id": "TR-1", "target_engine": "coraza", "target_engine_version": f.engine,
		"export_purpose": "ENGINE_VALIDATION", "release_authorization": false, "expires_at": f.expires})
	out := map[string]any{"export_sha256": sha, "signature_id": f.sigID, "signature_version": f.version, "translation_id": "TR-1", "product_instance_id": "waf-1",
		"target_engine": "coraza", "target_engine_version": f.engine, "lifecycle": map[string]any{"state": "PUBLISHED"}, "export": export,
		"envelope": map[string]any{"schema": platformEnvelopeSchema, "canonicalization": "c", "canonical_json": env, "envelope_hash": reviewHash([]byte(env)), "signing": f.signing(env)}}
	if f.editFinal != nil {
		f.editFinal(out)
	}
	return out, sha
}
func (f *platformForge) corpora(sha string) map[string]any {
	var list, binding []any
	for i, x := range f.fixtures {
		id, sum := "F-"+string(rune('a'+i)), reviewHash([]byte(platformText(x["f"])))
		list = append(list, map[string]any{"fixture_id": id, "fixture_type": x["t"], "expected_result": x["e"], "fixture_hash": sum, "fixture": x["f"]})
		binding = append(binding, map[string]any{"fixture_id": id, "fixture_type": x["t"], "expected_result": x["e"], "fixture_hash": sum})
	}
	return map[string]any{"export_sha256": sha, "signature_id": f.sigID, "signature_version": f.version, "corpora": []any{
		map[string]any{"corpus_id": "TC-1", "signature_id": f.sigID, "signature_version": f.version, "corpus_hash": reviewHash([]byte(platformText(binding))), "fixtures": list}}}
}
func (f *platformForge) verify(t *testing.T, pin string) (*platformPackage, error) {
	t.Helper()
	m, sha := f.export(t)
	b, _ := json.Marshal(m)
	v, e := platformDecode(b)
	if e != nil {
		t.Fatal(e)
	}
	return platformVerifyExport(v, sha, "waf-1", map[string]bool{pin: true}, time.Unix(2000, 0))
}

func TestPlatformContentRefusesAlteredPackages(t *testing.T) {
	if _, e := newPlatformForge().verify(t, newPlatformForge().pin()); e != nil {
		t.Fatal(e)
	}
	sub := func(m map[string]any, k string) map[string]any { return m[k].(map[string]any) }
	rule := func(s string) func(*platformForge) { return func(f *platformForge) { f.rule = s } }
	final := func(g func(map[string]any)) func(*platformForge) { return func(f *platformForge) { f.editFinal = g } }
	for name, change := range map[string]func(*platformForge){
		"revoked":              final(func(m map[string]any) { sub(m, "lifecycle")["state"] = "REVOKED" }),
		"other instance":       final(func(m map[string]any) { m["product_instance_id"] = "waf-2" }),
		"content edited":       final(func(m map[string]any) { sub(sub(m, "export"), "translation")["translated_rule"] = "{}" }),
		"extra content":        final(func(m map[string]any) { sub(m, "export")["extra"] = true }),
		"version raised":       final(func(m map[string]any) { m["signature_version"] = 3 }),
		"envelope edited":      final(func(m map[string]any) { sub(m, "envelope")["canonical_json"] = "{}" }),
		"envelope sig":         final(func(m map[string]any) { sub(sub(m, "envelope"), "signing")["signature_value"] = "AAAA" }),
		"no manifest":          final(func(m map[string]any) { delete(sub(sub(m, "export"), "truth_boundary"), "export_manifest") }),
		"no envelope":          final(func(m map[string]any) { delete(m, "envelope") }),
		"expired":              func(f *platformForge) { f.expires = 2000.0 },
		"expiry text":          func(f *platformForge) { f.expires = "never" },
		"untrusted signer":     func(f *platformForge) { f.key = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32)) },
		"blocking mode":        rule(strings.Replace(newPlatformForge().rule, "LOG_ONLY", "BLOCK", 1)),
		"hidden condition":     rule(strings.Replace(newPlatformForge().rule, `"field"`, `"header":"x","field"`, 1)),
		"duplicate member":     rule(strings.Replace(newPlatformForge().rule, `"field"`, `"value":"/","field"`, 1)),
		"rule injection":       rule(strings.Replace(newPlatformForge().rule, "/A.action", `/A\" \"id:1`, 1)),
		"query literal":        rule(strings.Replace(newPlatformForge().rule, "/A.action", "/A?x=1", 1)),
		"macro literal":        rule(strings.Replace(newPlatformForge().rule, "/A.action", "/%{tx.a}", 1)),
		"matches everything":   rule(strings.Replace(newPlatformForge().rule, "/A.action", "/", 1)),
		"differs from signed":  rule(strings.Replace(newPlatformForge().rule, "/A.action", "/B.action", 1)),
		"wider than signed":    rule(strings.Replace(newPlatformForge().rule, `"GET"`, "null", 1)),
		"narrower than signed": func(f *platformForge) { delete(f.observe, "method") },
		"case differs":         func(f *platformForge) { f.observe["case_sensitive"] = true },
		"signed extra":         func(f *platformForge) { f.observe["user_agent_contains"] = "x" },
	} {
		f := newPlatformForge()
		pin := f.pin()
		change(f)
		if p, e := f.verify(t, pin); e == nil {
			t.Errorf("%s accepted: %+v", name, p)
		}
	}
}

func TestPlatformContentCorpusBinding(t *testing.T) {
	f := newPlatformForge()
	p, e := f.verify(t, f.pin())
	if e != nil {
		t.Fatal(e)
	}
	check := func(want string, edit func(map[string]any)) error {
		m := f.corpora(p.ExportSHA)
		edit(m)
		b, _ := json.Marshal(m)
		v, _ := platformDecode(b)
		_, e := platformVerifyCorpus(v, p, want)
		return e
	}
	first := func(m map[string]any) map[string]any { return m["corpora"].([]any)[0].(map[string]any) }
	fixture := func(m map[string]any) map[string]any { return first(m)["fixtures"].([]any)[0].(map[string]any) }
	if e := check("", func(map[string]any) {}); e != nil {
		t.Fatal(e)
	}
	if e := check("TC-1", func(map[string]any) {}); e != nil {
		t.Fatal(e)
	}
	for name, edit := range map[string]func(map[string]any){
		"request edited":  func(m map[string]any) { fixture(m)["fixture"].(map[string]any)["path"] = "/other" },
		"expected edited": func(m map[string]any) { fixture(m)["expected_result"] = "NO_MATCH" },
		"case removed":    func(m map[string]any) { first(m)["fixtures"] = first(m)["fixtures"].([]any)[:1] },
		"other package":   func(m map[string]any) { m["export_sha256"] = strings.Repeat("0", 64) },
		"other version":   func(m map[string]any) { first(m)["signature_version"] = 1 },
		"ambiguous":       func(m map[string]any) { m["corpora"] = append(m["corpora"].([]any), first(m)) },
		"none":            func(m map[string]any) { m["corpora"] = []any{} },
	} {
		if check("", edit) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if check("TC-2", func(map[string]any) {}) == nil {
		t.Error("missing test set accepted")
	}
}

func platformCases(rows ...[3]string) (out []platformFixture) {
	for i, r := range rows {
		method, path, _ := strings.Cut(r[2], " ")
		out = append(out, platformFixture{ID: string(rune('a' + i)), Type: r[0], Expected: r[1], Request: map[string]any{"method": method, "path": path}})
	}
	return
}

func TestPlatformContentReplayMatching(t *testing.T) {
	replay := func(r platformRule, rows ...[3]string) []platformCase {
		t.Helper()
		p := &platformPackage{SignatureID: "SIG-1", SignatureVersion: 1, Rule: r}
		_, cases, _, e := platformReplay(platformTestRules, "", platformCompile(p), "localhost", platformCases(rows...))
		if e != nil {
			t.Fatal(e)
		}
		for _, c := range cases {
			if c.Result != platformPass {
				t.Errorf("%+v: %+v", r, c)
			}
		}
		return cases
	}
	replay(platformRule{Method: "GET", Literal: "/A.action", CaseSens: false},
		[3]string{"POSITIVE", "MATCH", "GET /x/a.ACTION?q=1"}, [3]string{"EVASION", "MATCH", "GET /x/%2561.action"}, [3]string{"EVASION", "MATCH", "GET /x/../A.action"},
		[3]string{"NEGATIVE", "NO_MATCH", "POST /a.action"}, [3]string{"NEGATIVE", "NO_MATCH", "GET /?f=/a.action"})
	replay(platformRule{Literal: "/A", Exact: true, CaseSens: true},
		[3]string{"POSITIVE", "MATCH", "PUT /A"}, [3]string{"NEGATIVE", "NO_MATCH", "GET /a"}, [3]string{"NEGATIVE", "NO_MATCH", "GET /A/"}, [3]string{"NEGATIVE", "NO_MATCH", "GET /A/b"})
	// A request the site blocks later is still judged by the new rule.
	c := replay(platformRule{Literal: "/A", CaseSens: true}, [3]string{"POSITIVE", "MATCH", "GET /A?q=evil"}, [3]string{"NEGATIVE", "NO_MATCH", "GET /b?q=evil"})
	if !c[0].SiteBlocks || !c[1].SiteBlocks {
		t.Fatalf("%+v", c)
	}
}

func TestPlatformContentReplayNeverGuesses(t *testing.T) {
	rule := platformCompile(&platformPackage{SignatureID: "SIG-1", SignatureVersion: 1, Rule: platformRule{Literal: "/A", CaseSens: true}})
	run := func(rules, directives string, f ...platformFixture) (map[string]string, []platformCase, string) {
		t.Helper()
		r, c, note, e := platformReplay(rules, directives, rule, "localhost", f)
		if e != nil {
			t.Fatal(e)
		}
		return r, c, note
	}
	neg := platformCases([3]string{"NEGATIVE", "NO_MATCH", "GET /b"})
	r, c, _ := run("SecRuleEngine On\nSecRule REQUEST_URI \"@contains /\" \"id:1,phase:1,deny,status:403\"\n", "", neg...)
	if r["NEGATIVE_REPLAY"] != platformInconclusive || c[0].Observed != platformNotRun {
		t.Fatalf("blocked before evaluation counted as no match: %v %+v", r, c)
	}
	r, _, _ = run(platformTestRules, "", platformCases([3]string{"POSITIVE", "MATCH", "GET /A"}, [3]string{"POSITIVE", "MATCH", "GET /b"}, [3]string{"POSITIVE", "MATCH", "GET /A"})...)
	if r["POSITIVE_REPLAY"] != platformFail || r["NEGATIVE_REPLAY"] != platformNotRun {
		t.Fatal(r)
	}
	for name, req := range map[string]map[string]any{"header": {"path": "/A", "user_agent": "x"}, "split": {"path": "/A HTTP/1.1\r\nX: y"}, "relative": {"path": "A"}, "conflict": {"path": "/A", "uri": "/b"}, "number": {"path": json.Number("1")}, "no path": {"method": "GET"}} {
		r, _, _ = run(platformTestRules, "", platformFixture{Type: "POSITIVE", Expected: "MATCH", Request: req})
		if r["POSITIVE_REPLAY"] != platformUnsupported {
			t.Errorf("%s: %v", name, r)
		}
	}
	// A rule id already used by the site is a failed load, not a pass.
	taken := strings.Split(strings.TrimPrefix(rule, `SecRule REQUEST_FILENAME "@contains /A" "`), ",")[0]
	r, _, note := run(platformTestRules+"SecRule ARGS \"@contains z\" \""+taken+",phase:2,pass,nolog\"\n", "", neg...)
	if r["COMPILE"] != platformFail || r["NEGATIVE_REPLAY"] != platformNotRun || note == "" {
		t.Fatalf("%v %q", r, note)
	}
	if _, _, _, e := platformReplay("SecNonsense\n", "", rule, "localhost", neg); e == nil {
		t.Fatal("broken site rules accepted")
	}
	// Replays must not write to the site's audit log.
	log := filepath.Join(t.TempDir(), "audit.log")
	run(platformTestRules+"SecAuditEngine On\nSecAuditLog "+log+"\n", "", platformCases([3]string{"POSITIVE", "MATCH", "GET /A?q=evil"})...)
	if b, _ := os.ReadFile(log); len(b) != 0 {
		t.Fatalf("audit log written: %s", b)
	}
}

func TestPlatformContentReplaysCapturedBundle(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{"main.conf": "SecRuleEngine On\nInclude extra.conf\n", "extra.conf": "SecAction \"id:5,phase:1,pass,nolog,setvar:tx.a=1\"\nSecRule TX:a \"@eq 1\" \"id:6,phase:2,deny,status:403,chain\"\n  SecRule ARGS \"@contains evil\" \"t:none\"\n"} {
		if e := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
	}
	snap := captureEffectiveRules(filepath.Join(dir, "main.conf"))
	if snap == nil || !rulebundle.Is(snap.Text) {
		t.Fatal("expected a captured bundle")
	}
	rule := platformCompile(&platformPackage{SignatureID: "SIG-1", SignatureVersion: 1, Rule: platformRule{Method: "GET", Literal: "/A"}})
	r, c, _, e := platformReplay(snap.Text, "SecRuleEngine DetectionOnly\n", rule, "localhost", platformCases([3]string{"POSITIVE", "MATCH", "GET /a?q=evil"}, [3]string{"NEGATIVE", "NO_MATCH", "GET /"}))
	if e != nil || r["POSITIVE_REPLAY"] != platformPass || r["NEGATIVE_REPLAY"] != platformPass || c[0].SiteBlocks {
		t.Fatal(r, c, e)
	}
}

func TestPlatformContentClientAddress(t *testing.T) {
	for _, u := range []string{"", "http://platform.example", "http://10.0.0.1", "http://localhost", "https://u:p@platform.example", "https://platform.example/x", "https://platform.example?a=1", "ftp://127.0.0.1", "//platform.example"} {
		if _, e := newPlatformClient(u, "t", "a", "", ""); e == nil {
			t.Errorf("%q accepted", u)
		}
	}
	for _, token := range []string{"", "a b", "a\nb"} {
		if _, e := newPlatformClient("https://platform.example", token, "a", "", ""); e == nil {
			t.Errorf("token %q accepted", token)
		}
	}
}

// Whole command against a stand-in platform: what is sent, and what is not.
func TestPlatformContentCommand(t *testing.T) {
	version, e := platformEngineVersion()
	if e != nil {
		t.Fatal(e)
	}
	f := newPlatformForge()
	f.engine = version
	pkg, sha := f.export(t)
	var posts []string
	var run map[string]any
	status, leaked := http.StatusOK, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-token" || r.Header.Get("X-Platform-Tenant") != "t1" || r.Header.Get("X-Platform-Service-Principal") != "svc" {
			w.WriteHeader(401)
			return
		}
		leaked = leaked || strings.Contains(r.URL.String(), "secret")
		var out any = map[string]any{}
		switch {
		case r.Method == "POST":
			posts = append(posts, r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
			if r.Header.Get("Idempotency-Key") == "" {
				status = 400
			}
			_ = json.NewDecoder(r.Body).Decode(&run)
			if status != 200 {
				w.WriteHeader(status)
				out = map[string]any{"error": "refused for secret-token"}
			}
		case strings.HasSuffix(r.URL.Path, "/corpora"):
			out = f.corpora(sha)
		default:
			out = pkg
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer srv.Close()
	dir := t.TempDir()
	rules, conf := filepath.Join(dir, "site.conf"), filepath.Join(dir, "config.json")
	if e := os.WriteFile(rules, []byte(platformTestRules), 0600); e != nil {
		t.Fatal(e)
	}
	write := func(mode string) {
		b, _ := json.Marshal(map[string]any{"engine_mode": mode, "policies": []any{map[string]any{"name": "p", "rules_path": "site.conf", "paranoia_level": 1}},
			"sites": []any{map[string]any{"name": "s", "listen": ":1", "hostnames": []string{"a.example"}, "policy": "p"}}})
		if e := os.WriteFile(conf, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("On")
	before, _ := os.ReadFile(conf)
	t.Setenv(platformTokenEnv, "secret-token")
	call := func(extra ...string) (map[string]any, error) {
		t.Helper()
		posts, run = nil, nil
		r, w, _ := os.Pipe()
		old := os.Stdout
		os.Stdout = w
		e := runPlatformContent(append([]string{"-config", conf, "-site", "s", "-platform", srv.URL, "-tenant", "t1", "-instance", "waf-1", "-principal", "svc", "-signer", f.pin(), "-export", sha}, extra...))
		os.Stdout = old
		_ = w.Close()
		b, _ := io.ReadAll(r)
		if strings.Contains(string(b), "secret") || e != nil && strings.Contains(e.Error(), "secret") {
			t.Fatal("token leaked")
		}
		var report map[string]any
		_ = json.Unmarshal(b, &report)
		return report, e
	}
	report, e := call()
	if e != nil || len(posts) != 0 || report["submitted"] != false || report["live_traffic_changed"] != false {
		t.Fatal(e, posts, report)
	}
	if report, e = call("-submit", "-environment", "lab-1"); e != nil || report["submitted"] != true {
		t.Fatal(e, report)
	}
	// Lab runs send only the labelled run, never results that count toward deployment.
	if len(posts) != 1 || posts[0] != "validation-runs" || run["evidence_class"] != platformEvidenceLab || run["results"].(map[string]any)["ROLLBACK_VERIFICATION"] != platformNotRun {
		t.Fatal(posts, run)
	}
	status = 409
	if report, e = call("-submit", "-environment", "lab-1"); e == nil || report["submitted"] != false {
		t.Fatal("refused submission reported as sent")
	}
	status = 200
	if after, _ := os.ReadFile(conf); !bytes.Equal(before, after) || leaked {
		t.Fatal("configuration changed or token in address")
	}
	for name, args := range map[string][]string{"product evidence off an installed WAF": {"-evidence", "product"}, "claimed class": {"-evidence", "production"}, "no label": {"-submit"}, "unknown site": {"-site", "x"}, "other signer": {"-signer", strings.Repeat("0", 64)}, "extra": {"x"}} {
		if _, e := call(args...); e == nil || len(posts) != 0 {
			t.Errorf("%s accepted (%v)", name, posts)
		}
	}
	if e := os.WriteFile(rules, []byte("Include missing.conf\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := call(); e == nil || !strings.Contains(e.Error(), "missing.conf") {
		t.Errorf("unreadable site rules: %v", e)
	}
	if e := os.WriteFile(rules, []byte(platformTestRules), 0600); e != nil {
		t.Fatal(e)
	}
	write("Off")
	if _, e := call(); e == nil {
		t.Error("replay accepted while inspection is off")
	}

	// Product evidence additionally sends the three individual results.
	c, e := newPlatformClient(srv.URL, "secret-token", "t1", "svc", "")
	if e != nil {
		t.Fatal(e)
	}
	posts = nil
	rep := &platformReport{Evidence: platformEvidenceProduct, RunID: "r", Results: map[string]string{"COMPILE": platformPass, "POSITIVE_REPLAY": platformUnsupported, "NEGATIVE_REPLAY": platformPass}}
	if e = platformSubmit(c, &platformPackage{ExportSHA: sha}, &platformCorpus{}, rep, "waf-1", "prod", time.Now()); e != nil || strings.Join(posts, " ") != "validation-runs validation-results validation-results validation-results" {
		t.Fatal(e, posts)
	}
	// The token is never forwarded to another host.
	redirect := httptest.NewServer(http.RedirectHandler(srv.URL, http.StatusTemporaryRedirect))
	defer redirect.Close()
	c.base = redirect.URL
	if _, e = c.call("GET", "/", nil, ""); e == nil {
		t.Error("redirect followed")
	}
}

// platformStub serves one forged package the way the platform does.
func platformStub(t *testing.T, f *platformForge) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var out any
		pkg, sha := f.export(t)
		if out = pkg; strings.HasSuffix(r.URL.Path, "/corpora") {
			out = f.corpora(sha)
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// platformNode is a real standalone WAF: config on disk, included rules, a
// monitored backend, and the shipping admin routes with a durable journal.
func platformNode(t *testing.T, cfgPath string) *haTwoNode {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg, e := loadConfig(cfgPath)
	if e != nil {
		t.Fatal(e)
	}
	n := newNotifierBase(log)
	srv := &server{log: log, configPath: cfgPath, notify: n, ha: newHAEngine(log, n), metrics: newMetrics(), access: newAccessRing(32),
		matches: newMatchRing(32), syslog: newSyslogEngine(log), ai: &aiEngine{}, adminTLS: true}
	if e = srv.apply(cfg); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { srv.rt.Load().close() })
	if e = saveConfig(cfgPath, srv.rt.Load().cfg); e != nil {
		t.Fatal(e)
	}
	a := &adminServer{srv: srv, token: strings.Repeat("z", 40), sessions: newSessionStore(), loginLimiter: newLoginAttemptLimiter(), audit: newAuditLog(), log: log}
	if e = a.audit.configurePersistenceWithExpansion(filepath.Join(t.TempDir(), "admin-audit.jsonl"), nil, ""); e != nil {
		t.Fatal(e)
	}
	return &haTwoNode{a: a, cfgPath: cfgPath, dir: filepath.Dir(cfgPath)}
}

func platformNodeConfig(t *testing.T, rules map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range rules {
		if e := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
	}
	backend := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(backend.Close)
	hash, e := hashPassword("TwoNodePass#2026")
	if e != nil {
		t.Fatal(e)
	}
	cfg := defaultConfig()
	cfg.EngineMode = "On"
	cfg.Sites[0].Name, cfg.Sites[0].EngineMode, cfg.Sites[0].Listen, cfg.Sites[0].AIMode = "s", "On", "10.0.2.10:8443", "off"
	cfg.Nodes[0].Host = "127.0.0.1"
	cfg.Pools[0].Members[0].Port = backend.Listener.Addr().(*net.TCPAddr).Port
	cfg.Pools[0].Monitor.Type = "tcp"
	cfg.Policies[0].RulesPath = filepath.Join(dir, "main.conf")
	cfg.Users = []UserConfig{{AccountID: "acct_0000000000000000000000000000b002", Username: "adele", PasswordHash: hash, Role: roleAdmin}}
	path := filepath.Join(dir, "config.json")
	if e = saveConfig(path, cfg); e != nil {
		t.Fatal(e)
	}
	return path
}

func platformRun(t *testing.T, f *platformForge, cfgPath, base string, extra ...string) (platformReport, error) {
	t.Helper()
	_, sha := f.export(t)
	var report platformReport
	e := platformCommand(t, &report, append([]string{"-config", cfgPath, "-site", "s", "-platform", base, "-tenant", "t1", "-instance", "waf-1", "-signer", f.pin(), "-export", sha}, extra...)...)
	return report, e
}
func platformCommand(t *testing.T, out any, args ...string) error {
	t.Helper()
	t.Setenv(platformTokenEnv, "token")
	r, w, _ := os.Pipe()
	old := os.Stdout
	os.Stdout = w
	done := make(chan []byte)
	go func() { b, _ := io.ReadAll(r); done <- b }()
	e := runPlatformContent(args)
	os.Stdout = old
	_ = w.Close()
	_ = json.Unmarshal(<-done, out)
	return e
}

// platformImport does what the Policy Review screen does with the two files.
func platformImport(t *testing.T, n *haTwoNode, got *platformPrepared) *siteRuleVersion {
	t.Helper()
	rules, e := os.ReadFile(filepath.Join(got.Directory, got.RulesFile))
	if e != nil {
		t.Fatal(e)
	}
	report, e := os.ReadFile(filepath.Join(got.Directory, got.ReportFile))
	if e != nil {
		t.Fatal(e)
	}
	rt := n.a.srv.rt.Load()
	return &siteRuleVersion{Current: ruleSnapshot{got.RulesSHA, string(rules)}, Previous: rt.ruleSnapshots["s"], ContextSHA: ruleContext(rt.cfg, rt.cfg.Sites[0]), ReportSHA: got.ReportSHA, Report: string(report), Action: "update"}
}

func TestPlatformContentPrepareReviewApplyRestartRollback(t *testing.T) {
	version, e := platformEngineVersion()
	if e != nil {
		t.Fatal(e)
	}
	f := newPlatformForge()
	f.engine = version
	srv := platformStub(t, f)
	cfgPath := platformNodeConfig(t, map[string]string{"main.conf": "SecRequestBodyAccess On\nInclude extra.conf", "extra.conf": "SecAction \"id:5,phase:1,pass,nolog\"\nSecRule ARGS \"@contains evil\" \"id:6,phase:2,deny,status:403,log\"\n"})
	n := platformNode(t, cfgPath)
	original := n.a.srv.rt.Load().ruleSnapshots["s"]
	before, _ := os.ReadFile(cfgPath)
	out := func(name string) string { return filepath.Join(t.TempDir(), name) }

	rep, e := platformRun(t, f, cfgPath, srv.URL, "-prepare", out("a"))
	if e != nil || rep.Prepared == nil || rep.Prepared.ChangedByRule != 1 || rep.Installed != 0 || rep.LiveChanged {
		t.Fatalf("%v %+v", e, rep)
	}
	first := rep.Prepared
	for _, name := range []string{first.RulesFile, first.ReportFile} {
		if st, e := os.Stat(filepath.Join(first.Directory, name)); e != nil || st.Mode().Perm() != 0600 {
			t.Fatal(e, st)
		}
	}
	if after, _ := os.ReadFile(cfgPath); !bytes.Equal(before, after) || n.a.srv.rt.Load().ruleSnapshots["s"] != original {
		t.Fatal("prepare changed the WAF")
	}
	// A second person repeating the command gets the same rules hash.
	if again, e := platformRun(t, f, cfgPath, srv.URL, "-prepare", out("b")); e != nil || again.Prepared.RulesSHA != first.RulesSHA {
		t.Fatal(e, "rules are not reproducible")
	}
	haTwoPublishAs(t, n, "adele", func(p *reviewPolicySet) { p.Sites[0].RuleVersion = platformImport(t, n, first) })
	v2 := n.a.srv.rt.Load().ruleSnapshots["s"]
	if v2.SHA != first.RulesSHA {
		t.Fatal("approved rules are not running")
	}
	b, _ := rulebundle.Decode(v2.Text)
	o, _ := rulebundle.Decode(original.Text)
	if !strings.HasPrefix(string(b.Files[b.Entry]), string(o.Files[o.Entry])) || strings.Count(string(b.Files[b.Entry]), "id:") != 1 {
		t.Fatal("site rules were altered")
	}

	// Installed: it can be checked again, but there is nothing to prepare.
	rep, e = platformRun(t, f, cfgPath, srv.URL)
	if e != nil || rep.Installed != 2 || rep.Results["COMPILE"] != platformPass || rep.Results["POSITIVE_REPLAY"] != platformPass {
		t.Fatalf("%v %+v", e, rep)
	}
	if _, e = platformRun(t, f, cfgPath, srv.URL, "-prepare", out("c")); e == nil || !strings.Contains(e.Error(), "already has exactly") {
		t.Fatal(e)
	}

	// A new version replaces the old rule instead of adding a second one.
	f.version = 3
	f.rule = strings.Replace(f.rule, "/A.action", "/B.action", 1)
	f.observe["uri_contains"] = "/B.action"
	f.fixtures[0]["f"] = map[string]any{"method": "GET", "path": "/b.action"}
	f.fixtures = append(f.fixtures, map[string]any{"t": "NEGATIVE", "e": "NO_MATCH", "f": map[string]any{"method": "GET", "path": "/a.action"}})
	rep, e = platformRun(t, f, cfgPath, srv.URL, "-prepare", out("d"))
	if e != nil || rep.Installed != 2 || rep.Prepared.ChangedByRule != 2 || rep.Prepared.PreviousSHA != v2.SHA {
		t.Fatalf("%v %+v", e, rep)
	}
	second := platformImport(t, n, rep.Prepared)
	haTwoPublishAs(t, n, "adele", func(p *reviewPolicySet) { p.Sites[0].RuleVersion = second })
	text := n.a.srv.rt.Load().ruleSnapshots["s"].Text
	b, _ = rulebundle.Decode(text)
	if entry := string(b.Files[b.Entry]); strings.Count(entry, "id:87") != 1 || !strings.Contains(entry, "rev:3") || strings.Contains(entry, "a.action") {
		t.Fatal(entry)
	}
	// The same files cannot be used again once the site has moved on.
	next, _ := cloneConfig(n.a.srv.rt.Load().cfg)
	next.Sites[0].RuleVersion = platformImport(t, n, first)
	if reviewRuleChanges(n.a.srv.rt.Load(), next) == nil {
		t.Fatal("outdated files accepted")
	}

	// Restart from disk, then roll back with the existing action.
	n = platformNode(t, cfgPath)
	if n.a.srv.rt.Load().ruleSnapshots["s"].Text != text {
		t.Fatal("approved rules lost on restart")
	}
	haTwoPublishAs(t, n, "adele", func(p *reviewPolicySet) {
		prior := *p.Sites[0].RuleVersion
		prior.Current, prior.Previous, prior.Action = prior.Previous, prior.Current, "rollback"
		p.Sites[0].RuleVersion = &prior
	})
	if n.a.srv.rt.Load().ruleSnapshots["s"] != v2 {
		t.Fatal("rollback did not restore the previous rules")
	}
	f.version = 1
	if _, e = platformRun(t, f, cfgPath, srv.URL, "-prepare", out("e")); e == nil || !strings.Contains(e.Error(), "already has version 2") {
		t.Fatal(e)
	}
}

func TestPlatformContentPrepareRefusals(t *testing.T) {
	version, _ := platformEngineVersion()
	f := newPlatformForge()
	f.engine = version
	srv := platformStub(t, f)
	extra := "SecRule ARGS \"@contains evil\" \"id:6,phase:2,deny,status:403,log\"\n"
	cfg := platformNodeConfig(t, map[string]string{"main.conf": "Include extra.conf\n", "extra.conf": extra})
	refuse := func(name, cfg, dir, want string) {
		t.Helper()
		rep, e := platformRun(t, f, cfg, srv.URL, "-prepare", dir)
		if e == nil || !strings.Contains(e.Error(), want) || rep.Prepared != nil {
			t.Errorf("%s: %v %+v", name, e, rep.Prepared)
		}
	}
	taken := t.TempDir()
	keep := filepath.Join(taken, "rules.bundle")
	if e := os.WriteFile(keep, []byte("mine"), 0600); e != nil {
		t.Fatal(e)
	}
	refuse("existing folder", cfg, taken, "new folder")
	if b, _ := os.ReadFile(keep); string(b) != "mine" {
		t.Fatal("existing file changed")
	}
	dir := filepath.Join(t.TempDir(), "x")
	refuse("simple rules", platformNodeConfig(t, map[string]string{"main.conf": platformTestRules}), dir, "simple rule format")
	good := f.fixtures
	f.fixtures = append(append([]map[string]any{}, good...), map[string]any{"t": "EVASION", "e": "MATCH", "f": map[string]any{"method": "GET", "path": "/other"}})
	refuse("failed evasion", cfg, dir, "is FAIL")
	f.fixtures[2] = map[string]any{"t": "EDGE", "e": "MATCH", "f": map[string]any{"method": "GET", "path": "/a.action", "header": "x"}}
	refuse("untestable edge case", cfg, dir, "is UNSUPPORTED")
	f.fixtures = good
	// Whatever the rule text says, a changed blocking decision is never prepared.
	site, e := platformLoadSite(cfg, "s", version)
	if e != nil {
		t.Fatal(e)
	}
	p := &platformPackage{SignatureID: "SIG-1", SignatureVersion: 1, Rule: platformRule{Literal: "/a"}}
	blocking := strings.Replace(platformCompile(p), ",pass,", ",deny,", 1)
	corpus := &platformCorpus{SHA: strings.Repeat("a", 64), Fixtures: platformCases([3]string{"POSITIVE", "MATCH", "GET /a"})}
	if _, e = platformPrepare(dir, p, site, site.Snapshot.Text, "", 0, blocking, "", corpus, map[string]string{"COMPILE": platformPass}, []platformCase{{Result: platformPass}}); e == nil || !strings.Contains(e.Error(), "blocking decision") {
		t.Errorf("blocking rule: %v", e)
	}
	if _, e := os.Stat(dir); !os.IsNotExist(e) {
		t.Fatal("a refused run left files behind")
	}

	// Blocks left by an earlier version are recognised only when untouched.
	snap := captureEffectiveRules(filepath.Join(filepath.Dir(cfg), "main.conf"))
	rule := platformCompile(&platformPackage{SignatureID: "SIG-1", SignatureVersion: 4, Rule: platformRule{Method: "GET", Literal: "/a"}})
	id := platformRuleID(rule)
	with, e := platformAddBlock(snap.Text, rule, "")
	if e != nil || snap.SHA != site.Snapshot.SHA {
		t.Fatal(e)
	}
	if clean, old, v, e := platformOwnBlock(with, "SIG-1", id); e != nil || v != 4 || old != rule || clean != snap.Text {
		t.Fatal(v, e, "rules not restored exactly")
	}
	if _, _, _, e = platformOwnBlock(with, "SIG-2", id); e == nil {
		t.Error("another signature's block replaced")
	}
	for name, edit := range map[string][2]string{"blocking": {",pass,", ",deny,"}, "extra rule": {"# platform-content end", "SecAction \"id:9,phase:1,pass,nolog\"\n# platform-content end"}, "no end": {"# platform-content end", "# removed"}} {
		b, _ := rulebundle.Decode(with)
		b.Files[b.Entry] = []byte(strings.Replace(string(b.Files[b.Entry]), edit[0], edit[1], 1))
		text, e := rulebundle.Encode(b)
		if e != nil {
			t.Fatal(e)
		}
		if _, _, _, e = platformOwnBlock(text, "SIG-1", id); e == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func platformRollback(p *reviewPolicySet) {
	prior := *p.Sites[0].RuleVersion
	prior.Current, prior.Previous, prior.Action = prior.Previous, prior.Current, "rollback"
	p.Sites[0].RuleVersion = &prior
}

// Report back, rollback proof and removal against a listening WAF, its real
// console routes, and a platform that records what it is told.
func TestPlatformContentReadbackProofAndRemoval(t *testing.T) {
	version, e := platformEngineVersion()
	if e != nil {
		t.Fatal(e)
	}
	f := newPlatformForge()
	f.engine = version
	artifact := func() string {
		p, e := f.verify(t, f.pin())
		if e != nil {
			t.Fatal(e)
		}
		return reviewHash([]byte(platformCompile(p)))
	}
	var posts []string
	var last map[string]any
	ended, bound := "", ""
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pkg, sha := f.export(t)
		var out any = pkg
		switch {
		case r.Method == http.MethodPost:
			last = nil
			_ = json.NewDecoder(r.Body).Decode(&last)
			posts = append(posts, r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
			out = map[string]any{}
		case strings.HasSuffix(r.URL.Path, "/corpora"):
			out = f.corpora(sha)
		case strings.HasSuffix(r.URL.Path, "/signatures/SIG-1"):
			row := func(id, instance, export string) map[string]any {
				return map[string]any{"deployment_id": id, "signature_version": f.version, "product_instance_id": instance, "desired_state": "ENABLED_DETECT",
					"product_binding": map[string]any{"export_sha256": export, "product_artifact_sha256": bound}}
			}
			out = map[string]any{"deployments": []any{row("DEP-1", "waf-1", sha), row("DEP-other-waf", "waf-2", sha), row("DEP-other-package", "waf-1", strings.Repeat("0", 64)),
				map[string]any{"deployment_id": "DEP-unbound", "signature_version": f.version, "product_instance_id": "waf-1", "desired_state": "STAGED", "product_binding": nil}}}
		case ended != "":
			pkg["lifecycle"] = map[string]any{"state": ended}
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer platform.Close()
	bound = artifact()

	cfgPath := platformNodeConfig(t, map[string]string{"main.conf": "SecRequestBodyAccess On\nInclude extra.conf", "extra.conf": "SecRule ARGS \"@contains evil\" \"id:6,phase:2,deny,status:403,log\"\n"})
	free, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	listen := free.Addr().String()
	_ = free.Close()
	cfg, e := loadConfig(cfgPath)
	if e != nil {
		t.Fatal(e)
	}
	cfg.Sites[0].Listen = listen
	if e = saveConfig(cfgPath, cfg); e != nil {
		t.Fatal(e)
	}
	n := platformNode(t, cfgPath)
	n.a.srv.listenMgr = newListenerManager(n.a.srv, n.a.srv.log)
	n.a.srv.listenMgr.startAll(n.a.srv.rt.Load().cfg)
	t.Cleanup(func() { _ = n.a.srv.listenMgr.shutdown(context.Background()) })
	console := httptest.NewTLSServer(n.a.handler())
	defer console.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if e = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: console.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv(platformAdminTokenEnv, n.a.token)
	old := platformIsInstalled
	platformIsInstalled = func(string) bool { return true }
	t.Cleanup(func() { platformIsInstalled = old })

	original := n.a.srv.rt.Load().ruleSnapshots["s"]
	out := func(name string) string { return filepath.Join(t.TempDir(), name) }
	readback := func(id string, extra ...string) (platformReadback, error) {
		t.Helper()
		posts = nil
		_, sha := f.export(t)
		var got platformReadback
		e := platformCommand(t, &got, append([]string{"-config", cfgPath, "-site", "s", "-platform", platform.URL, "-tenant", "t1", "-instance", "waf-1", "-signer", f.pin(), "-export", sha,
			"-deployment", id, "-admin", console.URL, "-admin-ca", ca}, extra...)...)
		return got, e
	}
	send := []string{"-submit", "-evidence", "product"}
	prove := func(dir string, extra ...string) (platformReport, error) {
		t.Helper()
		posts = nil
		return platformRun(t, f, cfgPath, platform.URL, append([]string{"-rollback-proof", dir, "-probe", "http://" + listen, "-admin", console.URL, "-admin-ca", ca}, extra...)...)
	}
	refused := func(name string, e error, want string) {
		t.Helper()
		if e == nil || !strings.Contains(e.Error(), want) || len(posts) != 0 {
			t.Errorf("%s: %v (sent %v)", name, e, posts)
		}
	}

	// Before the rule is applied.
	got, e := readback("DEP-1", send...)
	if e != nil || got.Actual != "NOT_IMPORTED" || !got.Reported || last["actual_state"] != "NOT_IMPORTED" || last["actual_product_artifact_sha256"] != nil {
		t.Fatalf("%v %+v %v", e, got, last)
	}
	for id, want := range map[string]string{"DEP-none": "no such deployment", "DEP-other-waf": "another WAF, package or rule", "DEP-other-package": "another WAF, package or rule", "DEP-unbound": "product_binding"} {
		_, e = readback(id, send...)
		refused(id, e, want)
	}
	_, e = readback("DEP-1", "-submit")
	refused("lab report", e, "only the installed WAF")
	proof := filepath.Join(t.TempDir(), "proof")
	rep, e := prove(proof)
	if e != nil || rep.Proof == nil || rep.Proof.Stage != "before" || rep.Proof.Logged || rep.Results["ROLLBACK_VERIFICATION"] != platformNotRun {
		t.Fatalf("%v %+v", e, rep)
	}
	_, e = prove(proof)
	refused("rule not applied yet", e, "not live yet")

	// Apply it.
	rep, e = platformRun(t, f, cfgPath, platform.URL, "-prepare", out("a"))
	if e != nil {
		t.Fatal(e)
	}
	haTwoPublishAs(t, n, "adele", func(p *reviewPolicySet) { p.Sites[0].RuleVersion = platformImport(t, n, rep.Prepared) })
	if got, e = readback("DEP-1"); e != nil || got.Actual != "ENABLED_DETECT" || got.Reported || len(posts) != 0 {
		t.Fatalf("%v %+v %v", e, got, posts)
	}
	if got, e = readback("DEP-1", send...); e != nil || !got.Reported || strings.Join(posts, " ") != "actual" || last["actual_state"] != "ENABLED_DETECT" ||
		last["actual_product_artifact_sha256"] != bound || last["active_ruleset_sha256"] != n.a.srv.rt.Load().ruleSnapshots["s"].SHA {
		t.Fatalf("%v %+v %v", e, got, last)
	}
	_, e = prove(out("late"))
	refused("proof started late", e, "must start before")
	_, e = prove(proof, "-submit", "-environment", "test-1")
	refused("nothing to send yet", e, "nothing to send")
	if st, _ := platformReadStage(proof, "live"); st == nil || !st.Logged {
		t.Fatalf("live step not recorded: %+v", st)
	}
	_, e = prove(proof)
	refused("still live", e, "still live")

	// A withdrawn package can no longer be checked, but what runs is still reported.
	ended = "REVOKED"
	if got, e = readback("DEP-1", send...); e != nil || got.Actual != "ENABLED_DETECT" || !strings.Contains(got.Package, "REVOKED") {
		t.Fatalf("%v %+v", e, got)
	}
	posts = nil
	_, e = platformRun(t, f, cfgPath, platform.URL)
	refused("withdrawn package", e, "not published")
	ended = ""

	// Saved rules that the running WAF has not loaded prove nothing.
	disk, e := os.ReadFile(cfgPath)
	if e != nil {
		t.Fatal(e)
	}
	cfg, _ = loadConfig(cfgPath)
	swapped := *cfg.Sites[0].RuleVersion
	swapped.Current, swapped.Previous, swapped.Action = swapped.Previous, swapped.Current, "rollback"
	cfg.Sites[0].RuleVersion = &swapped
	if e = saveConfig(cfgPath, cfg); e != nil {
		t.Fatal(e)
	}
	_, e = readback("DEP-1", send...)
	refused("saved but not running", e, "not the saved rules")
	_, e = prove(proof)
	refused("rolled back only on disk", e, "not the saved rules")
	if e = os.WriteFile(cfgPath, disk, 0600); e != nil {
		t.Fatal(e)
	}

	// Roll back, restart state from the same config, and finish the proof.
	haTwoPublishAs(t, n, "adele", platformRollback)
	if got, e = readback("DEP-1", send...); e != nil || got.Actual != "ROLLED_BACK" || last["actual_state"] != "ROLLED_BACK" {
		t.Fatalf("%v %+v", e, got)
	}
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()
	_, e = prove(proof, "-probe", other.URL)
	refused("request went somewhere else", e, "did not reach this site")
	for range 2 { // a second run only checks again and resends
		rep, e = prove(proof, "-submit", "-environment", "test-1")
		if e != nil || rep.Proof.Stage != "after" || rep.Proof.Result != platformPass || rep.Results["ROLLBACK_VERIFICATION"] != platformPass || posts[0] != "validation-runs" {
			t.Fatalf("%v %+v %v", e, rep, posts)
		}
	}
	if n.a.srv.rt.Load().ruleSnapshots["s"] != original {
		t.Fatal("original rules not restored")
	}
	_, e = prove(proof, "-evidence", "lab", "-probe", "ftp://x:1")
	refused("bad probe address", e, "-probe must be")
	f.version = 3
	_, e = prove(proof)
	refused("another package", e, "another package")
	f.version = 2

	// A rollback that does not restore the original rules fails, for good.
	failed := filepath.Join(t.TempDir(), "failed")
	if _, e = prove(failed); e != nil {
		t.Fatal(e)
	}
	rep, e = platformRun(t, f, cfgPath, platform.URL, "-prepare", out("b"))
	if e != nil {
		t.Fatal(e)
	}
	haTwoPublishAs(t, n, "adele", func(p *reviewPolicySet) { p.Sites[0].RuleVersion = platformImport(t, n, rep.Prepared) })
	if _, e = prove(failed); e != nil {
		t.Fatal(e)
	}
	installed := n.a.srv.rt.Load().ruleSnapshots["s"]

	// A newer, unrelated change lands after the platform rule.
	edit := func(text string, change func(string) string) *siteRuleVersion {
		t.Helper()
		b, e := rulebundle.Decode(text)
		if e != nil {
			t.Fatal(e)
		}
		b.Files[b.Entry] = []byte(change(string(b.Files[b.Entry])))
		next, e := rulebundle.Encode(b)
		if e != nil {
			t.Fatal(e)
		}
		site, e := platformLoadSite(cfgPath, "s", version)
		if e != nil {
			t.Fatal(e)
		}
		wire, _ := platformWire(map[string]any{"path": "/"}, site.Host)
		prepared, e := platformReview(out("edit"), site, ruleSnapshot{SHA: reviewHash([]byte(next)), Text: next}, 77, "", "", []string{wire}, strings.Repeat("a", 64))
		if e != nil {
			t.Fatal(e)
		}
		return platformImport(t, n, prepared)
	}
	tail := "SecRule ARGS:x \"@streq y\" \"id:77,phase:1,pass,log\"\n"
	change := edit(installed.Text, func(s string) string { return s + tail })
	haTwoPublishAs(t, n, "adele", func(p *reviewPolicySet) { p.Sites[0].RuleVersion = change })
	if got, e = readback("DEP-1"); e != nil || got.Actual != "ENABLED_DETECT" {
		t.Fatalf("under a newer change: %v %+v", e, got)
	}

	// Take out just that rule, without the platform.
	var removal platformRemoval
	posts = nil
	remove := func(id, dir string, extra ...string) error {
		return platformCommand(t, &removal, append([]string{"-config", cfgPath, "-site", "s", "-remove", id, "-prepare", dir}, extra...)...)
	}
	refused("another signature", remove("SIG-2", out("x")), "no platform rule")
	refused("mixed options", remove("SIG-1", out("x"), "-submit"), "nothing else")
	if e = remove("SIG-1", out("c")); e != nil || removal.Removed != 2 || removal.Prepared.ChangedByRule != 1 {
		t.Fatalf("%v %+v", e, removal)
	}
	haTwoPublishAs(t, n, "adele", func(p *reviewPolicySet) { p.Sites[0].RuleVersion = platformImport(t, n, removal.Prepared) })
	now, _ := rulebundle.Decode(n.a.srv.rt.Load().ruleSnapshots["s"].Text)
	first, _ := rulebundle.Decode(original.Text)
	if string(now.Files[now.Entry]) != string(first.Files[first.Entry])+"\n"+tail {
		t.Fatalf("removal touched other rules: %q", now.Files[now.Entry])
	}
	if got, e = readback("DEP-1"); e != nil || got.Actual != "ROLLED_BACK" {
		t.Fatalf("after removal: %v %+v", e, got)
	}
	rep, e = prove(failed, "-submit", "-environment", "test-1")
	if e != nil || rep.Results["ROLLBACK_VERIFICATION"] != platformFail || last == nil {
		t.Fatalf("%v %+v", e, rep)
	}
	_, e = prove(failed)
	refused("failed proof reused", e, "already failed")

	// Consoles that cannot be believed.
	t.Setenv(platformAdminTokenEnv, "wrong")
	_, e = readback("DEP-1", send...)
	refused("wrong console token", e, "WAF console answered 401")
	t.Setenv(platformAdminTokenEnv, n.a.token)
	was := buildCommit
	status := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"version": buildVersion, "commit": was + "x", "sites": []any{}})
	}))
	defer status.Close()
	_, e = readback("DEP-1", append(send, "-admin", status.URL, "-admin-ca", "")...)
	refused("another build", e, "different build")
}
