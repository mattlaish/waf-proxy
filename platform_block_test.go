package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"waf-proxy/internal/rulebundle"

	"github.com/corazawaf/coraza/v3"
	txhttp "github.com/corazawaf/coraza/v3/http"
)

func platformBlockPackage() *platformPackage {
	return &platformPackage{SignatureID: "SIG-1", SignatureVersion: 1, Rule: platformRule{Method: "GET", Literal: "/a"}}
}

func TestPlatformBlockRuleAndReplay(t *testing.T) {
	// A path that looks like rule actions must not change what the rule does.
	tricky := &platformPackage{SignatureID: "SIG-1", SignatureVersion: 1, Rule: platformRule{Literal: "/id:5,rev:1,phase:1,pass,msg:'x"}}
	for _, p := range []*platformPackage{platformBlockPackage(), tricky} {
		log, block := platformCompile(p), platformCompileBlock(p)
		if platformBlocks(log) || !platformBlocks(block) || platformRuleID(log) != platformRuleID(block) || platformRuleID(log) != platformSignatureRuleID("SIG-1") || strings.Contains(block, "deny") && log == block {
			t.Fatal(log, block)
		}
	}
	block := platformCompileBlock(platformBlockPackage())
	run := func(rules, directives, rule string, rows ...[3]string) (map[string]string, []platformCase, error) {
		r, c, _, e := platformReplay(rules, directives, rule, "localhost", platformCases(rows...))
		return r, c, e
	}
	r, c, e := run(platformTestRules, "", block, [3]string{"POSITIVE", "MATCH", "GET /a"}, [3]string{"POSITIVE", "MATCH", "GET /a?q=evil"}, [3]string{"NEGATIVE", "NO_MATCH", "GET /b"}, [3]string{"NEGATIVE", "NO_MATCH", "GET /b?q=evil"})
	if e != nil || r["POSITIVE_REPLAY"] != platformPass || r["NEGATIVE_REPLAY"] != platformPass {
		t.Fatal(e, r, c)
	}
	if !c[0].NewlyBlocked || c[0].SiteBlocks || c[1].NewlyBlocked || !c[1].SiteBlocks || c[2].NewlyBlocked || c[3].NewlyBlocked || !c[3].SiteBlocks {
		t.Fatalf("%+v", c)
	}
	// A request it should leave alone, but blocks, is a failure.
	if r, _, e = run(platformTestRules, "", block, [3]string{"NEGATIVE", "NO_MATCH", "GET /a"}); e != nil || r["NEGATIVE_REPLAY"] != platformFail {
		t.Fatal(e, r)
	}
	// Matching without stopping the request is not a pass.
	if r, c, e = run(platformTestRules, "SecRuleEngine DetectionOnly", block, [3]string{"POSITIVE", "MATCH", "GET /a"}); e != nil || r["POSITIVE_REPLAY"] != platformFail || !strings.Contains(c[0].Note, "did not stop") {
		t.Fatal(e, r, c)
	}
	if r, _, e = run("SecRuleEngine On\nSecRule REQUEST_URI \"@contains /\" \"id:1,phase:1,deny,status:403\"\n", "", block, [3]string{"POSITIVE", "MATCH", "GET /a"}); e != nil || r["POSITIVE_REPLAY"] != platformInconclusive {
		t.Fatal(e, r)
	}
	// A log-only rule that turns out to block is still refused outright.
	if _, _, e = run(platformTestRules, "", strings.Replace(platformCompile(platformBlockPackage()), ",pass,", ",deny,", 1), [3]string{"POSITIVE", "MATCH", "GET /a"}); e == nil {
		t.Fatal("blocking result accepted for a log-only rule")
	}
}

func platformBlockBundle(t *testing.T) string {
	t.Helper()
	text, e := rulebundle.Encode(rulebundle.Bundle{Entry: "/r/main.conf", Files: map[string][]byte{"/r/main.conf": []byte("SecAction \"id:5,phase:1,pass,nolog\"")}, Globs: map[string][]string{}})
	if e != nil {
		t.Fatal(e)
	}
	return text
}

func TestPlatformBlockMarkersAndHash(t *testing.T) {
	base := platformBlockBundle(t)
	p, other := platformBlockPackage(), &platformPackage{SignatureID: "SIG-2", SignatureVersion: 1, Rule: platformRule{Literal: "/z"}}
	log, block := platformCompile(p), platformCompileBlock(p)
	add := func(text, rule, until string) string {
		t.Helper()
		out, e := platformAddBlock(text, rule, until)
		if e != nil {
			t.Fatal(e)
		}
		return out
	}
	until := "2027-01-04T00:00:00Z"
	blocked := add(base, block, until)
	if clean, old, v, e := platformOwnBlock(blocked, "SIG-1", platformRuleID(block)); e != nil || clean != base || old != block || v != 1 {
		t.Fatal(old, v, e)
	}
	if _, e := platformAddBlock(base, block, ""); e == nil {
		t.Error("blocking rule without a time limit")
	}
	if _, e := platformAddBlock(base, log, until); e == nil {
		t.Error("log-only rule with a time limit")
	}
	for name, edit := range map[string][2]string{"limit removed": {" until " + until, ""}, "limit altered": {until, "soon"}, "made log-only": {"deny,status:403", "pass"}, "other status": {"status:403", "status:200"}} {
		b, _ := rulebundle.Decode(blocked)
		b.Files[b.Entry] = []byte(strings.Replace(string(b.Files[b.Entry]), edit[0], edit[1], 1))
		text, _ := rulebundle.Encode(b)
		if _, _, _, e := platformOwnBlock(text, "SIG-1", platformRuleID(block)); e == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Platform rules never change the configuration hash; the site's own do.
	sha := func(text string) string {
		return platformSiteRulesSHA(ruleSnapshot{SHA: reviewHash([]byte(text)), Text: text})
	}
	both := add(add(base, log, ""), platformCompile(other), "")
	removed, _, _, _ := platformOwnBlock(both, "SIG-1", platformRuleID(log))
	again, _, _, _ := platformOwnBlock(removed, "SIG-2", platformRuleID(platformCompile(other)))
	for i, text := range []string{add(base, log, ""), blocked, both, removed, again, add(both, block, until)} {
		if sha(text) != sha(base) {
			t.Errorf("platform rule changed the configuration hash (%d)", i)
		}
	}
	b, _ := rulebundle.Decode(both)
	b.Files[b.Entry] = append(b.Files[b.Entry], "SecAction \"id:6,phase:1,pass,nolog\"\n"...)
	if text, _ := rulebundle.Encode(b); sha(text) == sha(base) {
		t.Error("a changed site rule kept the configuration hash")
	}
}

func TestPlatformBlockSwitchOnLimit(t *testing.T) {
	now := time.Date(2027, 1, 2, 15, 0, 0, 0, time.UTC)
	base := platformBlockBundle(t)
	p := platformBlockPackage()
	log, _ := platformAddBlock(base, platformCompile(p), "")
	block := func(until string) string {
		text, e := platformAddBlock(base, platformCompileBlock(p), until)
		if e != nil {
			t.Fatal(e)
		}
		return text
	}
	edit := func(text, old, new string) string {
		b, _ := rulebundle.Decode(text)
		changed := strings.Replace(string(b.Files[b.Entry]), old, new, 1)
		if changed == string(b.Files[b.Entry]) {
			t.Fatalf("%q not found", old)
		}
		b.Files[b.Entry] = []byte(changed)
		text, _ = rulebundle.Encode(b)
		return text
	}
	good, late := block("2027-01-04T00:00:00Z"), block("2027-01-02T15:00:00Z")
	for name, c := range map[string]struct {
		live, next string
		ok         bool
	}{
		"log-only":                  {base, log, true},
		"in time":                   {log, good, true},
		"too late":                  {log, late, false},
		"too far ahead":             {log, block("2027-02-04T00:00:00Z"), false},
		"impossible date":           {log, block("2027-13-41T00:00:00Z"), false},
		"already running":           {late, edit(late, "id:5,", "id:7,"), true},
		"removed after the limit":   {late, base, true},
		"log-only after the limit":  {late, log, true},
		"limit taken out":           {log, edit(late, " until 2027-01-02T15:00:00Z", ""), false},
		"marked log-only but deny":  {log, edit(log, ",pass,msg", ",deny,msg"), false},
		"deny hidden after log":     {base, edit(log, ",log,", ",log,deny,"), false},
		"extra rule in the block":   {base, edit(log, "# platform-content end", "SecAction \"id:9,phase:1,deny\"\n# platform-content end"), false},
		"block left open":           {base, edit(log, "# platform-content end", "# gone"), false},
		"running block was changed": {late, edit(late, "@contains /a", "@contains /"), false},
	} {
		if e := platformSwitchesOnBlocking(c.live, c.next, now); (e == nil) != c.ok {
			t.Errorf("%s: %v", name, e)
		}
	}
	day := platformApplyBefore(now, now.Add(30*24*time.Hour))
	if day != "2027-01-04T00:00:00Z" || platformApplyBefore(now.Add(3*time.Hour), now.Add(30*24*time.Hour)) != day || platformApplyBefore(now, now.Add(time.Hour)) != "2027-01-02T16:00:00Z" {
		t.Fatal(day)
	}
}

// permit signs what the platform answers for a blocking deployment.
func (f *platformForge) permit(t *testing.T, config string, edit func(pay, answer map[string]any)) map[string]any {
	t.Helper()
	p, e := f.verify(t, f.pin())
	if e != nil {
		t.Fatal(e)
	}
	corpus := f.corpora(p.ExportSHA)["corpora"].([]any)[0].(map[string]any)
	pay := map[string]any{"schema": platformPermitSchema, "permit_id": "DBP-1", "audience": map[string]any{"product_instance_id": "waf-1"}, "deployment_id": "DEP-B", "desired_state": "CANARY_BLOCK",
		"scope": map[string]any{"scope_type": "APPLICATION", "scope_ids": []any{"s"}}, "signature_id": p.SignatureID, "signature_version": p.SignatureVersion, "translation_id": p.TranslationID,
		"export_sha256": p.ExportSHA, "product_artifact_sha256": reviewHash([]byte(platformCompileBlock(p))), "target_engine": p.Engine, "target_engine_version": p.EngineVersion,
		"engine_config_sha256": config, "corpus_id": corpus["corpus_id"], "corpus_hash": corpus["corpus_hash"], "blocking_authorization": true,
		"expires_at": json.Number("4000000000.5")}
	answer := map[string]any{"state": "VALID", "reasons": []any{}, "desired_state": "CANARY_BLOCK"}
	if edit != nil {
		edit(pay, answer)
	}
	text := platformText(pay)
	answer["permit"] = map[string]any{"schema": platformPermitSchema, "canonical_json": text, "permit_sha256": reviewHash([]byte(text)), "signing": f.signing(text)}
	if sign, ok := answer["tamper"]; ok {
		delete(answer, "tamper")
		answer["permit"].(map[string]any)["canonical_json"] = strings.Replace(text, "DBP-1", sign.(string), 1)
	}
	return answer
}

func TestPlatformBlockPermit(t *testing.T) {
	f := newPlatformForge()
	p, e := f.verify(t, f.pin())
	if e != nil {
		t.Fatal(e)
	}
	value := func(m any) any { b, _ := json.Marshal(m); v, _ := platformDecode(b); return v }
	corpus, e := platformVerifyCorpus(value(f.corpora(p.ExportSHA)), p, "")
	if e != nil {
		t.Fatal(e)
	}
	config, artifact := strings.Repeat("c", 64), reviewHash([]byte(platformCompileBlock(p)))
	check := func(pin string, edit func(pay, answer map[string]any)) error {
		id, until, e := platformVerifyPermit(value(f.permit(t, config, edit)), p, "DEP-B", "waf-1", "s", artifact, config, corpus, map[string]bool{pin: true}, time.Unix(3e9, 0))
		if e == nil && (id != "DBP-1" || until.Unix() != 4000000000) {
			t.Fatal(id, until)
		}
		return e
	}
	if e = check(f.pin(), nil); e != nil {
		t.Fatal(e)
	}
	if check(strings.Repeat("0", 64), nil) == nil {
		t.Error("unknown signer accepted")
	}
	set := func(k string, v any) func(pay, answer map[string]any) {
		return func(pay, _ map[string]any) { pay[k] = v }
	}
	scope := func(kind string, ids ...any) func(pay, answer map[string]any) {
		return set("scope", map[string]any{"scope_type": kind, "scope_ids": ids})
	}
	for name, edit := range map[string]func(pay, answer map[string]any){
		"taken back":    func(_, a map[string]any) { a["state"] = "INVALID"; a["reasons"] = []any{"cancelled"} },
		"no state":      func(_, a map[string]any) { delete(a, "state") },
		"state differs": func(_, a map[string]any) { a["desired_state"] = "ENABLED_BLOCK" },
		"altered":       func(_, a map[string]any) { a["tamper"] = "DBP-2" },
		"other WAF":     set("audience", map[string]any{"product_instance_id": "waf-2"}),
		"other site":    scope("APPLICATION", "other"),
		"several sites": scope("APPLICATION", "s", "other"),
		"whole WAF":     scope("PRODUCT_INSTANCE", "s"),
		"log-only state": func(pay, a map[string]any) {
			pay["desired_state"], a["desired_state"] = "ENABLED_DETECT", "ENABLED_DETECT"
		},
		"not authorized":    set("blocking_authorization", "true"),
		"expired":           set("expires_at", 3e9),
		"no expiry":         set("expires_at", nil),
		"other kind":        set("schema", "x"),
		"other deployment":  set("deployment_id", "DEP-C"),
		"other package":     set("export_sha256", strings.Repeat("0", 64)),
		"other signature":   set("signature_id", "SIG-9"),
		"other version":     set("signature_version", 9),
		"other translation": set("translation_id", "TR-9"),
		"other engine":      set("target_engine_version", "1.0.0"),
		"log-only rule":     set("product_artifact_sha256", reviewHash([]byte(platformCompile(p)))),
		"other config":      set("engine_config_sha256", strings.Repeat("d", 64)),
		"other test set":    set("corpus_hash", strings.Repeat("d", 64)),
	} {
		if check(f.pin(), edit) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// platformBackdate moves one recorded change into the past, as if it had been
// applied then.
func platformBackdate(t *testing.T, n *haTwoNode, version string, age time.Duration) {
	t.Helper()
	path := filepath.Join(n.cfgPath+".policy-review", version+".outcome.json")
	var out reviewOutcome
	b, e := os.ReadFile(path)
	if e != nil || json.Unmarshal(b, &out) != nil {
		t.Fatal(e)
	}
	out.At = time.Now().UTC().Add(-age)
	b, _ = json.Marshal(out)
	if e = os.WriteFile(path, b, 0600); e != nil {
		t.Fatal(e)
	}
}

// The whole way from a log-only rule to a blocking one and back, on a listening
// WAF with its real console routes, journal and security history.
func TestPlatformBlockLifecycle(t *testing.T) {
	version, e := platformEngineVersion()
	if e != nil {
		t.Fatal(e)
	}
	f := newPlatformForge()
	f.engine = version
	pkg, e := f.verify(t, f.pin())
	if e != nil {
		t.Fatal(e)
	}
	blockRule := platformCompileBlock(pkg)
	cfgPath := platformNodeConfig(t, map[string]string{"main.conf": "SecRequestBodyAccess On\nInclude extra.conf", "extra.conf": "SecRule ARGS \"@contains evil\" \"id:6,phase:2,deny,status:403,log\"\n"})
	var config string
	var permitEdit func(pay, answer map[string]any)
	var runs []map[string]any
	var actual map[string]any
	desired, asked := "CANARY_BLOCK", 0
	platform := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		export, sha := f.export(t)
		var out any = export
		switch {
		case r.Method == http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if strings.HasSuffix(r.URL.Path, "/validation-runs") {
				runs = append(runs, body)
			} else if strings.HasSuffix(r.URL.Path, "/actual") {
				actual = body
			}
			out = map[string]any{}
		case strings.HasSuffix(r.URL.Path, "/corpora"):
			out = f.corpora(sha)
		case strings.HasSuffix(r.URL.Path, "/DEP-B/block-permit") && r.URL.Query().Get("product_instance_id") == "waf-1":
			asked++
			out = f.permit(t, config, permitEdit)
		case strings.HasSuffix(r.URL.Path, "/signatures/SIG-1"):
			row := func(id, state, rule string) map[string]any {
				return map[string]any{"deployment_id": id, "signature_version": f.version, "product_instance_id": "waf-1", "desired_state": state,
					"product_binding": map[string]any{"export_sha256": sha, "product_artifact_sha256": reviewHash([]byte(rule))}}
			}
			out = map[string]any{"deployments": []any{row("DEP-B", desired, blockRule), row("DEP-L", "ENABLED_DETECT", platformCompile(pkg))}}
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer platform.Close()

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
	w := haTwoReq(t, n.a.handler(), "POST", "/api/login", "", map[string]string{"username": "adele", "password": "TwoNodePass#2026"})
	var login struct {
		Token string `json:"token"`
	}
	if _ = json.Unmarshal(w.Body.Bytes(), &login); login.Token == "" {
		t.Fatal(w.Body)
	}
	t.Setenv(platformAdminTokenEnv, login.Token)
	old := platformIsInstalled
	platformIsInstalled = func(string) bool { return true }
	t.Cleanup(func() { platformIsInstalled = old })

	dir := t.TempDir()
	out := func(name string) string { return filepath.Join(dir, name) }
	run := func(extra ...string) (platformReport, error) {
		t.Helper()
		return platformRun(t, f, cfgPath, platform.URL, extra...)
	}
	onConsole := []string{"-admin", console.URL, "-admin-ca", ca}
	prepare := func(name string, extra ...string) (platformReport, error) {
		t.Helper()
		asked = 0
		rep, e := run(append(append([]string{"-block", "-prepare", out(name), "-permit", "DEP-B"}, onConsole...), extra...)...)
		if _, missing := os.Stat(out(name)); (e == nil) != (missing == nil) {
			t.Errorf("%s: %v, files written: %v", name, e, missing == nil)
		}
		return rep, e
	}
	refused := func(name, want string, extra ...string) platformReport {
		t.Helper()
		rep, e := prepare("no "+name, extra...)
		if e == nil || !strings.Contains(e.Error(), want) || rep.Prepared != nil {
			t.Errorf("%s: %v", name, e)
		}
		return rep
	}
	publish := func(p *platformPrepared) string {
		t.Helper()
		return haTwoPublishAs(t, n, "adele", func(x *reviewPolicySet) { x.Sites[0].RuleVersion = platformImport(t, n, p) })
	}
	get := func(path string) int {
		t.Helper()
		resp, e := http.Get("http://" + listen + path)
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	live := func() ruleSnapshot { return n.a.srv.rt.Load().ruleSnapshots["s"] }
	original := live()

	// Combinations that make no sense are refused before anything is read.
	for name, args := range map[string][]string{"no permit": append([]string{"-block", "-prepare", out("x")}, onConsole...), "no console": {"-block", "-prepare", out("x"), "-permit", "DEP-B"},
		"permit for log-only": append([]string{"-prepare", out("x"), "-permit", "DEP-B"}, onConsole...), "sending too": append([]string{"-block", "-prepare", out("x"), "-permit", "DEP-B", "-submit", "-environment", "e"}, onConsole...)} {
		if _, e = run(args...); e == nil || !strings.Contains(e.Error(), "-permit") {
			t.Errorf("%s: %v", name, e)
		}
	}
	// Testing the blocking form needs nothing live, and says what it tested.
	rep, e := run("-block", "-submit", "-environment", "test-1", "-evidence", "product")
	if e != nil || rep.Enforcement != "BLOCK" || !rep.Cases[0].NewlyBlocked || len(runs) != 1 || runs[0]["enforcement"] != "BLOCK" || runs[0]["product_artifact_sha256"] != reviewHash([]byte(blockRule)) {
		t.Fatalf("%v %+v %v", e, rep, runs)
	}
	config = rep.EngineConfig
	if rep, e = run("-submit", "-environment", "test-1"); e != nil || rep.Enforcement != "LOG" || len(runs) != 2 || runs[1]["enforcement"] != nil || rep.EngineConfig != config {
		t.Fatalf("%v %+v %v", e, rep, runs)
	}
	refused("not live", "not live as log-only")

	if rep, e = run("-prepare", out("log")); e != nil || rep.Prepared.NewlyBlocked != 0 || rep.Prepared.ApplyBefore != "" {
		t.Fatal(e)
	}
	logged := publish(rep.Prepared)
	logOnly := live()
	if rep, e = run("-block"); e != nil || rep.EngineConfig != config {
		t.Fatal(e, "the configuration hash changed when the rule was applied")
	}
	refused("too early", "7 days first")
	platformBackdate(t, n, logged, 7*24*time.Hour-time.Minute)
	refused("a minute short", "7 days first")
	platformBackdate(t, n, logged, 8*24*time.Hour)
	refused("no history", "off, unavailable or busy")

	history := r6Open(t, filepath.Join(t.TempDir(), "history"))
	history.syncIngress.Store(true)
	n.a.srv.securityHistory = history
	refused("young history", "does not reach back")
	history.recordAccess(accessRec{Site: "s", Status: 200, At: time.Now().Add(-9 * 24 * time.Hour), Method: "GET"})
	if get("/a.action") == http.StatusForbidden || get("/other") == http.StatusForbidden {
		t.Fatal("log-only rule blocked")
	}
	rep = refused("unseen requests", "logged 1 real request")
	if rep.Blocking == nil || rep.Blocking.Logged != 1 || len(rep.Blocking.Newest) != 1 || rep.Blocking.Newest[0].Method != "GET" || rep.Blocking.Newest[0].Blocked || rep.Blocking.Newest[0].RequestID == "" || asked != 0 {
		t.Fatalf("%+v asked %d", rep.Blocking, asked)
	}
	refused("wrong count", "logged 1 real request", "-accept-logged", "2")
	history.dropped.Add(1)
	refused("lost entries", "lost entries", "-accept-logged", "1")
	history.dropped.Store(0)
	t.Setenv(platformAdminTokenEnv, n.a.token)
	refused("static token", "signed-in", "-accept-logged", "1")
	t.Setenv(platformAdminTokenEnv, login.Token)
	permitEdit = func(_, a map[string]any) {
		a["state"] = "INVALID"
		a["reasons"] = []any{"the BLOCK approval has expired"}
	}
	refused("no longer permitted", "approval has expired", "-accept-logged", "1")
	permitEdit = nil
	f.fixtures = append(f.fixtures, map[string]any{"t": "NEGATIVE", "e": "NO_MATCH", "f": map[string]any{"method": "GET", "path": "/good/a.action"}})
	refused("blocks a good request", "is FAIL", "-accept-logged", "1")
	f.fixtures = f.fixtures[:2]

	// Saved rules that the running WAF has not loaded prove nothing.
	saved, _ := os.ReadFile(cfgPath)
	n.a.srv.rt.Load().ruleSnapshots["s"] = original
	refused("saved but not running", "not the saved rules", "-accept-logged", "1")
	n.a.srv.rt.Load().ruleSnapshots["s"] = logOnly
	if now, _ := os.ReadFile(cfgPath); string(now) != string(saved) {
		t.Fatal("a refused run changed the configuration")
	}

	// The proof of a rollback starts from the log-only rule.
	prove := func(name string, extra ...string) (platformReport, error) {
		t.Helper()
		return run(append(append([]string{"-block", "-rollback-proof", out(name), "-probe", "http://" + listen}, onConsole...), extra...)...)
	}
	if rep, e = prove("proof"); e != nil || rep.Proof.Stage != "before" || !rep.Proof.Logged {
		t.Fatalf("%v %+v", e, rep.Proof)
	}
	// It logged the proof's request too, so one more has to be checked.
	rep, e = prepare("block", "-accept-logged", "2")
	if e != nil || rep.Prepared.NewlyBlocked != 1 || rep.Prepared.ApplyBefore == "" || rep.Blocking.PermitID != "DBP-1" || asked != 1 || rep.LiveChanged || live() != logOnly {
		t.Fatalf("%v %+v %+v asked %d", e, rep.Prepared, rep.Blocking, asked)
	}
	first := rep.Prepared
	if rep, e = prepare("block again", "-accept-logged", "2"); e != nil || rep.Prepared.RulesSHA != first.RulesSHA {
		t.Fatal(e, "rules are not reproducible")
	}
	blocked := publish(first)
	if get("/a.action") != http.StatusForbidden || get("/other") == http.StatusForbidden {
		t.Fatal("blocking rule does not do what was approved")
	}
	if rep, e = run("-block"); e != nil || rep.EngineConfig != config {
		t.Fatal(e, "the configuration hash changed when the rule was applied")
	}
	refused("same rule", "already has exactly", "-accept-logged", "2")

	readback := func(id string, extra ...string) (platformReadback, error) {
		t.Helper()
		actual = nil
		_, sha := f.export(t)
		var got platformReadback
		e := platformCommand(t, &got, append(append([]string{"-config", cfgPath, "-site", "s", "-platform", platform.URL, "-tenant", "t1", "-instance", "waf-1", "-signer", f.pin(), "-export", sha, "-deployment", id}, onConsole...), extra...)...)
		return got, e
	}
	send := []string{"-submit", "-evidence", "product"}
	if got, e := readback("DEP-B", append(send, "-block")...); e != nil || got.Actual != "CANARY_BLOCK" || actual["actual_state"] != "CANARY_BLOCK" || actual["product_rule_id"] == nil || actual["engine_config_sha256"] != config || got.NoPermit != "" {
		t.Fatalf("%v %+v %v", e, got, actual)
	}
	if _, e = readback("DEP-L", send...); e == nil || !strings.Contains(e.Error(), "add -block") || actual != nil {
		t.Fatal(e, actual)
	}
	// Blocking without permission is still reported, and is an error.
	desired, permitEdit = "ENABLED_BLOCK", func(_, a map[string]any) { a["state"] = "INVALID"; a["reasons"] = []any{"cancelled"} }
	if got, e := readback("DEP-B", append(send, "-block")...); e == nil || got.Actual != "ENABLED_BLOCK" || actual["actual_state"] != "ENABLED_BLOCK" || !got.Reported || !strings.Contains(got.NoPermit, "cancelled") {
		t.Fatalf("%v %+v %v", e, got, actual)
	}
	permitEdit = nil
	if rep, e = prove("proof"); e != nil || rep.Proof.Stage != "live" || rep.Proof.Status != 403 || !rep.Proof.Logged {
		t.Fatalf("%v %+v", e, rep.Proof)
	}

	// After a restart past the time limit it still runs, and going back works.
	expire := func(text string) string {
		t.Helper()
		b, _ := rulebundle.Decode(text)
		b.Files[b.Entry] = []byte(strings.Replace(string(b.Files[b.Entry]), first.ApplyBefore, "2026-01-01T00:00:00Z", 1))
		text, _ = rulebundle.Encode(b)
		return text
	}
	old2 := *n.a.srv.rt.Load().cfg.Sites[0].RuleVersion
	late := old2
	late.Current.Text = expire(late.Current.Text)
	late.Current.SHA = reviewHash([]byte(late.Current.Text))
	late.Report = strings.Replace(late.Report, old2.Current.SHA, late.Current.SHA, 1)
	late.ReportSHA = reviewHash([]byte(late.Report))
	disk, _ := cloneConfig(n.a.srv.rt.Load().cfg)
	disk.Sites[0].RuleVersion = &late
	expiredPath := filepath.Join(filepath.Dir(cfgPath), "expired.json")
	if e = saveConfig(expiredPath, disk); e != nil {
		t.Fatal(e)
	}
	m := platformNode(t, expiredPath)
	if m.a.srv.rt.Load().ruleSnapshots["s"] != late.Current {
		t.Fatal("a running blocking rule was lost on restart")
	}
	haTwoPublishAs(t, m, "adele", platformRollback)
	if m.a.srv.rt.Load().ruleSnapshots["s"] != logOnly {
		t.Fatal("switching off did not work after the time limit")
	}
	// But "previous version" cannot switch it on again.
	h := m.a.handler()
	w = haTwoReq(t, h, "POST", "/api/login", "", map[string]string{"username": "adele", "password": "TwoNodePass#2026"})
	var again struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &again)
	cur := m.a.srv.rt.Load().cfg
	base, _ := json.Marshal(cur)
	projection := policyProjection(cur)
	platformRollback(&projection)
	if w = haTwoReq(t, h, "POST", "/api/policy-review", again.Token, map[string]any{"base_sha256": reviewHash(base), "policy": projection}); w.Code != 422 || !strings.Contains(w.Body.String(), "time limit") {
		t.Fatal("expired blocking rule came back:", w.Code, w.Body)
	}

	// Roll back on the first WAF and finish the proof.
	haTwoPublishAs(t, n, "adele", platformRollback)
	if live() != logOnly || get("/a.action") == http.StatusForbidden {
		t.Fatal("rollback did not restore the log-only rule")
	}
	if got, e := readback("DEP-B", append(send, "-block")...); e != nil || got.Actual != "ROLLED_BACK" {
		t.Fatalf("%v %+v", e, got)
	}
	if rep, e = prove("proof", "-submit", "-environment", "test-1"); e != nil || rep.Results["ROLLBACK_VERIFICATION"] != platformPass || runs[len(runs)-1]["enforcement"] != "BLOCK" {
		t.Fatalf("%v %+v", e, rep)
	}
	// The pause in log-only mode starts the seven days again.
	platformBackdate(t, n, blocked, time.Hour)
	refused("seven days start again", "7 days first", "-accept-logged", "1")

	// A blocking rule can be taken out directly, without the platform.
	if site, e := platformLoadSite(cfgPath, "s", version); e != nil {
		t.Fatal(e)
	} else if _, clean, _, _ := platformOwnBlock(site.Snapshot.Text, "SIG-1", platformRuleID(blockRule)); clean == "" {
		t.Fatal("log-only rule missing")
	}
	haTwoPublishAs(t, n, "adele", platformRollback) // within the time limit
	if get("/a.action") != http.StatusForbidden {
		t.Fatal("not blocking again")
	}
	var removal platformRemoval
	if e = platformCommand(t, &removal, "-config", cfgPath, "-site", "s", "-remove", "SIG-1", "-prepare", out("remove")); e != nil || removal.Prepared.NoLonger != 1 {
		t.Fatalf("%v %+v", e, removal)
	}
	publish(removal.Prepared)
	if live() != original || get("/a.action") == http.StatusForbidden {
		t.Fatal("removal did not restore the site's rules")
	}
}

func TestPlatformBlockNeedsBlockingSite(t *testing.T) {
	version, _ := platformEngineVersion()
	f := newPlatformForge()
	f.engine = version
	srv := platformStub(t, f)
	path := platformNodeConfig(t, map[string]string{"main.conf": "Include extra.conf\n", "extra.conf": "SecAction \"id:5,phase:1,pass,nolog\"\n"})
	cfg, e := loadConfig(path)
	if e != nil {
		t.Fatal(e)
	}
	cfg.Sites[0].EngineMode = "DetectionOnly"
	if e = saveConfig(path, cfg); e != nil {
		t.Fatal(e)
	}
	if _, e = platformRun(t, f, path, srv.URL, "-block"); e == nil || !strings.Contains(e.Error(), "only detects") {
		t.Fatal(e)
	}
	if _, e = platformRun(t, f, path, srv.URL); e != nil {
		t.Fatal(e)
	}
}

// The seven days are read from the WAF's record of applied changes, newest first.
func TestPlatformBlockLiveSince(t *testing.T) {
	p := platformBlockPackage()
	rule, id := platformCompile(p), platformRuleID(platformCompile(p))
	base := platformBlockBundle(t)
	snap := func(text string) ruleSnapshot { return ruleSnapshot{SHA: reviewHash([]byte(text)), Text: text} }
	with, e := platformAddBlock(base, rule, "")
	if e != nil {
		t.Fatal(e)
	}
	plain, logs := snap(base), snap(with)
	other := *p
	other.Rule.Literal = "/other"
	changedText, _ := platformAddBlock(base, platformCompile(&other), "")
	changed := snap(changedText)
	second := &platformPackage{SignatureID: "SIG-2", SignatureVersion: 1, Rule: platformRule{Literal: "/z"}}
	moreText, _ := platformAddBlock(with, platformCompile(second), "")
	more := snap(moreText) // the same rule, next to another one
	policy := func(current ruleSnapshot, mode string, pages ...PagePolicy) reviewPolicySet {
		return reviewPolicySet{EngineMode: "On", Sites: []reviewSitePolicy{{Name: "x"}, {Name: "s", EngineMode: mode, PagePolicies: pages, RuleVersion: &siteRuleVersion{Current: current}}}}
	}
	type step struct {
		days          float64
		before, after reviewPolicySet
		state         string
	}
	now := time.Now().UTC()
	skip := PagePolicy{Path: "/a", ExcludeRuleIDs: []int{id}}
	off := PagePolicy{Path: "/a", Mode: "Off"}
	tuned := PagePolicy{Path: "/a", ExcludeRuleIDs: []int{942100}}
	start := step{8, policy(plain, "On"), policy(logs, "On"), "applied"}
	for name, c := range map[string]struct {
		steps     []step
		unhealthy bool
		ok        bool
	}{
		"long enough":               {steps: []step{start}, ok: true},
		"too short":                 {steps: []step{{6.9, start.before, start.after, "applied"}}},
		"no record":                 {},
		"only a withdrawn change":   {steps: []step{{8, start.before, start.after, "withdrawn"}}},
		"unhealthy record":          {steps: []step{start}, unhealthy: true},
		"unrelated page change":     {steps: []step{{1, policy(logs, "On"), policy(logs, "On", tuned), "applied"}, start}, ok: true},
		"rule was excluded":         {steps: []step{{1, policy(logs, "On", skip), policy(logs, "On"), "applied"}, {8, policy(plain, "On", skip), policy(logs, "On", skip), "applied"}}},
		"page was off":              {steps: []step{{1, policy(logs, "On", off), policy(logs, "On"), "applied"}, {8, policy(plain, "On", off), policy(logs, "On", off), "applied"}}},
		"excluded outside a review": {steps: []step{{1, policy(logs, "On"), policy(logs, "On", tuned), "applied"}, {8, policy(plain, "On", skip), policy(logs, "On", skip), "applied"}}},
		"inspection was off":        {steps: []step{{1, policy(logs, "Off"), policy(logs, "On"), "applied"}, {8, policy(plain, "Off"), policy(logs, "Off"), "applied"}}},
		"only detecting counts":     {steps: []step{{1, policy(logs, "DetectionOnly"), policy(logs, "On"), "applied"}, {8, policy(plain, "DetectionOnly"), policy(logs, "DetectionOnly"), "applied"}}, ok: true},
		"global mode counts":        {steps: []step{{8, policy(plain, ""), policy(logs, ""), "applied"}}, ok: true},
		"rule was another one":      {steps: []step{{2, policy(changed, "On"), policy(logs, "On"), "applied"}, {8, policy(plain, "On"), policy(changed, "On"), "applied"}}},
		"changed on disk since":     {steps: []step{{8, policy(plain, "On"), policy(more, "On"), "applied"}}},
		"changed on disk between":   {steps: []step{{1, policy(logs, "On"), policy(logs, "On", tuned), "applied"}, {8, policy(plain, "On"), policy(more, "On"), "applied"}}},
		"other rules reviewed":      {steps: []step{{1, policy(more, "On"), policy(logs, "On"), "applied"}, {8, policy(plain, "On"), policy(more, "On"), "applied"}}, ok: true},
		"date in the future":        {steps: []step{{-1, start.before, start.after, "applied"}}},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var list []map[string]any
			for i, s := range c.steps {
				v := "v" + string(rune('0'+i))
				if r.URL.Query().Get("version") == v {
					before, _ := json.Marshal(s.before)
					after, _ := json.Marshal(s.after)
					_ = json.NewEncoder(w).Encode(map[string]any{"snapshot": reviewHistoryEntry{Proposal: policyReview{Version: v, Before: before, After: after}}})
					return
				}
				list = append([]map[string]any{{"version": v, "state": s.state, "at": now.Add(-time.Duration(s.days * 24 * float64(time.Hour)))}}, list...) // not in order
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"journal_healthy": !c.unhealthy, "versions": list})
		}))
		admin, e := newPlatformHTTP("WAF console", "X", srv.URL, "token", "")
		if e != nil {
			t.Fatal(e)
		}
		since, e := platformLiveSince(admin, &platformSite{Snapshot: logs}, "s", "SIG-1", rule, now)
		srv.Close()
		if (e == nil) != c.ok || c.ok && now.Sub(since) < 7*24*time.Hour {
			t.Errorf("%s: %v %v", name, since, e)
		}
	}
}

// Each step of the proof on a site whose answers are chosen here.
func TestPlatformBlockProofConditions(t *testing.T) {
	p := platformBlockPackage()
	rule, block := platformCompile(p), platformCompileBlock(p)
	base := platformBlockBundle(t)
	logs, _ := platformAddBlock(base, rule, "")
	blocks, _ := platformAddBlock(base, block, "2027-01-04T00:00:00Z")
	snap := func(text string) ruleSnapshot { return ruleSnapshot{SHA: reviewHash([]byte(text)), Text: text} }
	corpus := &platformCorpus{Fixtures: platformCases([3]string{"POSITIVE", "MATCH", "GET /a"})}
	status, logged := 200, true
	var running string
	var paths []string
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.RequestURI)
		if r.Method == "HEAD" {
			return
		}
		w.WriteHeader(status)
	}))
	defer site.Close()
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var out any
		switch r.URL.Path {
		case "/api/status":
			out = map[string]any{"version": buildVersion, "commit": buildCommit, "sites": []any{map[string]any{"name": "s", "rules_sha256": running, "engine": "On"}}}
		case "/api/access":
			out = []any{map[string]any{"site": "s", "method": "GET", "path": "/a", "status": status}, map[string]any{"site": "s", "method": "HEAD", "path": paths[len(paths)-2], "status": 200}}
		case "/api/matches":
			out = []any{}
			if logged {
				out = []any{map[string]any{"site": "s", "rule_id": platformRuleID(rule), "uri": paths[len(paths)-1]}}
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer console.Close()
	admin, e := newPlatformHTTP("WAF console", "X", console.URL, "token", "")
	if e != nil {
		t.Fatal(e)
	}
	prove := func(dir string, now, previous string) (*platformStage, error) {
		running = snap(now).SHA
		return platformProve(dir, site.URL, "", admin, &platformStage{Site: "s"}, &platformSite{Snapshot: snap(now), Previous: previous, Host: "localhost"}, "SIG-1", block, rule, corpus)
	}
	refused := func(name, want string, e error) {
		t.Helper()
		if e == nil || !strings.Contains(e.Error(), want) {
			t.Errorf("%s: %v", name, e)
		}
	}
	dir := filepath.Join(t.TempDir(), "proof")
	_, e = prove(dir, base, "")
	refused("rule not log-only live", "must be live as log-only", e)
	status = 403
	_, e = prove(dir, logs, base)
	refused("already 403", "already answers", e)
	status, logged = 200, false
	_, e = prove(dir, logs, base)
	refused("not logged before", "did not log", e)
	logged = true
	if got, e := prove(dir, logs, base); e != nil || got.Stage != "before" {
		t.Fatal(e)
	}
	_, e = prove(dir, logs, base)
	refused("not blocking yet", "not live yet", e)
	_, e = prove(dir, blocks, logs)
	refused("does not block", "did not block", e)
	status = 403
	_, e = prove(dir, blocks, base)
	refused("replaced something else", "other rules changed", e)
	if got, e := prove(dir, blocks, logs); e != nil || got.Stage != "live" || got.Status != 403 {
		t.Fatal(e)
	}
	_, e = prove(dir, blocks, logs)
	refused("still blocking", "still live", e)
	_, e = prove(dir, logs, blocks)
	refused("still 403 after the rollback", "answered", e)
	status = 200
	if got, e := prove(dir, logs, blocks); e != nil || got.Result != platformPass {
		t.Fatal(got, e)
	}
}

// Only what the platform's own blocking rule stops may differ.
func TestPlatformBlockReviewLimits(t *testing.T) {
	p := platformBlockPackage()
	block := platformCompileBlock(p)
	base := platformBlockBundle(t)
	site := &platformSite{Snapshot: ruleSnapshot{SHA: reviewHash([]byte(base)), Text: base}, Host: "localhost", ReviewedFor: strings.Repeat("a", 64), Directives: "SecRuleEngine On"}
	review := func(extra string, path string) (*platformPrepared, error) {
		text, e := platformAddBlock(base, block, "2027-01-04T00:00:00Z")
		if e != nil {
			t.Fatal(e)
		}
		b, _ := rulebundle.Decode(text)
		b.Files[b.Entry] = append(b.Files[b.Entry], extra...)
		text, _ = rulebundle.Encode(b)
		wire, _ := platformWire(map[string]any{"path": path}, "localhost")
		return platformReview(filepath.Join(t.TempDir(), "x"), site, ruleSnapshot{SHA: reviewHash([]byte(text)), Text: text}, platformRuleID(block), "", block, []string{wire}, strings.Repeat("b", 64))
	}
	if out, e := review("", "/a"); e != nil || out.NewlyBlocked != 1 || out.NoLonger != 0 {
		t.Fatal(out, e)
	}
	if out, e := review("", "/b"); e != nil || out.NewlyBlocked != 0 || out.ChangedByRule != 0 {
		t.Fatal(out, e)
	}
	if _, e := review("SecRule REQUEST_URI \"@contains /b\" \"id:77,phase:1,deny,status:403,log\"\n", "/b"); e == nil || !strings.Contains(e.Error(), "blocking decision") {
		t.Error("another rule's block accepted:", e)
	}
	if _, e := review("SecRule REQUEST_URI \"@contains /b\" \"id:77,phase:1,pass,log\"\n", "/b"); e == nil || !strings.Contains(e.Error(), "rule 77") {
		t.Error("another rule's match accepted:", e)
	}
}

// A history that cannot show the rule must not be read as "nothing logged".
func TestPlatformBlockHistoryRoom(t *testing.T) {
	p := platformBlockPackage()
	rule := platformCompile(p)
	corpus := &platformCorpus{Fixtures: platformCases([3]string{"POSITIVE", "MATCH", "GET /a"}, [3]string{"NEGATIVE", "NO_MATCH", "GET /b"})}
	// The silent rules stand for the setup rules of a large rule set.
	rules := func(own int) string {
		text := "SecRuleEngine On\n"
		for i := range 3 * auditRequestRuleLimit {
			text += fmt.Sprintf("SecAction \"id:%d,phase:1,pass,nolog\"\n", 100+i)
		}
		for i := range own {
			text += fmt.Sprintf("SecAction \"id:%d,phase:1,pass,log,msg:'own'\"\n", 200+i)
		}
		return text
	}
	try := func(own int, corpus *platformCorpus) error {
		text := rules(own)
		return platformRecorded(&platformSite{Snapshot: ruleSnapshot{Text: text + rule}, Host: "localhost"}, rule, corpus)
	}
	if e := try(auditRequestRuleLimit-1, corpus); e != nil {
		t.Error(e)
	}
	if e := try(auditRequestRuleLimit, corpus); e == nil || !strings.Contains(e.Error(), "history keeps only") {
		t.Error("full record accepted:", e)
	}
	if try(0, &platformCorpus{Fixtures: platformCases([3]string{"NEGATIVE", "NO_MATCH", "GET /b"})}) == nil {
		t.Error("nothing was checked, but accepted")
	}
	// What the WAF really records must agree with that check.
	for own, recorded := range map[int]bool{0: true, auditRequestRuleLimit - 1: true, auditRequestRuleLimit: false} {
		waf, e := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(rules(own) + rule))
		if e != nil {
			t.Fatal(e)
		}
		r, signals := requestAttackSignals(httptest.NewRequest("GET", "http://localhost/a", nil))
		txhttp.WrapHandler(observeCorazaWAF(waf, nil), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), r)
		got := signals.auditEvidence("")
		found := false
		for _, x := range got.Rules[:got.RuleCount] {
			found = found || x.ID == platformRuleID(rule)
			if x.ID < 200 {
				t.Errorf("silent rule %d recorded", x.ID)
			}
		}
		if found != recorded || got.RuleCount != min(own+1, auditRequestRuleLimit) || got.RulesTruncated == recorded {
			t.Errorf("%d other logged rules: recorded %v, %d rules, truncated %v", own, found, got.RuleCount, got.RulesTruncated)
		}
	}
}

// The history keeps every rule that logs or stops a request, and no other.
func TestPlatformBlockHistoryKeeps(t *testing.T) {
	waf, e := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog"
SecAction "id:2,phase:1,pass,log"
SecAction "id:3,phase:1,pass,nolog,msg:'x'"
SecAction "id:4,phase:1,pass,log,msg:'x'"
SecRule REQUEST_URI "@streq /stop" "id:5,phase:1,deny,status:403,nolog"`))
	if e != nil {
		t.Fatal(e)
	}
	for path, want := range map[string]string{"/": "[3 4 2]", "/stop": "[3 4 2 5]"} {
		r, signals := requestAttackSignals(httptest.NewRequest("GET", path, nil))
		txhttp.WrapHandler(observeCorazaWAF(waf, nil), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), r)
		got, ids := signals.auditEvidence(""), []int{}
		for _, x := range got.Rules[:got.RuleCount] {
			ids = append(ids, x.ID)
		}
		if fmt.Sprint(ids) != want || got.Blocked != (path == "/stop") || got.RulesTruncated {
			t.Errorf("%s: recorded %v, want %s", path, ids, want)
		}
	}
}
