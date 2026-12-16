package main

import (
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

func TestEnterpriseE011DuplicateEffectiveFieldTarget(t *testing.T) {
	c := validTestConfig(t)
	c.Sites[0].PagePolicies = []PagePolicy{{Path: "/register", Fields: []FieldPolicy{
		{Name: "password"}, {Name: "password", Source: "ARGS_POST"},
	}}}
	if err := c.validate(); err == nil || !strings.Contains(err.Error(), "duplicate field") {
		t.Fatalf("duplicate effective ARGS_POST target not rejected: %v", err)
	}
}

// The synthetic sentinel rule isolates target-removal semantics from changing
// CRS scoring. This is a real Coraza transaction, NOT a CRS accuracy result.
func TestRealCorazaEnterpriseE011FieldIsolation(t *testing.T) {
	pages := []PagePolicy{{Path: "/register", Match: "exact", Methods: []string{"POST"},
		Fields: []FieldPolicy{
			{Name: "user_id", Profile: "identifier", Required: true, MinLength: 3, MaxLength: 8},
			{Name: "password", Profile: "password", Required: true, MinLength: 12, MaxLength: 32, ExcludeRuleIDs: []int{942100}},
		},
	}, {Path: "/json-register", Match: "exact", Methods: []string{"POST"},
		Fields: []FieldPolicy{
			{Name: "json.user_id", Profile: "identifier", Required: true, MinLength: 3, MaxLength: 8},
			{Name: "json.password", Profile: "password", Required: true, MinLength: 12, MaxLength: 32, ExcludeRuleIDs: []int{942100}},
		},
	}}
	const sentinelRule = `SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "@beginsWith application/json" "id:187101,phase:1,pass,nolog,t:none,ctl:requestBodyProcessor=JSON"
SecRule ARGS "@contains E01_SENTINEL" "id:942100,phase:2,deny,status:403,log,t:none"
`
	const form = "application/x-www-form-urlencoded"
	const good = "user_id=abc&password=E01_SENTINEL%21%40%23"
	const multipartBody = "--e011\r\nContent-Disposition: form-data; name=\"user_id\"\r\n\r\nabc\r\n--e011\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nE01_SENTINEL!@#\r\n--e011--\r\n"
	cases := []struct {
		name, method, path, contentType, body string
		block, sentinel                       bool
	}{
		{"registration-password-punctuation", "POST", "/register", form, good, false, false},
		{"identifier-min-boundary", "POST", "/register", form, "user_id=abc&password=abcdefghijkl", false, false},
		{"identifier-max-boundary", "POST", "/register", form, "user_id=abcdefgh&password=abcdefghijkl", false, false},
		{"identifier-too-short", "POST", "/register", form, "user_id=ab&password=abcdefghijkl", true, false},
		{"identifier-too-long", "POST", "/register", form, "user_id=abcdefghi&password=abcdefghijkl", true, false},
		{"encoded-invalid-identifier", "POST", "/register", form, "user_id=abc%27&password=abcdefghijkl", true, false},
		{"missing-identifier", "POST", "/register", form, "password=abcdefghijkl", true, false},
		{"empty-identifier", "POST", "/register", form, "user_id=&password=abcdefghijkl", true, false},
		{"password-too-short", "POST", "/register", form, "user_id=abc&password=abcdefghijk", true, false},
		{"password-max-boundary", "POST", "/register", form, "user_id=abc&password=" + strings.Repeat("a", 32), false, false},
		{"password-too-long", "POST", "/register", form, "user_id=abc&password=" + strings.Repeat("a", 33), true, false},
		{"sibling-not-exempt", "POST", "/register", form, good + "&comment=E01_SENTINEL", true, true},
		{"other-method-not-exempt", "PUT", "/register", form, good, true, true},
		{"other-path-not-exempt", "POST", "/login", form, good, true, true},
		{"exact-path-child-not-exempt", "POST", "/register/child", form, good, true, true},
		{"query-password-not-exempt", "POST", "/register?password=E01_SENTINEL", form, good, true, true},
		{"duplicate-invalid-second", "POST", "/register", form, good + "&user_id=abc%27", true, false},
		{"duplicate-invalid-first", "POST", "/register", form, "user_id=abc%27&" + good, true, false},
		{"json-normal", "POST", "/json-register", "application/json", `{"user_id":"abc","password":"E01_SENTINEL!@#"}`, false, false},
		{"json-invalid-identifier", "POST", "/json-register", "application/json", `{"user_id":"abc'","password":"abcdefghijkl"}`, true, false},
		{"json-missing-identifier", "POST", "/json-register", "application/json", `{"password":"abcdefghijkl"}`, true, false},
		{"json-sibling-not-exempt", "POST", "/json-register", "application/json", `{"user_id":"abc","password":"E01_SENTINEL!@#","comment":"E01_SENTINEL"}`, true, true},
		{"multipart-fields", "POST", "/register", "multipart/form-data; boundary=e011", multipartBody, false, false},
	}
	for _, mode := range []string{"On", "DetectionOnly"} {
		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine " + mode + "\n" + sentinelRule + pagePolicyDirectives(pages)))
		if err != nil {
			t.Fatalf("compile %s: %v", mode, err)
		}
		for _, tc := range cases {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				tx := waf.NewTransaction()
				defer tx.Close()
				tx.ProcessConnection("192.0.2.10", 54321, "192.0.2.20", 443)
				tx.ProcessURI(tc.path, tc.method, "HTTP/1.1")
				tx.AddRequestHeader("Host", "qualification.local")
				tx.AddRequestHeader("Content-Type", tc.contentType)
				tx.AddRequestHeader("Content-Length", strconv.Itoa(len(tc.body)))
				if it := tx.ProcessRequestHeaders(); it != nil {
					t.Fatalf("unexpected header interruption: %+v", it)
				}
				if !tx.IsRequestBodyAccessible() {
					t.Fatal("body inspection unavailable")
				}
				if it, n, err := tx.WriteRequestBody([]byte(tc.body)); err != nil || it != nil || int64(n) != int64(len(tc.body)) {
					t.Fatalf("body write incomplete: n=%d interruption=%+v err=%v", n, it, err)
				}
				it, err := tx.ProcessRequestBody()
				if err != nil {
					t.Fatal(err)
				}
				if (it != nil) != (tc.block && mode == "On") {
					t.Fatalf("interruption=%+v, expected block=%v", it, tc.block && mode == "On")
				}
				tx.ProcessLogging()
				matchedSentinel, matchedViolation := false, false
				for _, mr := range tx.MatchedRules() {
					id := mr.Rule().ID()
					if id == 942100 {
						matchedSentinel = true
						matchedViolation = true
					}
					if strings.HasPrefix(mr.Message(), "required field missing:") || strings.HasPrefix(mr.Message(), "field policy violation:") {
						matchedViolation = true
					}
				}
				if matchedSentinel != tc.sentinel || matchedViolation != tc.block {
					t.Fatalf("match truth: sentinel=%v violation=%v, want %v/%v", matchedSentinel, matchedViolation, tc.sentinel, tc.block)
				}
			})
		}
	}
}

// Dependency-free directive shape assertions also catch regressions before a
// complete Coraza engine is constructed. Transaction tests remain authoritative.
func TestEnterpriseE011ExceptionDirectiveShape(t *testing.T) {
	for _, tc := range []struct {
		name    string
		methods []string
		want    string
	}{
		{"default-post", nil, "^(?:POST)$"},
		{"explicit-deduplicated", []string{"post", "PUT", "POST"}, "^(?:POST|PUT)$"},
		{"invalid-explicit", []string{"TRACE"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := pagePolicyDirectives([]PagePolicy{{Path: "/register", Match: "exact", Mode: "DetectionOnly", Methods: tc.methods, Fields: []FieldPolicy{{Name: "password", ExcludeRuleIDs: []int{942100}}}}})
			if !strings.Contains(got, "ctl:ruleEngine=DetectionOnly") {
				t.Fatal("page mode lost")
			}
			const target = "ctl:ruleRemoveTargetById=942100;ARGS_POST:password"
			if tc.want == "" {
				if strings.Contains(got, target) {
					t.Fatal("invalid explicit methods emitted exemption")
				}
				return
			}
			lines := strings.Split(strings.TrimSpace(got), "\n")
			if len(lines) < 3 || strings.Contains(lines[0], target) || !strings.Contains(lines[1], `@streq /register`) || !strings.Contains(lines[1], `phase:1,pass,nolog,chain`) || !strings.Contains(lines[2], `SecRule REQUEST_METHOD "@rx `+tc.want+`" "t:none,`+target+`"`) || strings.Count(got, target) != 1 {
				t.Fatalf("field exemption not bound to path+method terminal chain:\n%s", got)
			}
		})
	}
}
