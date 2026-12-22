package main

import (
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

func TestEnterpriseE011R2LengthBounds(t *testing.T) {
	for _, tc := range []struct {
		name           string
		fp             FieldPolicy
		min, max       int
		enabled, valid bool
	}{
		{"unset", FieldPolicy{}, 0, 1048576, false, true},
		{"required", FieldPolicy{Required: true}, 1, 1048576, true, true},
		{"min-only", FieldPolicy{MinLength: 1001}, 1001, 1048576, true, true},
		{"max-only", FieldPolicy{MaxLength: 1001}, 0, 1001, true, true},
		{"largest", FieldPolicy{MinLength: 1048576, MaxLength: 1048576}, 1048576, 1048576, true, true},
		{"negative-min", FieldPolicy{MinLength: -1}, 0, 0, false, false},
		{"negative-max", FieldPolicy{MaxLength: -1}, 0, 0, false, false},
		{"min-over-cap", FieldPolicy{MinLength: 1048577}, 0, 0, false, false},
		{"max-over-cap", FieldPolicy{MaxLength: 1048577}, 0, 0, false, false},
		{"inverted", FieldPolicy{MinLength: 4, MaxLength: 3}, 0, 0, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateFieldLengths(tc.fp)
			if (err == nil) != tc.valid {
				t.Fatalf("validation=%v", err)
			}
			if !tc.valid {
				return
			}
			a, b, c := fieldLengthBounds(tc.fp)
			if a != tc.min || b != tc.max || c != tc.enabled {
				t.Fatalf("bounds=%d,%d,%v", a, b, c)
			}
		})
	}
}

func TestEnterpriseE011R2RuneLength(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		want        int
	}{
		{"empty", "", 0}, {"ascii", "0123", 4}, {"unchanged-decimal", "1", 1}, {"chinese", "台北", 2}, {"emoji", "😀", 1}, {"combining", "e\u0301", 2}, {"linebreak", "a\r\nb", 4}, {"nul", "a\x00b", 3}, {"valid-replacement", "\uFFFD", 1}, {"invalid-byte", "\xff", 1048577}, {"invalid-overlong", "\xc0\x80", 1048577}, {"1000", strings.Repeat("a", 1000), 1000}, {"1001", strings.Repeat("台", 1001), 1001}, {"cap", strings.Repeat("a", 1048576), 1048576}, {"over-cap", strings.Repeat("a", 1048577), 1048577},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, changed, err := fieldRuneLength(tc.value)
			if err != nil || got != strconv.Itoa(tc.want) || changed != (got != tc.value) {
				t.Fatalf("length=%q changed=%v err=%v", got, changed, err)
			}
		})
	}
}

func TestEnterpriseE011R2DirectiveShape(t *testing.T) {
	for _, tc := range []struct {
		name         string
		fp           FieldPolicy
		want, absent []string
	}{
		{"required", FieldPolicy{Name: "v", Required: true}, []string{`&ARGS_POST:v "@eq 0"`, `ARGS_POST:v "@lt 1"`, `ARGS_POST:v "@gt 1048576"`}, nil},
		{"large", FieldPolicy{Name: "v", MinLength: 1001, MaxLength: 1048576}, []string{`ARGS_POST:v "@lt 1001"`, `ARGS_POST:v "@gt 1048576"`}, []string{`.{1001`}},
		{"max-only", FieldPolicy{Name: "v", Source: "ARGS", MaxLength: 1001}, []string{`ARGS:v "@gt 1001"`}, []string{`@lt 0`, `&ARGS:v`}},
		{"profile-only", FieldPolicy{Name: "v", Profile: "identifier"}, []string{`!@rx ^[A-Za-z0-9._-]*$`}, []string{`waffieldrunelength`}},
		{"no-bounds", FieldPolicy{Name: "v"}, nil, []string{`waffieldrunelength`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := pagePolicyDirectives([]PagePolicy{{Path: "/bound", Match: "exact", Methods: []string{"PUT"}, Fields: []FieldPolicy{tc.fp}}})
			for _, w := range append(tc.want, `@streq /bound`, `@rx ^(?:PUT)$`, `REQBODY_ERROR|INBOUND_DATA_ERROR|ARGUMENTS_LIMIT_REACHED|MULTIPART_STRICT_ERROR "@gt 0" "t:none"`) {
				if !strings.Contains(got, w) {
					t.Fatalf("missing %q: %s", w, got)
				}
			}
			for _, w := range tc.absent {
				if strings.Contains(got, w) {
					t.Fatalf("unexpected %q: %s", w, got)
				}
			}
			if len(got) > 3000 {
				t.Fatal("directive size scales with bound")
			}
		})
	}
}

func TestEnterpriseE011R2ConfigValidation(t *testing.T) {
	c := validTestConfig(t)
	c.Sites[0].PagePolicies = []PagePolicy{{Path: "/bound", Fields: []FieldPolicy{{Name: "v", MinLength: 1048577}}}}
	if err := c.validate(); err == nil || !strings.Contains(err.Error(), "lengths must be") {
		t.Fatalf("unexpected result: %v", err)
	}
	c.Sites[0].PagePolicies[0].Fields[0].MinLength = 1048576
	if err := c.validate(); err != nil {
		t.Fatalf("valid max min-only rejected: %v", err)
	}
}

// Real Coraza (synthetic input, not an actual CRS or application test).
func TestRealCorazaEnterpriseE011R2LengthAndParsing(t *testing.T) {
	pages := []PagePolicy{
		{Path: "/bound", Match: "exact", Fields: []FieldPolicy{{Name: "v", MinLength: 2, MaxLength: 1001}}},
		{Path: "/required", Match: "exact", Fields: []FieldPolicy{{Name: "v", Required: true}}},
		{Path: "/cap", Match: "exact", Fields: []FieldPolicy{{Name: "v", MinLength: 1048576, MaxLength: 1048576}}},
		{Path: "/json", Match: "exact", Fields: []FieldPolicy{{Name: "json.v", MaxLength: 2}}},
	}
	const form = "application/x-www-form-urlencoded"
	const jsonType = "application/json"
	const setup = `SecRequestBodyAccess On
SecRequestBodyLimit 10485760
SecRequestBodyLimitAction Reject
SecArgumentsLimit 3
SecRule REQUEST_HEADERS:Content-Type "@beginsWith application/json" "id:187102,phase:1,pass,nolog,t:none,ctl:requestBodyProcessor=JSON"
`
	cases := []struct {
		name, method, path, ct, body string
		status                       int
	}{
		{"optional-missing", "POST", "/bound", form, "other=ok", 0},
		{"empty", "POST", "/bound", form, "v=", 403},
		{"short", "POST", "/bound", form, "v=a", 403},
		{"unicode-min", "POST", "/bound", form, "v=" + url.QueryEscape("台😀"), 0},
		{"newline", "POST", "/bound", form, "v=a%0A", 0},
		{"long-bound", "POST", "/bound", form, "v=" + strings.Repeat("a", 1001), 0},
		{"over-bound", "POST", "/bound", form, "v=" + strings.Repeat("a", 1002), 403},
		{"invalid-utf8", "POST", "/bound", form, "v=%FFa", 403},
		{"duplicate-first-invalid", "POST", "/bound", form, "v=a&v=abc", 403},
		{"duplicate-last-invalid", "POST", "/bound", form, "v=abc&v=a", 403},
		{"required-missing", "POST", "/required", form, "other=ok", 403},
		{"required-empty", "POST", "/required", form, "v=", 403},
		{"required-present", "POST", "/required", form, "v=a", 0},
		{"cap-minus-one", "POST", "/cap", form, "v=" + strings.Repeat("a", 1048575), 403},
		{"cap-equal", "POST", "/cap", form, "v=" + strings.Repeat("a", 1048576), 0},
		{"cap-plus-one", "POST", "/cap", form, "v=" + strings.Repeat("a", 1048577), 403},
		{"json-unicode", "POST", "/json", jsonType, `{"v":"台😀"}`, 0},
		{"json-too-long", "POST", "/json", jsonType, `{"v":"台😀a"}`, 403},
		{"json-malformed", "POST", "/json", jsonType, `{"v":`, 400},
		{"args-truncated", "POST", "/bound", form, "a=1&b=2&c=3&v=a", 400},
		{"args-limit-boundary", "POST", "/bound", form, "a=1&b=2&v=abc", 0},
		{"other-path-truncated", "POST", "/else", form, "a=1&b=2&c=3&v=a", 0},
		{"other-method-truncated", "PUT", "/bound", form, "a=1&b=2&c=3&v=a", 0},
	}
	for _, mode := range []string{"On", "DetectionOnly", "Off"} {
		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine " + mode + "\n" + setup + pagePolicyDirectives(pages)))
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
				tx.AddRequestHeader("Content-Type", tc.ct)
				tx.AddRequestHeader("Content-Length", strconv.Itoa(len(tc.body)))
				if it := tx.ProcessRequestHeaders(); it != nil {
					t.Fatalf("header interrupt: %+v", it)
				}
				// With the engine Off, Coraza (v3.8+) performs no body
				// buffering or inspection at all, even if the body is nominally
				// accessible; there is nothing further to evaluate.
				if mode == "Off" {
					if it, _, err := tx.WriteRequestBody([]byte(tc.body)); err != nil || it != nil {
						t.Fatalf("engine Off interrupted: %+v %v", it, err)
					}
					return
				}
				if !tx.IsRequestBodyAccessible() {
					t.Fatal("body inaccessible")
				}
				if it, n, err := tx.WriteRequestBody([]byte(tc.body)); err != nil || it != nil || int64(n) != int64(len(tc.body)) {
					t.Fatalf("body write n=%d interrupt=%+v err=%v", n, it, err)
				}
				it, err := tx.ProcessRequestBody()
				if err != nil {
					t.Fatal(err)
				}
				if (it != nil) != (tc.status != 0 && mode == "On") {
					t.Fatalf("interrupt=%+v expected status=%d mode=%s", it, tc.status, mode)
				}
				if it != nil && it.Status != tc.status {
					t.Fatalf("status=%d want %d", it.Status, tc.status)
				}
				tx.ProcessLogging()
				match := false
				for _, mr := range tx.MatchedRules() {
					if strings.HasPrefix(mr.Message(), "field policy") || strings.HasPrefix(mr.Message(), "required field missing:") {
						match = true
					}
				}
				if match != (tc.status != 0 && mode != "Off") {
					t.Fatalf("match=%v status=%d mode=%s", match, tc.status, mode)
				}
			})
		}
	}
}
