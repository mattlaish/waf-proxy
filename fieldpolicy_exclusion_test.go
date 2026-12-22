package main

import (
	"strconv"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// A field rule exclusion must reach rules that inspect ARGS (as CRS does).
// Coraza removes targets by exact variable, so ARGS_POST:<field> alone was a
// no-op. A same-named query argument must still be inspected.
func TestFieldRuleExclusionReachesARGSRules(t *testing.T) {
	pages := []PagePolicy{{Path: "/register", Match: "exact", Methods: []string{"POST"},
		Fields: []FieldPolicy{{Name: "password", Profile: "password", ExcludeRuleIDs: []int{942100}}}}}
	const sentinel = "SecRequestBodyAccess On\nSecRule ARGS \"@contains E01_SENTINEL\" \"id:942100,phase:2,deny,status:403,log,t:none\"\n"
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine On\n" + sentinel + pagePolicyDirectives(pages)))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, uri, body string
		block           bool
	}{
		{"exempt field", "/register", "user=abc&password=E01_SENTINEL", false},
		{"sibling field", "/register", "password=x&comment=E01_SENTINEL", true},
		{"query argument with the exempt name", "/register?password=E01_SENTINEL", "password=x", true},
		{"other path", "/login", "password=E01_SENTINEL", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := waf.NewTransaction()
			defer tx.Close()
			tx.ProcessURI(tc.uri, "POST", "HTTP/1.1")
			tx.AddRequestHeader("Host", "example.test")
			tx.AddRequestHeader("Content-Type", "application/x-www-form-urlencoded")
			tx.AddRequestHeader("Content-Length", strconv.Itoa(len(tc.body)))
			if it := tx.ProcessRequestHeaders(); it != nil {
				t.Fatalf("header interruption %+v", it)
			}
			if _, _, err := tx.WriteRequestBody([]byte(tc.body)); err != nil {
				t.Fatal(err)
			}
			it, err := tx.ProcessRequestBody()
			if err != nil {
				t.Fatal(err)
			}
			if (it != nil) != tc.block {
				t.Fatalf("interruption=%+v want block=%v", it, tc.block)
			}
		})
	}
}
