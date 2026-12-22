package main

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// C2 bounded operation catalogue, generated from the registered routes, the
// review fence and the console source. Set WAF_C2_CATALOGUE_OUT=<file> to
// write it as Markdown.
//
// Invariant: a state-changing route that the review fence refuses for every
// caller must not be offered by the console as a working action, unless it
// is listed below with how the console handles it. A newly exposed fenced
// route fails this test.
var c2ConsoleFenced = map[string]string{
	// Disabled and labelled "(unavailable)" by fencedAPIActions.
	"POST /api/reload":                         "console: disabled (unavailable)",
	"POST /api/debug/capture":                  "console: disabled (unavailable)",
	"POST /api/vector-acceleration/reset":      "console: disabled (unavailable)",
	"POST /api/security/operations/reclassify": "console: disabled (unavailable)",
	"POST /api/security/schema/{id}/ai-review": "console: disabled (unavailable)",
	"POST /api/security/sequence/exceptions":   "console: disabled (unavailable)",
	"POST /api/security/sequence/relearn":      "console: disabled (unavailable)",
	// Converted by the console into an exact Policy Review proposal.
	"POST /api/learn/apply": "console: converted to Policy Review",
	// The console helper refuses it with "legacy bulk operation is not
	// supported; use exact Policy Review" before any request is sent.
	"POST /api/profiles/auto":  "console: button shows a not-supported error",
	"POST /api/profiles/apply": "console: converted to Policy Review",
	// Console offers these but the fence refuses them for every caller.
	// OPEN owner decision: admit through the fence, or mark unavailable.
	"POST /api/crawl":               "OPEN: console offers, server refuses",
	"POST /api/sitemap/clear":       "OPEN: console offers, server refuses",
	"POST /api/ai/test":             "OPEN: console offers, server refuses",
	"POST /api/ai/unblock":          "OPEN: console offers, server refuses",
	"POST /api/notifications/apply": "OPEN: console offers, server refuses",
	"POST /api/learn/clear":         "OPEN: console offers, server refuses",
	// Console handles the 403 for the webhook clear inside settings save.
	"DELETE /api/notifications/webhook": "console: settings form; refused with 403",
	// Referenced only by a prefix shared with an admitted POST route.
	"DELETE /api/security/identity/policies/{operation_id}":    "console uses the admitted POST route",
	"POST /api/security/identity/policies/{operation_id}/mode": "console uses the admitted POST route",
}

type c2Op struct{ Pattern, Role, Scope, Fence, Console string }

func c2Catalogue(t *testing.T) []c2Op {
	t.Helper()
	src, err := os.ReadFile("admin.go")
	if err != nil {
		t.Fatal(err)
	}
	html, err := os.ReadFile("static/admin.html")
	if err != nil {
		t.Fatal(err)
	}
	roleRe := regexp.MustCompile(`\((role\w+)`)
	var ops []c2Op
	for _, m := range routeLine.FindAllStringSubmatch(string(src), -1) {
		pattern, w := m[1]+" "+m[2], m[3]
		op := c2Op{Pattern: pattern, Role: "authenticated", Scope: "global"}
		if r := roleRe.FindStringSubmatch(w); r != nil {
			op.Role = strings.TrimPrefix(r[1], "role")
		}
		switch {
		case publicRoutes[pattern]:
			op.Role, op.Scope = "public", "—"
		case strings.HasPrefix(w, "a.haPeerAuth("):
			op.Role, op.Scope = "HA peer token", "peer"
		case strings.Contains(w, "scopeSite"):
			op.Scope = "site (grant + binding rechecked)"
		case strings.Contains(w, "scopeSelf"):
			op.Scope = "self"
		}
		mut := m[1] != "GET" && m[1] != "HEAD"
		switch {
		case !mut:
			op.Fence = "read"
		case pattern == "PUT /api/config" || pattern == "DELETE /api/config":
			op.Fence = "draft only"
		case policyReviewMutationAllowed(m[1], pattern):
			op.Fence = "admitted"
		case publicRoutes[pattern] || op.Scope == "peer":
			op.Fence = "n/a"
		default:
			op.Fence = "refused for every caller"
		}
		prefix := regexp.MustCompile(`\{.*$`).ReplaceAllString(m[2], "")
		used := strings.Contains(string(html), `"`+m[2]+`"`) || strings.Contains(string(html), `'`+m[2]+`'`) ||
			strings.Contains(string(html), `"`+m[2]+`?`) || (prefix != m[2] && strings.Contains(string(html), prefix))
		switch {
		case c2ConsoleFenced[pattern] != "":
			op.Console = c2ConsoleFenced[pattern]
		case used:
			op.Console = "yes"
		default:
			op.Console = "—"
		}
		ops = append(ops, op)
	}
	return ops
}

func TestCoreC2OperationCatalogue(t *testing.T) {
	ops := c2Catalogue(t)
	var unknown []string
	for _, op := range ops {
		if op.Fence == "refused for every caller" && op.Console == "yes" {
			unknown = append(unknown, op.Pattern)
		}
	}
	sort.Strings(unknown)
	if len(unknown) != 0 {
		t.Fatalf("console offers routes the review fence refuses, with no recorded disposition:\n%s", strings.Join(unknown, "\n"))
	}
	for p := range c2ConsoleFenced {
		found := false
		for _, op := range ops {
			if op.Pattern == p {
				found = op.Fence == "refused for every caller"
			}
		}
		if !found {
			t.Errorf("stale catalogue entry (route gone or now admitted): %s", p)
		}
	}
	if out := os.Getenv("WAF_C2_CATALOGUE_OUT"); out != "" {
		var b strings.Builder
		counts := map[string]int{}
		for _, op := range ops {
			counts[op.Fence]++
		}
		fmt.Fprintf(&b, "# Convergence A C2 — management operation catalogue\n\nGenerated by `TestCoreC2OperationCatalogue` (WAF_C2_CATALOGUE_OUT) from `admin.go`, the policy-review fence and `static/admin.html`. %d routes: %d read, %d state-changing admitted, %d draft-only, %d refused for every caller, %d public or peer.\n\n", len(ops), counts["read"], counts["admitted"], counts["draft only"], counts["refused for every caller"], counts["n/a"])
		b.WriteString("Who may call each route is proven by `TestCoreRouteAuthorizationMatrix` (`CORE_A_ROUTE_AUTHORIZATION_MATRIX.md`). Site-scoped identities are proven global-only and site-bound by `TestCoreC2ScopedReviewerNeverReachesGlobalRoutes` and `TestCoreC2ScopedRoutesRefuseOtherSites`. State-changing admitted routes run under the mutation audit writer; reviewed changes go through the policy journal.\n\n")
		b.WriteString("| Route | Minimum role | Scope | Review fence | Console |\n|---|---|---|---|---|\n")
		for _, op := range ops {
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s |\n", op.Pattern, op.Role, op.Scope, op.Fence, op.Console)
		}
		b.WriteString("\n<!-- documentation-review: 2026-12-22; classification: generated C2 operation catalogue; current-authority: DOCUMENTATION_INDEX.md -->\n")
		if err := os.WriteFile(out, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
