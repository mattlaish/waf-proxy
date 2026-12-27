package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Convergence A / C2: executable per-route authorization evidence.
//
// Every route registered by adminServer.handler() is read from admin.go and
// exercised against a real runtime (r33LocalGovernanceFixture) three ways:
// without credentials, as a live named viewer, and with the break-glass
// token. Invariants enforced for every route:
//   - without credentials, only the explicitly public routes may succeed;
//   - a viewer never succeeds on a state-changing (non-GET/HEAD) route;
//   - no route panics on a minimal request.
//
// Set WAF_ROUTE_MATRIX_OUT=<file> to write the full matrix as Markdown.

var publicRoutes = map[string]bool{
	"GET /{$}":                   true, // console page
	"GET /theme.css":             true,
	"GET /api/admin/oidc/status": true, // tells the login page which methods exist
	"POST /auth/oidc/start":      true,
	"GET /auth/oidc/callback":    true,
	"POST /api/login":            true,
}

// State-changing routes a viewer may legitimately use on their own account.
var selfServiceMutations = map[string]bool{
	"POST /api/logout":                    true,
	"POST /api/users/password":            true, // own password only; checked in the handler
	"POST /api/users/totp/enroll":         true, // own account only; checked in the handler
	"POST /api/users/totp/confirm":        true, // own account only; checked in the handler
	"POST /api/users/totp/disable":        true, // own account only; checked in the handler
	"POST /api/users/totp/reset-recovery": true, // own account only; checked in the handler
}

type routeRow struct {
	Pattern, Wrapper            string
	Unauth, Viewer, BreakGlass  int
	Mutation, FenceAllowed, Hit bool
}

var routeLine = regexp.MustCompile(`mux\.HandleFunc\("([A-Z]+) ([^"]+)",\s*([^\n]*)`)
var pathParam = regexp.MustCompile(`\{[^}]*\}`)

func adminRoutePatterns(t *testing.T) []routeRow {
	t.Helper()
	src, err := os.ReadFile("admin.go")
	if err != nil {
		t.Fatal(err)
	}
	var rows []routeRow
	seen := map[string]bool{}
	for _, m := range routeLine.FindAllStringSubmatch(string(src), -1) {
		pattern := m[1] + " " + m[2]
		if seen[pattern] {
			t.Fatalf("route registered twice: %s", pattern)
		}
		seen[pattern] = true
		wrapper := "inline"
		if w := regexp.MustCompile(`^a\.(\w+)`).FindStringSubmatch(m[3]); w != nil {
			wrapper = w[1]
		}
		if strings.HasPrefix(m[3], "a.authRole(") || strings.HasPrefix(m[3], "a.authWithScope(") {
			if r := regexp.MustCompile(`^a\.\w+\((role\w+)`).FindStringSubmatch(m[3]); r != nil {
				wrapper += "(" + r[1] + ")"
			}
		}
		mut := m[1] != http.MethodGet && m[1] != http.MethodHead
		rows = append(rows, routeRow{Pattern: pattern, Wrapper: wrapper, Mutation: mut, FenceAllowed: !mut || policyReviewMutationAllowed(m[1], pattern)})
	}
	if len(rows) < 150 {
		t.Fatalf("route parse found only %d routes", len(rows))
	}
	return rows
}

func concretePath(p string) string {
	p = strings.ReplaceAll(p, "{$}", "")
	return pathParam.ReplaceAllString(p, "fixture0000000000000000000000000")
}

func TestCoreRouteAuthorizationMatrix(t *testing.T) {
	a, _ := r33LocalGovernanceFixture(t)
	testLiveSession(a, "matrix-viewer", roleViewer)
	var viewerAccount string
	for _, u := range a.srv.rt.Load().cfg.Users {
		if u.Username == "matrix-viewer" {
			viewerAccount = u.AccountID
		}
	}
	// A fresh session per call: a route that ends the session (logout) must
	// not turn every later "viewer" request into an unauthenticated one.
	viewer := func() string {
		tok, err := a.sessions.createLocalWithError("matrix-viewer", viewerAccount, roleViewer)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	inner := withTestTLS(a.handler())
	var panics []string
	call := func(row *routeRow, token string) int {
		method, path, _ := strings.Cut(row.Pattern, " ")
		var body *strings.Reader
		if row.Mutation {
			body = strings.NewReader("{}")
		} else {
			body = strings.NewReader("")
		}
		req := httptest.NewRequest(method, concretePath(path), body)
		if row.Mutation {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		func() {
			defer func() {
				if p := recover(); p != nil {
					panics = append(panics, fmt.Sprintf("%s (%v)", row.Pattern, p))
					rec.Code = -1
				}
			}()
			inner.ServeHTTP(rec, req)
		}()
		return rec.Code
	}
	rows := adminRoutePatterns(t)
	var failures []string
	for i := range rows {
		row := &rows[i]
		row.Unauth = call(row, "")
		if !publicRoutes[row.Pattern] && row.Unauth >= 200 && row.Unauth < 400 {
			failures = append(failures, fmt.Sprintf("%s succeeds without credentials (%d)", row.Pattern, row.Unauth))
		}
		if row.Mutation {
			row.Viewer = call(row, viewer())
			if row.Viewer >= 200 && row.Viewer < 300 && !selfServiceMutations[row.Pattern] {
				failures = append(failures, fmt.Sprintf("%s succeeds for a viewer (%d)", row.Pattern, row.Viewer))
			}
			row.BreakGlass = call(row, a.token)
		}
	}
	// Regression for finding 1: no pending account review is not disclosed to
	// a viewer (403, not 409).
	for _, row := range rows {
		if row.Pattern == "POST /api/users/decision" && row.Viewer != http.StatusForbidden {
			failures = append(failures, fmt.Sprintf("account decision answers a viewer with %d, want 403", row.Viewer))
		}
	}
	// Regression for finding 2: reviewed governance routes refuse callers who
	// are not live named identities before parsing any input.
	identityFirst := map[string]bool{
		"POST /api/syslog/test": true, "POST /api/notifications/test": true,
		"DELETE /api/security/sequence/exceptions/{exception_id}": true,
		"POST /api/security/object-locators/overrides":            true, "DELETE /api/security/object-locators/overrides/{override_id}": true,
		"POST /api/security/bola/policies": true, "DELETE /api/security/bola/policies/{policy_id}": true,
		"POST /api/security/operations/{id}/ignore": true,
	}
	for _, row := range rows {
		if identityFirst[row.Pattern] && (row.BreakGlass != http.StatusForbidden || row.Viewer != http.StatusForbidden) {
			failures = append(failures, fmt.Sprintf("%s must refuse before parsing: viewer=%d break-glass=%d", row.Pattern, row.Viewer, row.BreakGlass))
		}
	}
	for _, p := range panics {
		failures = append(failures, "panic: "+p)
	}
	if out := os.Getenv("WAF_ROUTE_MATRIX_OUT"); out != "" {
		writeRouteMatrix(t, out, rows)
	}
	sort.Strings(failures)
	for _, f := range failures {
		t.Error(f)
	}
}

func writeRouteMatrix(t *testing.T, path string, rows []routeRow) {
	t.Helper()
	var b strings.Builder
	mut, fenced := 0, 0
	for _, r := range rows {
		if r.Mutation {
			mut++
			if !r.FenceAllowed {
				fenced++
			}
		}
	}
	fmt.Fprintf(&b, "# Convergence A — admin route authorization matrix\n\nGenerated by `TestCoreRouteAuthorizationMatrix` (WAF_ROUTE_MATRIX_OUT). %d routes, %d state-changing, %d of those refused at the policy-review fence. Each route was called with a minimal request against a real runtime: without credentials, as a live named viewer, and with the break-glass token (status codes shown; mutations only for the last two). This is authorization evidence for C2, not proof that each handler's side effects are correct.\n\n", len(rows), mut, fenced)
	b.WriteString("| Route | Wrapper | Fence | No credentials | Viewer | Break-glass |\n|---|---|---|---|---|---|\n")
	code := func(c int, used bool) string {
		if !used {
			return "—"
		}
		return fmt.Sprint(c)
	}
	for _, r := range rows {
		fence := "read"
		if r.Mutation {
			fence = map[bool]string{true: "admitted", false: "fenced"}[r.FenceAllowed]
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %d | %s | %s |\n", r.Pattern, r.Wrapper, fence, r.Unauth, code(r.Viewer, r.Mutation), code(r.BreakGlass, r.Mutation))
	}
	b.WriteString("\n<!-- documentation-review: 2026-12-22; classification: generated C2 authorization evidence; current-authority: DOCUMENTATION_INDEX.md -->\n")
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}
