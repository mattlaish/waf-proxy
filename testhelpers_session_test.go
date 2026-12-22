package main

import (
	"crypto/tls"
	"net/http"
)

// testLiveSession creates a password session that is backed by a live
// configured user, as production authentication now revalidates every
// password session against the current runtime user set.
func testLiveSession(a *adminServer, user, role string) string {
	accountID, err := newLocalAccountID()
	if err != nil {
		panic(err)
	}
	u := UserConfig{AccountID: accountID, Username: user, Role: role}
	if rt := a.srv.rt.Load(); rt != nil {
		rt.cfg.Users = append(rt.cfg.Users, u) // test-only, before serving
	} else {
		a.srv.rt.Store(&runtimeState{cfg: Config{Users: []UserConfig{u}}})
	}
	token, err := a.sessions.createLocalWithError(user, accountID, role)
	if err != nil {
		panic(err)
	}
	return token
}

// withTestTLS marks in-process requests as TLS-terminated. Named password
// governance identities are only admitted over TLS; these tests exercise
// authorization, not transport.
func withTestTLS(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			r.TLS = &tls.ConnectionState{}
		}
		h.ServeHTTP(w, r)
	})
}

// testCaptureRuleSnapshots records the live rule bytes for every site, as a
// real runtime build does, so reviewed config changes can pin them.
func testCaptureRuleSnapshots(rt *runtimeState) {
	rt.ruleSnapshots = map[string]ruleSnapshot{}
	for _, s := range rt.cfg.Sites {
		for _, p := range rt.cfg.Policies {
			if p.Name == s.Policy {
				if snap := captureEffectiveRules(p.RulesPath); snap != nil {
					rt.ruleSnapshots[s.Name] = *snap
				}
			}
		}
	}
}
