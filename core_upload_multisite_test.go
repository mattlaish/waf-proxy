package main

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Deferred: source definition only; no daemon or network operation.
func TestE11MultiSiteStartupBinding(t *testing.T) {
	p := &uploadScanningConfig{Sites: []string{"alpha", "beta"}, Socket: "/run/fixture/scanner.sock", UID: 1234, ApprovedLocalContract: true, MaxBytes: 1024, TimeoutSeconds: 1, MaxSignatureAgeHours: 24}
	c := Config{UploadScanning: p, Sites: []SiteConfig{{Name: "alpha", Listen: ":8443", Pool: "a", Hostnames: []string{"a.invalid"}}, {Name: "beta", Listen: ":9443", Pool: "b", Hostnames: []string{"b.invalid"}}, {Name: "other", Listen: ":10443"}}}
	if err := validateUploadScanning(c); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*Config, *uploadScanningConfig)
	}{
		{"both forms", func(_ *Config, p *uploadScanningConfig) { p.Site = "alpha" }},
		{"duplicate", func(_ *Config, p *uploadScanningConfig) { p.Sites = []string{"alpha", "alpha"} }},
		{"missing", func(_ *Config, p *uploadScanningConfig) { p.Sites = []string{"alpha", "missing"} }},
		{"empty", func(_ *Config, p *uploadScanningConfig) { p.Sites = []string{} }},
		{"shared listener", func(c *Config, _ *uploadScanningConfig) { c.Sites[2].Listen = "127.0.0.1:8443" }},
		{"AI on", func(c *Config, _ *uploadScanningConfig) { c.Sites[1].AIMode = "advisory" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cc := c
			pp := *p
			cc.UploadScanning = &pp
			cc.Sites = append([]SiteConfig(nil), c.Sites...)
			tc.change(&cc, &pp)
			if validateUploadScanning(cc) == nil {
				t.Fatal("invalid binding accepted")
			}
		})
	}
	if !localClamdSupported() {
		t.Skip("Linux peer credentials required")
	}
	a, g, err := configuredUploadScanning(c)
	if err != nil {
		t.Fatal(err)
	}
	b := g.forSite("beta")
	if b == nil || b == g || b.scanner != a || b.slot != g.slot || b.failure != g.failure || g.matches("other") || !reflect.DeepEqual(g.siteNames(), p.Sites) {
		t.Fatal("site identities or budgets")
	}
	s := &server{bootCfg: c, scanner: a, uploadGate: g}
	if err = s.uploadStartupBoundary(c); err != nil {
		t.Fatal(err)
	}
	cc := c
	cc.Sites = append([]SiteConfig(nil), c.Sites...)
	cc.Sites[1].Pool = "different"
	if s.uploadStartupBoundary(cc) == nil {
		t.Fatal("protected route rebound")
	}
}

func TestE11MultiSiteSharedCapacityAndSiteAttribution(t *testing.T) {
	g := e113Gate(t, uploadFailurePolicy{quarantine: true, ttl: time.Hour}, e113Engine(true, scannerClean), true)
	b := &uploadScanGate{site: "beta", scanner: g.scanner, slot: g.slot, failure: g.failure}
	g.boundSites = []string{g.site, b.site}
	g.children = map[string]*uploadScanGate{b.site: b}
	cross := httptest.NewRecorder()
	g.capture(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.forward(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("cross-site receipt accepted") })).ServeHTTP(w, r)
	})).ServeHTTP(cross, uploadRequest([]byte("fixture"), "application/octet-stream"))
	if cross.Code != http.StatusServiceUnavailable {
		t.Fatal("cross-site receipt not refused")
	}
	g.slot <- struct{}{}
	w := httptest.NewRecorder()
	b.capture(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("shared slot ignored") })).ServeHTTP(w, uploadRequest([]byte("fixture"), "application/octet-stream"))
	<-g.slot
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("shared slot not refused")
	}
	for i := 0; i < quarantineMaxItems+1; i++ {
		if i%2 == 0 {
			g.quarantine([]byte("fixture"))
		} else {
			b.quarantine([]byte("fixture"))
		}
	}
	items := g.quarantineList()
	if len(items) != quarantineMaxItems {
		t.Fatal("shared quarantine cap")
	}
	var id string
	for _, item := range items {
		if item.Site == b.site {
			id = item.ID
			break
		}
	}
	if id == "" || g.deleteQuarantine("admin", id) != http.StatusNoContent {
		t.Fatal("site-aware deletion")
	}
	found := false
	for _, e := range g.failure.audit.Load().list(0) {
		if e.Action == "upload.quarantine_deleted" && strings.Contains(e.Detail, "site=beta id="+id) {
			found = true
		}
	}
	if !found {
		t.Fatal("missing site attribution")
	}
}
