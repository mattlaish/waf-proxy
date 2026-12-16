package main

import (
	"fmt"
	"testing"
)

func TestE031ConfiguredScopeDerivation(t *testing.T) {
	cfg := Config{L7Abuse: L7AbuseConfig{Enabled: true, RequestsPerWindow: 1, TLSHandshakePerWindow: 1}, Sites: []SiteConfig{
		{Name: "a", Listen: ":443", TLSCert: "cert", TLSKey: "key"},
		{Name: "b", Listen: ":443", TLSCert: "cert", TLSKey: "key"},
		{Name: "c", Listen: ":8080"},
	}}
	sites, listeners := l7ConfiguredScopes(cfg)
	if len(sites) != 3 || len(listeners) != 1 || listeners[0] != ":443" {
		t.Fatalf("sites=%v listeners=%v", sites, listeners)
	}
	if err := validateL7ConfigScopes(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Sites[1].Name = "a"
	if err := validateL7ConfigScopes(cfg); err == nil {
		t.Fatal("duplicate site scope accepted")
	}
	cfg.Sites = nil
	for i := 0; i < l7AbuseMaxScopes+1; i++ {
		cfg.Sites = append(cfg.Sites, SiteConfig{Name: fmt.Sprint(i), Listen: ":80"})
	}
	if err := validateL7ConfigScopes(cfg); err == nil {
		t.Fatal("too many sites accepted")
	}
	cfg.L7Abuse.Enabled = false
	if err := validateL7ConfigScopes(cfg); err != nil {
		t.Fatal("disabled limiter must not impose capacity scope limit")
	}
}
