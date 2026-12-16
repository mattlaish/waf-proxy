package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/corazawaf/coraza/v3"
	"io"
	"net/http"
	"os"
	"time"
	"waf-proxy/internal/rulebundle"
)

var errRuleBatchHealth = errors.New("rule batch health refused")

// Fresh bounded probes, never the optimistic initial healthy counters. Reuse
// configured monitor destinations and TLS, no arbitrary user-supplied URL.
// Called only for an approved rule batch inside the existing durable intent.
// It verifies backend health, not real client-path correctness or absence of
// false positives. An unresolved outcome fences further reviewed applies.
func checkRuleBatchHealth(rt *runtimeState, candidate Config) error {
	if rt == nil {
		return errors.New("rule batch runtime unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	pools := map[string]bool{}
	attempts := 0
	for _, site := range candidate.Sites {
		if site.RuleVersion == nil || pools[site.Pool] {
			continue
		}
		pools[site.Pool] = true
		p := rt.pools[site.Pool]
		if p == nil || len(p.members) == 0 {
			return errors.New("rule batch pool unavailable")
		}
		mon := p.monitor
		if mon.Type != "http" && mon.Type != "https" && mon.Type != "tcp" {
			return errors.New("rule batch requires configured health monitor")
		}
		timeout := secOr(mon.TimeoutSec, 2)
		if timeout > 3*time.Second {
			timeout = 3 * time.Second
		}
		transport, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			return errors.New("health transport unavailable")
		}
		tr := transport.Clone()
		tr.Proxy = nil
		tr.TLSClientConfig = p.backendTLS
		client := &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		healthy := false
		for _, m := range p.members {
			attempts++
			if attempts > 32 || ctx.Err() != nil {
				break
			}
			if probe(ctx, client, mon, m, timeout) {
				healthy = true
				break
			}
		}
		tr.CloseIdleConnections()
		if !healthy || ctx.Err() != nil {
			return errors.New("rule batch fresh backend health refused")
		}
	}
	if len(pools) == 0 {
		return errors.New("rule batch has no monitored managed site")
	}
	return nil
}

// This is the compatibility receipt expected from a separately pinned target
// binary by the existing offline source replacement tool. No live config is
// loaded, no service starts, and no stored state is rewritten.
func verifyRuleVersionConfig(name string) error {
	f, e := os.Open(name)
	if e != nil {
		return e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > 40<<20 {
		return errors.New("invalid managed config image")
	}
	raw, e := io.ReadAll(io.LimitReader(f, (40<<20)+1))
	if e != nil || int64(len(raw)) != st.Size() {
		return errors.New("invalid managed config bytes")
	}
	var cfg Config
	if e = json.Unmarshal(raw, &cfg); e != nil {
		return e
	}
	if e = validateRuleVersions(cfg); e != nil {
		return e
	}
	count := 0
	for _, site := range cfg.Sites {
		v := site.RuleVersion
		if v == nil {
			continue
		}
		count++
		directives := ruleEffectiveDirectives(cfg, site)
		if directives == "" {
			return errors.New("managed site policy unavailable")
		}
		for _, snap := range []ruleSnapshot{v.Current, v.Previous} {
			wc := coraza.NewWAFConfig()
			var frozen *rulebundle.Filesystem
			if rulebundle.Is(snap.Text) {
				b, e := rulebundle.Decode(snap.Text)
				if e != nil {
					return e
				}
				frozen = b.FS()
				wc = wc.WithRootFS(frozen).WithDirectivesFromFile(b.Entry)
			} else {
				wc = wc.WithDirectives(snap.Text)
			}
			w, e := coraza.NewWAF(wc.WithDirectives(directives).WithDirectives("\nSecAuditEngine Off\n"))
			if e != nil {
				return e
			}
			if frozen != nil {
				e = frozen.Check()
			}
			if closer, ok := w.(io.Closer); ok {
				_ = closer.Close()
			}
			if e != nil {
				return e
			}
		}
	}
	if count == 0 {
		return errors.New("no managed rule versions")
	}
	return nil
}
