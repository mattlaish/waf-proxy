package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"waf-proxy/internal/rulebundle"
)

// Existing offline image authority supplies an inherited read-only directory
// descriptor to /etc/waf's captured image, not a live path on the target host.
// Resolve logical installed names through that root. The parent verifies the
// complete manifest; native capture proves the selected parser's closure.
func verifyPackageRuleDependencies(dir string, lifecycle ...*bool) error {
	root, e := os.OpenRoot(dir)
	if e != nil {
		return e
	}
	defer root.Close()
	st, e := root.Lstat("config.json")
	if e != nil || !st.Mode().IsRegular() || !deliverySingleLink(st) || st.Size() <= 0 || st.Size() > 40<<20 {
		return errors.New("config image refused")
	}
	f, e := root.Open("config.json")
	if e != nil {
		return e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !os.SameFile(st, opened) {
		return errors.New("config image changed")
	}
	raw, e := io.ReadAll(io.LimitReader(f, (40<<20)+1))
	if e != nil || int64(len(raw)) != st.Size() {
		return errors.New("config image refused")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if packageJSONValue(decoder, 0) != nil {
		return errors.New("config image refused")
	}
	if _, e := decoder.Token(); e != io.EOF {
		return errors.New("trailing config image")
	}
	var c Config
	if json.Unmarshal(raw, &c) != nil {
		return errors.New("config image refused")
	}
	if err := validateSiteLifecycleState(c); err != nil {
		return err
	}
	if len(lifecycle) >= 1 && lifecycle[0] != nil {
		*lifecycle[0] = c.SiteLifecycleVersion == 1 || c.DurableSecurityHistoryIngress
	}
	for _, site := range c.Sites {
		if site.TLSLeafSHA256 != "" {
			if err := verifyLifecycleTLS(root, site); err != nil {
				return err
			}
			if len(lifecycle) >= 2 && lifecycle[1] != nil {
				*lifecycle[1] = true
			}
		}
	}
	names := []string{}
	if len(c.Policies) == 0 {
		v := c.Rules
		if v == "" {
			v = "coraza.conf"
		}
		names = append(names, v)
	} else {
		for _, p := range c.Policies {
			names = append(names, p.RulesPath)
		}
	}
	if len(names) == 0 || len(names) > 128 {
		return errors.New("rule inventory refused")
	}
	seen := map[string]bool{}
	total := 0
	for _, name := range names {
		if name == "" || path.Clean(name) != name || strings.ContainsAny(name, "\\\x00\r\n") || strings.HasPrefix(name, "../") {
			return errors.New("noncanonical rule path")
		}
		logical := name
		if !strings.HasPrefix(name, "/") {
			logical = "/etc/waf/" + name
		}
		if !strings.HasPrefix(logical, "/etc/waf/") {
			return errors.New("external dependency refused")
		}
		if seen[logical] {
			continue
		}
		seen[logical] = true
		rel := strings.TrimPrefix(path.Dir(logical), "/etc/waf")
		rel = strings.TrimPrefix(rel, "/")
		if rel == "" {
			rel = "."
		}
		for p := rel; p != "."; p = path.Dir(p) {
			x, e := root.Lstat(p)
			if e != nil || !x.IsDir() || x.Mode()&os.ModeSymlink != 0 {
				return errors.New("rule root refused")
			}
		}
		sub, e := root.OpenRoot(rel)
		if e != nil {
			return e
		}
		bundle, e := rulebundle.CaptureRoot(sub, logical)
		sub.Close()
		if e != nil {
			return e
		}
		encoded, e := rulebundle.Encode(bundle)
		if e != nil {
			return e
		}
		total += len(encoded)
		if total > 32<<20 {
			return errors.New("rule closure budget exceeded")
		}
	}
	return nil
}
