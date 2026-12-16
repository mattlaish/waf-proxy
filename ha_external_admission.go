package main

// Optional Linux-only, node-local new-request admission. The external
// fencing authority remains outside WAF. No peer heartbeat, config digest or
// grant is proof of exclusive VIP ownership or cancellation of in-flight work.
import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const haExternalGrantMaxSeconds = 60
const haExternalGrantMaxBytes = 1024

type haAdmissionSite struct {
	Name     string   `json:"site"`
	RulesSHA string   `json:"rules_sha256"`
	ChainSHA []string `json:"certificate_chain_sha256"`
}

type haAdmissionEvidence struct {
	Generation       string            `json:"generation"`
	RuntimeSHA       string            `json:"runtime_sha256"`
	Sites            []haAdmissionSite `json:"sites"`
	TicketConfigured bool              `json:"shared_ticket_secret_configured"`
	validUntil       time.Time
	validFrom        time.Time
}

type haExternalGrant struct {
	Version    int    `json:"version"`
	Generation string `json:"generation"`
	RuntimeSHA string `json:"runtime_sha256"`
	Issued     int64  `json:"issued_unix"`
	Expires    int64  `json:"expires_unix"`
}

func validateHAExternalAdmission(c Config) error {
	if !c.HA.RequireExternalAdmission {
		return nil
	}
	if !haExternalAdmissionSupported() || !c.HA.Enabled || c.HA.SyncConfig || !nativeLifecycleAllowed(c) || len(c.Sites) == 0 || len(c.Sites) > 128 {
		return errors.New("external HA admission requires Linux native TLS HA with config sync disabled")
	}
	for _, site := range c.Sites {
		if site.ManageIP || site.TLSCert == "" || site.TLSKeyProvider.Configured() || !exactLifecycleHosts(site) {
			return errors.New("external HA admission requires exact native TLS sites and externally managed addresses")
		}
	}
	return nil
}

// Immutable evidence from the actual loaded runtime, not from a fresh read of
// rules/certificate paths. This deliberately does not attest API stores, backend
// CA contents, local secrets or the external controller. No private key or
// session-ticket material is exported.
func buildHAAdmissionEvidence(rt *runtimeState, tickets *tlsSessionTicketManager, now time.Time) (*haAdmissionEvidence, error) {
	if !rt.cfg.HA.RequireExternalAdmission {
		return nil, nil
	}
	generation, err := newDeliveryEventID()
	if err != nil {
		return nil, err
	}
	e := &haAdmissionEvidence{Generation: generation, TicketConfigured: tickets.enabled()}
	for _, cfg := range rt.cfg.Sites {
		snapshot, ok := rt.ruleSnapshots[cfg.Name]
		if !ok || !validRuleSnapshot(snapshot) {
			return nil, errors.New("HA admission requires captured rules for every site")
		}
		lr := rt.listeners[runtimeListenerKey(rt.cfg, cfg.Listen)]
		if lr == nil {
			return nil, errors.New("HA admission listener missing")
		}
		entry := haAdmissionSite{Name: cfg.Name, RulesSHA: snapshot.SHA}
		for _, host := range cfg.Hostnames {
			site := lr.lookup(host)
			if site == nil || site.cfg.Name != cfg.Name || site.cert == nil {
				return nil, errors.New("HA admission loaded certificate missing or ambiguous")
			}
			if _, err := lifecycleTLSLeaf(*site.cert, cfg.Hostnames, now); err != nil {
				return nil, errors.New("HA admission certificate invalid")
			}
			chain := make([]string, 0, len(site.cert.Certificate))
			if len(site.cert.Certificate) > 16 {
				return nil, errors.New("HA admission certificate chain too large")
			}
			for _, der := range site.cert.Certificate {
				cert, err := x509.ParseCertificate(der)
				if err != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
					return nil, errors.New("HA admission certificate chain invalid")
				}
				if e.validFrom.IsZero() || cert.NotBefore.After(e.validFrom) {
					e.validFrom = cert.NotBefore
				}
				if e.validUntil.IsZero() || cert.NotAfter.Before(e.validUntil) {
					e.validUntil = cert.NotAfter
				}
				chain = append(chain, reviewHash(der))
			}
			if entry.ChainSHA == nil {
				entry.ChainSHA = chain
			} else if !equalHAChain(entry.ChainSHA, chain) {
				return nil, errors.New("HA admission certificate chain ambiguous")
			}
		}
		e.Sites = append(e.Sites, entry)
	}
	sort.Slice(e.Sites, func(i, j int) bool { return e.Sites[i].Name < e.Sites[j].Name })
	shared := haDigest(rt.cfg)
	if !validHADigest(shared) || e.validUntil.IsZero() {
		return nil, errors.New("HA admission evidence unavailable")
	}
	raw, err := json.Marshal(struct {
		Shared  string            `json:"shared_config_sha256"`
		Version string            `json:"version"`
		Commit  string            `json:"commit"`
		Sites   []haAdmissionSite `json:"sites"`
		Tickets bool              `json:"shared_ticket_secret_configured"`
	}{shared, buildVersion, buildCommit, e.Sites, e.TicketConfigured})
	if err != nil {
		return nil, err
	}
	e.RuntimeSHA = reviewHash(raw)
	return e, nil
}
func equalHAChain(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func haGrantValid(raw []byte, e *haAdmissionEvidence, now time.Time) bool {
	if e == nil || !validDeliveryEventID(e.Generation) || !validHADigest(e.RuntimeSHA) || now.Before(e.validFrom) || !now.Before(e.validUntil) || len(raw) == 0 || len(raw) > haExternalGrantMaxBytes {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 5 {
		return false
	}
	for _, k := range []string{"version", "generation", "runtime_sha256", "issued_unix", "expires_unix"} {
		if _, ok := fields[k]; !ok {
			return false
		}
	}
	var g haExternalGrant
	if decodeHAJSON(bytes.NewReader(raw), &g) != nil || g.Version != 1 || g.Generation != e.Generation || g.RuntimeSHA != e.RuntimeSHA {
		return false
	}
	// Subtraction is safe after positive, ordered timestamps are established.
	return g.Issued > 0 && g.Expires > g.Issued && g.Expires-g.Issued <= haExternalGrantMaxSeconds && now.Unix() >= g.Issued && now.Unix() < g.Expires
}

func (s *server) haNewRequestAllowed(rt *runtimeState) bool {
	if rt == nil {
		return false
	}
	if !rt.cfg.HA.RequireExternalAdmission {
		return true
	}
	if !rt.haAdmissionCommitted.Load() || s.draining.Load() || s.rt.Load() != rt {
		return false
	}
	if rt.cfg.HA.RequireRejoinBaseline && !haRejoinBaselineMatches(rt) {
		return false
	}
	raw, err := readHAExternalGrant()
	return err == nil && haGrantValid(raw, rt.haAdmission, time.Now()) && s.rt.Load() == rt && rt.haAdmissionCommitted.Load() && !s.draining.Load()
}

// Startup remains held when original policy journal/config evidence is missing
// or unresolved. Never create missing history merely to admit traffic. A held
// startup requires independently corrected evidence and a fresh restart.
func (s *server) confirmHAStartupAdmission(rt *runtimeState) bool {
	if rt == nil || rt.haAdmission == nil || s.configPath == "" {
		return false
	}
	dir, err := filepath.Abs(s.configPath + ".policy-review")
	if err != nil {
		return false
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !securityHistoryOwned(st) {
		return false
	}
	st, err = os.Lstat(filepath.Join(dir, "journal.lock"))
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() != 0 || !securityHistoryOwned(st) || !deliverySingleLink(st) {
		return false
	}
	j, err := openReviewJournal(s.configPath)
	if err != nil {
		return false
	}
	defer j.close()
	raw, err := json.Marshal(rt.cfg)
	if err != nil || !confirmReviewConfig(s.configPath, rt.cfg, reviewHash(raw)) {
		return false
	}
	configDir, err := filepath.Abs(filepath.Dir(s.configPath))
	return err == nil && verifyAPIStateDir(configDir, false) == nil
}
