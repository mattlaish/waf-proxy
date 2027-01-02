package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"sort"
	"time"

	"waf-proxy/internal/hsm"
	"waf-proxy/internal/tlsfront"
	"waf-proxy/internal/vectoraccel"
)

// reviewServiceSettings is the optional reviewed projection of every node
// setting that has no other reviewed scope: global rule path and body limit,
// trusted proxies, L7 abuse, CIDR policy, AI, notifications, syslog, HSM,
// TLS and vector acceleration, upload scanning, HA, and the per-site AI mode,
// management address, HSM key provider and login CAPTCHA.
//
// Secrets never enter the projection or the review journal. Each appears
// blank in its section and as a fingerprint in SecretFingerprints. At apply,
// a fingerprint equal to the active value keeps it; one equal to the saved
// draft's value takes the secret from the draft (so a new secret is typed once
// into a draft form); an empty fingerprint clears it. The candidate digest
// binds the exact secret bytes, so a draft edited after submission cannot be
// applied under the reviewed version.
//
// Omission (nil) preserves every current value, which keeps historical
// canonical review snapshots valid.
type reviewServiceSettings struct {
	Rules              string                      `json:"rules"`
	RequestBodyLimit   int                         `json:"request_body_limit"`
	TrustedProxyCIDRs  []string                    `json:"trusted_proxy_cidrs"`
	L7Abuse            L7AbuseConfig               `json:"l7_abuse"`
	CIDRPolicy         CIDRPolicyConfig            `json:"cidr_policy"`
	AI                 AIConfig                    `json:"ai"`
	Notify             NotifyConfig                `json:"notify"`
	HA                 HAConfig                    `json:"ha"`
	Syslog             SyslogConfig                `json:"syslog"`
	HSM                hsm.RuntimeConfig           `json:"hsm"`
	TLSAcceleration    tlsfront.AccelerationConfig `json:"tls_acceleration"`
	VectorAcceleration vectoraccel.Config          `json:"vector_acceleration"`
	UploadScanning     *uploadScanningConfig       `json:"upload_scanning"`
	Sites              []reviewServiceSite         `json:"sites"`
	SecretFingerprints []reviewSecretFingerprint   `json:"secret_fingerprints"`
}

// reviewSecretFingerprint names one secret field (sorted by Field). A list
// is used because review JSON object keys must be lowercase identifiers.
type reviewSecretFingerprint struct {
	Field       string `json:"field"`
	Fingerprint string `json:"fingerprint"`
}

type reviewServiceSite struct {
	Name            string              `json:"name"`
	AIMode          string              `json:"ai_mode"`
	ManageIP        bool                `json:"manage_ip"`
	ManageInterface string              `json:"manage_interface"`
	ManagePrefixLen int                 `json:"manage_prefix_len"`
	TLSKeyProvider  hsm.KeyConfig       `json:"tls_key_provider"`
	LoginCaptcha    *loginCaptchaConfig `json:"login_captcha"`
}

// serviceSettingsError carries an operator-facing reason through the review
// endpoints, which otherwise answer with a generic refusal.
type serviceSettingsError struct{ msg string }

func (e serviceSettingsError) Error() string { return e.msg }
func serviceErr(msg string) error            { return serviceSettingsError{msg} }

const (
	secretAIKey      = "ai.api_key"
	secretAIKeyRef   = "ai.api_key_ref"
	secretWebhookURL = "notify.webhook_url"
	secretHAPeer     = "ha.peer_token"
)

func secretCaptchaKey(site string) string { return "sites/" + site + "/login_captcha.secret_key" }
func secretHSMPIN(site string) string     { return "sites/" + site + "/tls_key_provider.pin_secret_ref" }

func secretFingerprint(v string) string {
	if v == "" {
		return ""
	}
	h := sha256.Sum256([]byte("waf-proxy review secret v1\x00" + v))
	return "sha256:" + hex.EncodeToString(h[:8])
}

// configSecrets lists every secret field of c by its fingerprint key.
func configSecrets(c Config) map[string]string {
	out := map[string]string{
		secretAIKey: c.AI.APIKey, secretAIKeyRef: c.AI.APIKeyRef,
		secretWebhookURL: c.Notify.WebhookURL, secretHAPeer: c.HA.PeerToken,
	}
	for _, s := range c.Sites {
		out[secretHSMPIN(s.Name)] = s.TLSKeyProvider.PINSecretRef
		if s.LoginCaptcha != nil {
			out[secretCaptchaKey(s.Name)] = s.LoginCaptcha.SecretKey
		} else {
			out[secretCaptchaKey(s.Name)] = ""
		}
	}
	return out
}

func reviewedServiceSettings(c Config) *reviewServiceSettings {
	v := &reviewServiceSettings{
		Rules: c.Rules, RequestBodyLimit: c.RequestBodyLimit,
		TrustedProxyCIDRs: append([]string{}, c.TrustedProxyCIDRs...),
		L7Abuse:           c.L7Abuse, CIDRPolicy: c.CIDRPolicy,
		AI: c.AI, Notify: c.Notify, HA: c.HA, Syslog: c.Syslog, HSM: c.HSM,
		TLSAcceleration: c.TLSAcceleration, VectorAcceleration: c.VectorAcceleration,
		Sites: make([]reviewServiceSite, 0, len(c.Sites)),
	}
	if c.UploadScanning != nil {
		u := *c.UploadScanning
		v.UploadScanning = &u
	}
	// Secrets are represented only by fingerprint; the durable ingress switch
	// belongs to runtime_settings and the webhook clear flag is draft-only.
	v.AI.APIKey, v.AI.APIKeyRef = "", ""
	v.Notify.WebhookURL, v.Notify.ClearWebhook, v.Notify.DurableIngress = "", false, false
	v.HA.PeerToken = ""
	for _, s := range c.Sites {
		site := reviewServiceSite{Name: s.Name, AIMode: s.AIMode, ManageIP: s.ManageIP, ManageInterface: s.ManageInterface, ManagePrefixLen: s.ManagePrefixLen, TLSKeyProvider: s.TLSKeyProvider}
		site.TLSKeyProvider.PINSecretRef = ""
		if s.LoginCaptcha != nil {
			lc := *s.LoginCaptcha
			lc.SecretKey = ""
			site.LoginCaptcha = &lc
		}
		v.Sites = append(v.Sites, site)
	}
	secrets := configSecrets(c)
	keys := make([]string, 0, len(secrets))
	for k := range secrets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	v.SecretFingerprints = make([]reviewSecretFingerprint, 0, len(keys))
	for _, k := range keys {
		v.SecretFingerprints = append(v.SecretFingerprints, reviewSecretFingerprint{k, secretFingerprint(secrets[k])})
	}
	return v
}

func sameJSON(a, b any) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

func reviewServiceSettingsChanged(a, b Config) bool {
	return !sameJSON(reviewedServiceSettings(a), reviewedServiceSettings(b))
}

// reviewedServiceSettingsDiff names the changed sections, for messages.
func reviewedServiceSettingsDiff(cur, next *reviewServiceSettings) []string {
	var out []string
	add := func(name string, a, b any) {
		if !sameJSON(a, b) {
			out = append(out, name)
		}
	}
	add("rules", cur.Rules, next.Rules)
	add("request_body_limit", cur.RequestBodyLimit, next.RequestBodyLimit)
	add("trusted_proxy_cidrs", cur.TrustedProxyCIDRs, next.TrustedProxyCIDRs)
	add("l7_abuse", cur.L7Abuse, next.L7Abuse)
	add("cidr_policy", cur.CIDRPolicy, next.CIDRPolicy)
	add("ai", cur.AI, next.AI)
	add("notify", cur.Notify, next.Notify)
	add("ha", cur.HA, next.HA)
	add("syslog", cur.Syslog, next.Syslog)
	add("hsm", cur.HSM, next.HSM)
	add("tls_acceleration", cur.TLSAcceleration, next.TLSAcceleration)
	add("vector_acceleration", cur.VectorAcceleration, next.VectorAcceleration)
	add("upload_scanning", cur.UploadScanning, next.UploadScanning)
	add("sites", cur.Sites, next.Sites)
	add("secret_fingerprints", cur.SecretFingerprints, next.SecretFingerprints)
	return out
}

// applyReviewedServiceSettings applies an isolated service settings change.
// draft, when non-nil, is the saved configuration draft that may supply new
// secret values by fingerprint.
func applyReviewedServiceSettings(current Config, target *Config, next reviewPolicySet, draft *Config) error {
	cur := reviewedServiceSettings(current)
	if next.ServiceSettings == nil || sameJSON(next.ServiceSettings, cur) {
		return nil
	}
	v := *next.ServiceSettings
	before := policyProjection(current)
	if next.EngineMode != before.EngineMode || !sameJSON(next.Policies, before.Policies) || !sameJSON(next.Sites, before.Sites) ||
		(next.RuntimeSettings != nil && !sameJSON(next.RuntimeSettings, before.RuntimeSettings)) ||
		(next.Routing != nil && !sameJSON(next.Routing, before.Routing)) ||
		(next.Topology != nil && !sameJSON(next.Topology, before.Topology)) ||
		(next.SiteInventory != nil && !sameJSON(next.SiteInventory, before.SiteInventory)) ||
		(next.ProfileInventory != nil && !sameJSON(next.ProfileInventory, before.ProfileInventory)) {
		return serviceErr("service settings change must be reviewed on its own; apply the other changes first")
	}
	for _, site := range current.Sites {
		if site.TemporaryException != nil {
			return serviceErr("service settings require no configured temporary exception on any site")
		}
	}
	if len(v.Sites) != len(current.Sites) {
		return serviceErr("service settings must list every existing site once")
	}
	changed := reviewedServiceSettingsDiff(cur, &v)
	haChanged := !sameJSON(cur.HA, v.HA)
	switch {
	case current.HA.Enabled && haChanged:
		off := cur.HA
		off.Enabled = false
		if !sameJSON(v.HA, off) {
			return serviceErr("while HA is on, the only HA change allowed is turning it off; change other HA values with HA off")
		}
		if len(changed) != 1 {
			return serviceErr("turning HA off must be reviewed on its own")
		}
	case current.HA.Enabled && current.HA.SyncConfig:
		return serviceErr("this node replicates configuration to its HA peer; only typed policy changes are reviewed here. Turn HA off on this node first, change the settings, then turn HA back on")
	case !current.HA.Enabled && v.HA.Enabled && v.HA.SyncConfig:
		return serviceErr("HA with configuration sync cannot be switched on by a live reviewed change: the server refuses every local apply once sync is on. Save the HA values here with HA off, then enable HA with config sync in the startup configuration and restart (startup admission)")
	case !current.HA.Enabled && v.HA.Enabled && len(changed) != 1:
		return serviceErr("turning HA on must be reviewed on its own")
	}
	if !sameJSON(cur.UploadScanning, v.UploadScanning) {
		return serviceErr("the upload scanner binding (socket, service UID, sites, limits) is fixed at service start by owner decision; change it in the startup configuration and restart. Per-site OFF/ENFORCE policy and limits are reviewed under Upload security")
	}
	if v.HA.RequireExternalAdmission != current.HA.RequireExternalAdmission || v.HA.RequireRejoinBaseline != current.HA.RequireRejoinBaseline {
		return serviceErr("HA startup admission requirements are set at service start only")
	}

	// Resolve secrets: active value, saved draft value, or cleared.
	activeSecrets := configSecrets(current)
	var draftSecrets map[string]string
	if draft != nil {
		draftSecrets = configSecrets(*draft)
	}
	resolved := map[string]string{}
	keys := make([]string, 0, len(activeSecrets))
	for k := range activeSecrets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	given := map[string]string{}
	for _, f := range v.SecretFingerprints {
		given[f.Field] = f.Fingerprint
	}
	if len(given) != len(activeSecrets) || len(v.SecretFingerprints) != len(activeSecrets) {
		return serviceErr("secret_fingerprints must list exactly the existing secret fields")
	}
	for _, k := range keys {
		fp, ok := given[k]
		if !ok {
			return serviceErr("secret_fingerprints must list exactly the existing secret fields")
		}
		switch {
		case fp == "":
			resolved[k] = ""
		case fp == secretFingerprint(activeSecrets[k]):
			resolved[k] = activeSecrets[k]
		case draftSecrets != nil && fp == secretFingerprint(draftSecrets[k]):
			resolved[k] = draftSecrets[k]
		default:
			return serviceErr("a new value for " + k + " must come from a saved draft; save the form first, then prepare the review again")
		}
	}

	target.Rules = v.Rules
	target.RequestBodyLimit = v.RequestBodyLimit
	target.TrustedProxyCIDRs = append([]string(nil), v.TrustedProxyCIDRs...)
	if len(target.TrustedProxyCIDRs) == 0 {
		target.TrustedProxyCIDRs = nil
	}
	target.L7Abuse = v.L7Abuse
	target.CIDRPolicy = v.CIDRPolicy
	target.AI = v.AI
	target.AI.APIKey, target.AI.APIKeyRef = resolved[secretAIKey], resolved[secretAIKeyRef]
	durable := current.Notify.DurableIngress
	target.Notify = v.Notify
	target.Notify.DurableIngress, target.Notify.ClearWebhook = durable, false
	target.Notify.WebhookURL = resolved[secretWebhookURL]
	target.HA = v.HA
	target.HA.PeerToken = resolved[secretHAPeer]
	target.Syslog = v.Syslog
	target.HSM = v.HSM
	target.TLSAcceleration = v.TLSAcceleration
	target.VectorAcceleration = v.VectorAcceleration
	target.UploadScanning = nil
	if v.UploadScanning != nil {
		u := *v.UploadScanning
		target.UploadScanning = &u
	}
	for i := range target.Sites {
		s := v.Sites[i]
		if s.Name != target.Sites[i].Name {
			return serviceErr("service settings must list the existing sites in their current order")
		}
		t := &target.Sites[i]
		t.AIMode, t.ManageIP, t.ManageInterface, t.ManagePrefixLen = s.AIMode, s.ManageIP, s.ManageInterface, s.ManagePrefixLen
		t.TLSKeyProvider = s.TLSKeyProvider
		t.TLSKeyProvider.PINSecretRef = resolved[secretHSMPIN(s.Name)]
		t.LoginCaptcha = nil
		if s.LoginCaptcha != nil {
			lc := *s.LoginCaptcha
			lc.SecretKey = resolved[secretCaptchaKey(s.Name)]
			t.LoginCaptcha = &lc
		} else if resolved[secretCaptchaKey(s.Name)] != "" {
			return serviceErr("a CAPTCHA secret needs a CAPTCHA configuration on site " + s.Name)
		}
	}
	if err := target.validate(); err != nil {
		return serviceErr("service settings are not valid: " + err.Error())
	}
	return nil
}

// readConfigDraftForReview returns the saved draft, if any, regardless of its
// age: it is consulted only for secrets that a reviewed fingerprint names.
func readConfigDraftForReview(configPath string) *Config {
	if configPath == "" {
		return nil
	}
	if _, err := os.Stat(draftConfigPath(configPath)); err != nil {
		return nil
	}
	c, err := loadConfig(draftConfigPath(configPath))
	if err != nil {
		return nil
	}
	return &c
}

// reviewScopes returns each top-level reviewed scope of a projection.
func reviewScopes(p reviewPolicySet) map[string]any {
	return map[string]any{
		"policy":            []any{p.EngineMode, p.Policies, p.Sites},
		"runtime_settings":  p.RuntimeSettings,
		"routing":           p.Routing,
		"topology":          p.Topology,
		"site_inventory":    p.SiteInventory,
		"profile_inventory": p.ProfileInventory,
		"service_settings":  p.ServiceSettings,
	}
}

// draftCoversChange reports whether every scope that changed from before to
// after already has the draft's value, i.e. the applied change came from the
// draft and the draft's remaining edits are still the operator's intent.
func draftCoversChange(before, after, draft Config) bool {
	b, a, d := reviewScopes(policyProjection(before)), reviewScopes(policyProjection(after)), reviewScopes(policyProjection(draft))
	for k := range a {
		if !sameJSON(a[k], b[k]) && !sameJSON(a[k], d[k]) {
			return false
		}
	}
	return true
}

// keepDraftCurrent marks the draft newer than the just-committed config so
// the console keeps offering its remaining edits for the next review.
func keepDraftCurrent(configPath string) {
	info, err := os.Stat(configPath)
	if err != nil {
		return
	}
	t := info.ModTime().Add(time.Second)
	if now := time.Now(); now.After(t) {
		t = now
	}
	_ = os.Chtimes(draftConfigPath(configPath), t, t)
}
