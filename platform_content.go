package main

// platform-content: validate one reviewed detection package from the Signature
// Platform against one site's current rules, in this WAF's own engine.
// On-demand only. It never changes configuration, rules or live traffic. With
// -prepare it writes the two files the Policy Review screen imports; only that
// screen can submit or apply them. Rules log only, unless -block is given: a
// blocking rule is prepared only with a fresh permit from the platform.

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3"
	txhttp "github.com/corazawaf/coraza/v3/http"
	"github.com/corazawaf/coraza/v3/types"

	"waf-proxy/internal/rulebundle"
)

const (
	platformTokenEnv        = "WAF_PLATFORM_TOKEN"
	platformAdminTokenEnv   = "WAF_ADMIN_TOKEN"
	platformHarness         = "waf-platform-content/2" // 2: the configuration hash leaves platform rules out
	platformMaxResponse     = 8 << 20
	platformMaxFixtures     = 2000
	platformMaxLiteral      = 4096
	platformRuleIDBase      = 870000000 // reserved: 870000000-879999999
	platformRuleIDSpan      = 10000000
	platformProbeID         = 880000000 // replay only; never part of the artifact
	platformExportSchema    = "security-platform-waf-export/v1"
	platformEnvelopeSchema  = "security-platform-product-export-envelope/v1"
	platformManifestSchema  = "security-platform-product-export-manifest/v1"
	platformEvidenceLab     = "LAB_REAL_ENGINE"
	platformEvidenceProduct = "PRODUCT_INTEGRATION"
	platformInstalledConfig = "/etc/waf/config.json"

	platformPass         = "PASS"
	platformFail         = "FAIL"
	platformInconclusive = "INCONCLUSIVE"
	platformUnsupported  = "UNSUPPORTED"
	platformNotRun       = "NOT_RUN"

	platformPermitSchema = "security-platform-blocking-permit/v1"
	platformLogOnly      = "pass"
	platformDeny         = "deny,status:403"
	platformObserveDays  = 7 // log-only time on the site before a rule may block
)

var (
	platformSHA     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	platformLabel   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,95}$`)
	platformSigID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$`)
	platformMethod  = regexp.MustCompile(`^[A-Z][A-Z0-9_-]{0,31}$`)
	platformLiteral = regexp.MustCompile(`^[\x21\x23-\x5b\x5d-\x7e]+$`)
	platformToken   = regexp.MustCompile(`^[\x21-\x7e]+$`)
)

// platformObject reads untrusted JSON objects; the first type error is kept so
// callers can read several members and check once.
type platformObject struct {
	m   map[string]any
	err *error
}

func platformRoot(v any) platformObject {
	e := new(error)
	m, ok := v.(map[string]any)
	if !ok {
		*e = errors.New("expected a JSON object")
	}
	return platformObject{m, e}
}
func (o platformObject) fail(key, want string) {
	if *o.err == nil {
		*o.err = fmt.Errorf("%s must be %s", key, want)
	}
}
func (o platformObject) obj(key string) platformObject {
	m, ok := o.m[key].(map[string]any)
	if !ok {
		o.fail(key, "an object")
	}
	return platformObject{m, o.err}
}
func (o platformObject) str(key string) string {
	s, ok := o.m[key].(string)
	if !ok || s == "" {
		o.fail(key, "a non-empty string")
	}
	return s
}
func (o platformObject) sha(key string) string {
	s := o.str(key)
	if !platformSHA.MatchString(s) {
		o.fail(key, "a lowercase SHA-256")
	}
	return s
}
func (o platformObject) num(key string) int64 {
	n, _ := o.m[key].(json.Number)
	v, e := strconv.ParseInt(string(n), 10, 64)
	if e != nil || v < 1 {
		o.fail(key, "a positive integer")
	}
	return v
}

func platformDecode(raw []byte) (any, error) {
	// Duplicate members would let two readers see different content.
	if e := validateBoundedAPIJSON(raw, false, 64, 0); e != nil {
		return nil, errors.New("ambiguous or invalid JSON")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if e := d.Decode(&v); e != nil {
		return nil, errors.New("invalid JSON")
	}
	if _, e := d.Token(); e != io.EOF {
		return nil, errors.New("trailing JSON data")
	}
	return v, nil
}

// platformCanonical matches the platform's canonical JSON: sorted keys, compact
// separators, raw UTF-8. encoding/json cannot be used because it always escapes
// U+2028 and U+2029. Numbers keep their original text.
func platformCanonical(b *strings.Builder, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case json.Number:
		b.WriteString(x.String())
	case string:
		b.WriteByte('"')
		for _, r := range x {
			switch {
			case r == '"' || r == '\\':
				b.WriteByte('\\')
				b.WriteRune(r)
			case r == '\n':
				b.WriteString(`\n`)
			case r == '\r':
				b.WriteString(`\r`)
			case r == '\t':
				b.WriteString(`\t`)
			case r == '\b':
				b.WriteString(`\b`)
			case r == '\f':
				b.WriteString(`\f`)
			case r < 0x20:
				fmt.Fprintf(b, `\u%04x`, r)
			default:
				b.WriteRune(r)
			}
		}
		b.WriteByte('"')
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := platformCanonical(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := platformCanonical(b, k); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := platformCanonical(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("unsupported JSON value %T", v)
	}
	return nil
}
func platformCanonicalSHA(v any) (string, error) {
	var b strings.Builder
	if e := platformCanonical(&b, v); e != nil {
		return "", e
	}
	return reviewHash([]byte(b.String())), nil
}

// platformVerifySigned checks one Ed25519 signature against the pinned signers.
func platformVerifySigned(signing platformObject, message string, pins map[string]bool) (string, error) {
	alg, claimed, keyPEM, sig := signing.str("algorithm"), signing.sha("public_fingerprint"), signing.str("public_key_pem"), signing.str("signature_value")
	if *signing.err != nil {
		return "", *signing.err
	}
	if alg != "Ed25519" {
		return "", errors.New("signing algorithm is not Ed25519")
	}
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil || block.Type != "PUBLIC KEY" {
		return "", errors.New("signing key is not a public key")
	}
	parsed, e := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := parsed.(ed25519.PublicKey)
	if e != nil || !ok {
		return "", errors.New("signing key is not Ed25519")
	}
	if reviewHash(key) != claimed {
		return "", errors.New("signing fingerprint does not match its key")
	}
	if !pins[claimed] {
		return "", errors.New("signer is not trusted by this command")
	}
	raw, e := base64.StdEncoding.Strict().DecodeString(sig)
	if e != nil || !ed25519.Verify(key, []byte(message), raw) {
		return "", errors.New("signature verification failed")
	}
	return claimed, nil
}

type platformPackage struct {
	ExportSHA, SignatureID, TranslationID, Engine, EngineVersion, Signer string
	SignatureVersion                                                     int64
	Rule                                                                 platformRule
	// Ended is why the package can no longer be checked or installed. Only a
	// report about what is running may continue with such a package.
	Ended string
}
type platformRule struct {
	Method, Literal string
	Exact, CaseSens bool
}

// platformVerifyExport accepts only an unaltered, unexpired package that was
// signed by a pinned key for this exact product instance.
func platformVerifyExport(v any, wantSHA, instance string, pins map[string]bool, now time.Time) (*platformPackage, error) {
	p, e := platformVerifyPackage(v, wantSHA, instance, pins, now)
	if e == nil && p.Ended != "" {
		return nil, errors.New(p.Ended)
	}
	return p, e
}
func platformVerifyPackage(v any, wantSHA, instance string, pins map[string]bool, now time.Time) (*platformPackage, error) {
	r := platformRoot(v)
	export, envelope, lifecycle := r.obj("export"), r.obj("envelope"), r.obj("lifecycle")
	p := &platformPackage{ExportSHA: r.sha("export_sha256"), SignatureID: r.str("signature_id"), SignatureVersion: r.num("signature_version"),
		TranslationID: r.str("translation_id"), Engine: r.str("target_engine"), EngineVersion: r.str("target_engine_version")}
	audience, state := r.str("product_instance_id"), lifecycle.str("state")
	truth := export.obj("truth_boundary")
	manifest := truth.obj("export_manifest")
	schema := export.str("schema")
	if *r.err != nil {
		return nil, *r.err
	}
	if p.ExportSHA != wantSHA {
		return nil, errors.New("platform returned a different package")
	}
	if audience != instance {
		return nil, errors.New("package is for another product instance")
	}
	if state != "PUBLISHED" {
		p.Ended = fmt.Sprintf("package is not published (%.32q)", state)
	}
	if schema != platformExportSchema {
		return nil, errors.New("package is not a WAF export")
	}
	if manifest.m["schema"] != platformManifestSchema || manifest.m["hash_algorithm"] != "SHA-256" || manifest.m["export_sha256"] != p.ExportSHA {
		return nil, errors.New("export manifest mismatch")
	}
	delete(truth.m, "export_manifest") // the hash covers the export without its manifest
	sum, e := platformCanonicalSHA(export.m)
	truth.m["export_manifest"] = manifest.m
	if e != nil || sum != p.ExportSHA {
		return nil, errors.New("package content hash mismatch")
	}

	if envelope.m["schema"] != platformEnvelopeSchema || envelope.m["canonicalization"] != manifest.m["canonicalization"] {
		return nil, errors.New("unsupported package envelope")
	}
	text, envelopeHash := envelope.str("canonical_json"), envelope.sha("envelope_hash")
	if *r.err != nil {
		return nil, *r.err
	}
	if reviewHash([]byte(text)) != envelopeHash {
		return nil, errors.New("envelope hash mismatch")
	}
	if p.Signer, e = platformVerifySigned(envelope.obj("signing"), text, pins); e != nil {
		return nil, fmt.Errorf("envelope: %w", e)
	}
	payloadValue, e := platformDecode([]byte(text))
	if e != nil {
		return nil, fmt.Errorf("envelope: %w", e)
	}
	if sum, e = platformCanonicalSHA(payloadValue); e != nil || sum != envelopeHash {
		return nil, errors.New("envelope is not canonical")
	}
	pay := platformRoot(payloadValue)
	if pay.str("schema") != platformEnvelopeSchema || pay.str("export_schema") != schema || pay.str("export_sha256") != p.ExportSHA ||
		pay.str("signature_id") != p.SignatureID || pay.num("signature_version") != p.SignatureVersion || pay.str("translation_id") != p.TranslationID ||
		pay.str("target_engine") != p.Engine || pay.str("target_engine_version") != p.EngineVersion ||
		pay.obj("audience").str("product_instance_id") != instance || *pay.err != nil {
		return nil, errors.New("signed envelope does not match the package")
	}
	if pay.str("export_purpose") != "ENGINE_VALIDATION" || pay.m["release_authorization"] != false {
		return nil, errors.New("unsupported package authority")
	}
	if exp, present := pay.m["expires_at"]; !present {
		return nil, errors.New("signed envelope has no expiry member")
	} else if exp != nil {
		n, _ := exp.(json.Number)
		at, err := n.Float64()
		if err != nil {
			return nil, errors.New("signed envelope expiry is invalid")
		}
		if at <= float64(now.UnixNano())/1e9 && p.Ended == "" {
			p.Ended = "package has expired"
		}
	}

	sig := export.obj("signature")
	canonical := sig.str("canonical_json")
	canonicalHash, sigID, sigVersion := sig.sha("canonical_signature_hash"), sig.str("signature_id"), sig.num("signature_version")
	tr := export.obj("translation")
	rule, ruleHash := tr.str("translated_rule"), tr.sha("translated_rule_hash")
	trID, trInstance, format := tr.str("translation_id"), tr.str("product_instance_id"), tr.str("target_format")
	if *r.err != nil {
		return nil, *r.err
	}
	if reviewHash([]byte(canonical)) != canonicalHash || sigID != p.SignatureID || sigVersion != p.SignatureVersion {
		return nil, errors.New("signature identity or hash mismatch")
	}
	signer, e := platformVerifySigned(sig.obj("signing"), canonical, pins)
	if e != nil {
		return nil, fmt.Errorf("signature: %w", e)
	}
	if signer != p.Signer {
		return nil, errors.New("signature and envelope have different signers")
	}
	if reviewHash([]byte(rule)) != ruleHash || trID != p.TranslationID || trInstance != instance || format != "GENERIC_WAF" {
		return nil, errors.New("translated rule identity or hash mismatch")
	}
	if p.Rule, e = platformParseRule(rule, p.SignatureID); e != nil {
		return nil, e
	}
	return p, platformCheckObservable(canonical, p.Rule)
}

// platformParseRule accepts exactly the platform's GENERIC_WAF shape. An unknown
// member could carry a condition we would silently drop, so it is refused.
func platformParseRule(text, signatureID string) (platformRule, error) {
	var out platformRule
	v, e := platformDecode([]byte(text))
	if e != nil {
		return out, errors.New("translated rule is not valid JSON")
	}
	r := platformRoot(v)
	cond, then := r.obj("if"), r.obj("then")
	op, literal := cond.str("operator"), cond.str("value")
	if *r.err != nil {
		return out, fmt.Errorf("translated rule: %w", *r.err)
	}
	known := func(m map[string]any, keys ...string) bool {
		for k := range m {
			if !strings.Contains(" "+strings.Join(keys, " ")+" ", " "+k+" ") {
				return false
			}
		}
		return true
	}
	if !known(r.m, "if", "then") || !known(cond.m, "field", "operator", "value", "method", "case_sensitive") || !known(then.m, "tag", "mode") {
		return out, errors.New("translated rule uses conditions this WAF does not support")
	}
	if cond.m["field"] != "request.uri" || then.m["tag"] != signatureID || then.m["mode"] != "LOG_ONLY" || (op != "equals" && op != "contains") {
		return out, errors.New("translated rule is not a log-only URI rule for this signature")
	}
	switch m := cond.m["method"].(type) {
	case nil:
	case string:
		out.Method = m
	default:
		return out, errors.New("translated rule method is invalid")
	}
	cs, ok := cond.m["case_sensitive"].(bool)
	if !ok {
		return out, errors.New("translated rule case_sensitive is invalid")
	}
	out.Exact, out.Literal, out.CaseSens = op == "equals", literal, cs
	if out.Method != "" && !platformMethod.MatchString(out.Method) {
		return out, errors.New("translated rule method is not supported")
	}
	// The engine compares the decoded path, where these characters cannot be
	// expressed without changing what the signature means.
	if len(literal) > platformMaxLiteral || !platformLiteral.MatchString(literal) || strings.ContainsAny(literal, "?#+%") {
		return out, errors.New("translated rule path contains characters this WAF cannot match exactly")
	}
	if out.Exact && literal[0] != '/' || strings.Trim(literal, "/") == "" && !out.Exact {
		return out, errors.New("translated rule path is not a usable path match")
	}
	return out, nil
}

// platformCheckObservable ties the rule back to the signed canonical signature.
func platformCheckObservable(canonical string, rule platformRule) error {
	v, e := platformDecode([]byte(canonical))
	if e != nil {
		return errors.New("signed signature is not valid JSON")
	}
	r := platformRoot(v)
	o := r.obj("observable")
	if *r.err != nil {
		return *r.err
	}
	uriKey := "uri_contains"
	if rule.Exact {
		uriKey = "uri"
	}
	for k, val := range o.m {
		ok := false
		switch k {
		case "protocol":
			s, _ := val.(string)
			ok = strings.EqualFold(s, "HTTP") || strings.EqualFold(s, "HTTPS")
		case "direction":
			s, _ := val.(string)
			ok = strings.EqualFold(s, "TO_SERVER")
		case "uri", "uri_contains":
			ok = val == nil && k != uriKey || k == uriKey && val == rule.Literal
		case "method":
			s, isText := val.(string)
			ok = (val == nil || isText) && strings.ToUpper(s) == rule.Method
		case "case_sensitive":
			ok = val == rule.CaseSens
		}
		if !ok {
			return fmt.Errorf("translated rule does not match the signed signature (%.64q)", k)
		}
	}
	if o.m[uriKey] != rule.Literal || rule.Method != "" && o.m["method"] == nil || rule.CaseSens && o.m["case_sensitive"] == nil {
		return errors.New("translated rule does not match the signed signature")
	}
	return nil
}

type platformFixture struct {
	ID, Type, Expected string
	Request            map[string]any
}
type platformCorpus struct {
	ID, SHA  string
	Fixtures []platformFixture
}

func platformVerifyCorpus(v any, p *platformPackage, want string) (*platformCorpus, error) {
	r := platformRoot(v)
	if r.str("export_sha256") != p.ExportSHA || r.str("signature_id") != p.SignatureID || r.num("signature_version") != p.SignatureVersion || *r.err != nil {
		return nil, errors.New("test set is not for this package")
	}
	list, ok := r.m["corpora"].([]any)
	if !ok {
		return nil, errors.New("test sets are missing")
	}
	var ids []string
	var found *platformCorpus
	for _, item := range list {
		c := platformRoot(item)
		id := c.str("corpus_id")
		if *c.err != nil {
			return nil, *c.err
		}
		ids = append(ids, id)
		if want != "" && id != want {
			continue
		}
		if c.str("signature_id") != p.SignatureID || c.num("signature_version") != p.SignatureVersion {
			return nil, errors.New("test set is not for this signature version")
		}
		out := &platformCorpus{ID: id, SHA: c.sha("corpus_hash")}
		fixtures, _ := c.m["fixtures"].([]any)
		if len(fixtures) == 0 || len(fixtures) > platformMaxFixtures {
			return nil, errors.New("test set size refused")
		}
		var binding []any
		types := map[string]bool{}
		for _, raw := range fixtures {
			f := platformRoot(raw)
			x := platformFixture{ID: f.str("fixture_id"), Type: f.str("fixture_type"), Expected: f.str("expected_result"), Request: f.obj("fixture").m}
			sum := f.sha("fixture_hash")
			if *f.err != nil {
				return nil, *f.err
			}
			if got, e := platformCanonicalSHA(x.Request); e != nil || got != sum {
				return nil, errors.New("test request hash mismatch")
			}
			types[x.Type] = true
			binding = append(binding, map[string]any{"fixture_id": x.ID, "fixture_hash": sum, "fixture_type": x.Type, "expected_result": x.Expected})
			out.Fixtures = append(out.Fixtures, x)
		}
		if got, e := platformCanonicalSHA(binding); *c.err != nil || e != nil || got != out.SHA {
			return nil, errors.New("test set hash mismatch")
		}
		if !types["POSITIVE"] || !types["NEGATIVE"] {
			return nil, errors.New("test set needs requests that must match and must not match")
		}
		if found != nil && want != "" {
			return nil, errors.New("duplicate test set")
		}
		found = out
	}
	if found == nil {
		return nil, errors.New("test set not found")
	}
	if want == "" && len(ids) != 1 {
		return nil, fmt.Errorf("package has %d test sets; choose one with -corpus: %q", len(ids), ids)
	}
	return found, nil
}

// platformCompile turns the verified rule into SecLang. The id depends only on
// the signature, so a new version replaces the old one; it only logs.
func platformCompile(p *platformPackage) string { return platformCompileAs(p, platformLogOnly) }

// platformCompileBlock is the same rule, except that a match is answered with 403.
func platformCompileBlock(p *platformPackage) string { return platformCompileAs(p, platformDeny) }

func platformCompileAs(p *platformPackage, disposition string) string {
	id := platformSignatureRuleID(p.SignatureID)
	literal, tf := p.Rule.Literal, "t:none,t:urlDecodeUni,t:urlDecodeUni,t:normalizePath"
	if !p.Rule.CaseSens {
		literal, tf = strings.ToLower(literal), tf+",t:lowercase"
	}
	op := "@contains "
	if p.Rule.Exact {
		op = "@streq "
	}
	// Phase 1: method and path are complete there, and a body rule that blocks
	// the request in phase 2 cannot hide the match.
	actions := fmt.Sprintf("id:%d,rev:%d,phase:1,%s,msg:'%s',log", id, p.SignatureVersion, disposition, p.SignatureID)
	if p.Rule.Method == "" {
		return fmt.Sprintf("SecRule REQUEST_FILENAME \"%s%s\" \"%s,%s\"\n", op, literal, actions, tf)
	}
	return fmt.Sprintf("SecRule REQUEST_METHOD \"@streq %s\" \"%s,chain\"\n    SecRule REQUEST_FILENAME \"%s%s\" \"%s\"\n", p.Rule.Method, actions, op, literal, tf)
}

func platformSignatureRuleID(signatureID string) int {
	sum := sha256.Sum256([]byte(signatureID))
	return int(platformRuleIDBase + binary.BigEndian.Uint64(sum[:8])%platformRuleIDSpan)
}

// A literal cannot contain a quote, so these find the rule's own actions.
var platformIDOf = regexp.MustCompile(`"id:([0-9]+),rev:`)
var platformDenies = regexp.MustCompile(`"id:[0-9]+,rev:[0-9]+,phase:1,deny,status:403,msg:'`)

// platformBlocks reports whether a rule written by this command blocks.
func platformBlocks(rule string) bool { return platformDenies.MatchString(rule) }

func platformRuleID(rule string) int {
	n, _ := strconv.Atoi(platformIDOf.FindStringSubmatch(rule)[1])
	return n
}

// platformOwnBlock finds the block an earlier approved version of this signature
// left in the site's entry file, and returns the rules without it, the rule and
// its version. Other rules, before or after the block, keep their exact bytes.
func platformOwnBlock(rules, signatureID string, id int) (clean, rule string, version int64, err error) {
	if !rulebundle.Is(rules) {
		return rules, "", 0, nil
	}
	b, e := rulebundle.Decode(rules)
	if e != nil {
		return "", "", 0, e
	}
	text := string(b.Files[b.Entry])
	begin, end := platformMarkers(id, "")
	plain := strings.TrimSpace(begin)
	if !strings.Contains(text, plain) && !strings.Contains(text, strings.TrimSpace(end)) {
		return rules, "", 0, nil
	}
	refused := errors.New("an earlier platform rule in this site's rules was edited by hand")
	opening := regexp.MustCompile(`\n` + regexp.QuoteMeta(plain) + platformUntil + `\n`).FindStringSubmatchIndex(text)
	if opening == nil {
		return "", "", 0, refused
	}
	before, limited := text[:opening[0]], opening[2] >= 0
	found, after, hasEnd := strings.Cut(text[opening[1]:], end)
	own := regexp.MustCompile(`^SecRule [^\n]* "id:` + strconv.Itoa(id) + `,rev:([1-9][0-9]{0,9}),phase:1,(?:pass|deny,status:403),msg:'` + regexp.QuoteMeta(signatureID) + `',log[^\n]*\n(?:    SecRule [^\n]*\n)?$`).FindStringSubmatch(found)
	if !hasEnd || own == nil || platformBlocks(found) != limited || strings.Contains(before+after, plain) || strings.Contains(before+after, strings.TrimSpace(end)) {
		return "", "", 0, refused
	}
	if version, e = strconv.ParseInt(own[1], 10, 64); e != nil {
		return "", "", 0, e
	}
	if before != "" && after != "" && !strings.HasSuffix(before, "\n") {
		before += "\n" // the block's own line break also separated its neighbours
	}
	b.Files[b.Entry] = []byte(before + after)
	clean, e = rulebundle.Encode(b)
	return clean, found, version, e
}

// A blocking rule's first marker also says until when it may be switched on.
const platformUntil = `(?: until ([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z))?`

func platformMarkers(id int, until string) (begin, end string) {
	if until != "" {
		until = " until " + until
	}
	return fmt.Sprintf("\n# platform-content begin %d%s\n", id, until), fmt.Sprintf("# platform-content end %d\n", id)
}
func platformAddBlock(clean, rule, until string) (string, error) {
	if platformBlocks(rule) != (until != "") {
		return "", errors.New("a blocking rule needs a time limit, and only a blocking rule has one")
	}
	b, e := rulebundle.Decode(clean)
	if e != nil {
		return "", e
	}
	begin, end := platformMarkers(platformRuleID(rule), until)
	b.Files[b.Entry] = []byte(string(b.Files[b.Entry]) + begin + rule + end)
	return rulebundle.Encode(b)
}

var platformAnyBlock = regexp.MustCompile(`(?s)# platform-content begin [^\n]*(?:\n.*?(?:# platform-content end [^\n]*(?:\n|\z)|\z)|\z)`)
var platformLogBlock = regexp.MustCompile(`^# platform-content begin ([0-9]+)\nSecRule [^\n]* "id:([0-9]+),rev:[0-9]+,phase:1,pass,msg:'[A-Za-z0-9._:-]+',log(?:,chain|(?:,t:[A-Za-z]+)+)"\n(?:    SecRule REQUEST_FILENAME "[^"\n]*" "t:[A-Za-z]+(?:,t:[A-Za-z]+)*"\n)?# platform-content end ([0-9]+)\n$`)
var platformBlockLimit = regexp.MustCompile(`^# platform-content begin [0-9]+` + platformUntil + `\n`)
var errPlatformBlockLimit = errors.New("this change switches on a blocking platform rule, but its time limit has passed or is missing; prepare it again with a valid permit")

// platformSwitchesOnBlocking refuses a rule change that brings in a blocking
// platform rule outside its time limit: an old prepared file, or a return to an
// earlier version. Rules that already run, and every removal, always pass.
// Anything marked as a platform rule that is not plainly log-only counts as
// blocking. This is checked when a change is reviewed, never at startup.
func platformSwitchesOnBlocking(live, next string, now time.Time) error {
	entry := func(text string) string {
		if !rulebundle.Is(text) {
			return text
		}
		b, e := rulebundle.Decode(text)
		if e != nil {
			return ""
		}
		return string(b.Files[b.Entry])
	}
	running := map[string]bool{}
	for _, block := range platformAnyBlock.FindAllString(entry(live), -1) {
		running[block] = true
	}
	for _, block := range platformAnyBlock.FindAllString(entry(next), -1) {
		if log := platformLogBlock.FindStringSubmatch(block); running[block] || log != nil && log[1] == log[2] && log[2] == log[3] {
			continue
		}
		limit := platformBlockLimit.FindStringSubmatch(block)
		if limit == nil || limit[1] == "" {
			return errPlatformBlockLimit
		}
		until, e := time.Parse(time.RFC3339, limit[1])
		// This command never allows more than the end of the next day.
		if e != nil || !now.Before(until) || until.After(now.Add(48*time.Hour+time.Minute)) {
			return errPlatformBlockLimit
		}
	}
	return nil
}

// platformSiteRulesSHA identifies the site's own rules. Platform rules are left
// out, because evidence has its own hash for them: otherwise applying, changing
// or removing one would look like a different WAF configuration.
func platformSiteRulesSHA(s ruleSnapshot) string {
	if !rulebundle.Is(s.Text) {
		return s.SHA
	}
	b, e := rulebundle.Decode(s.Text)
	if e != nil {
		return s.SHA
	}
	var own []string
	for _, part := range platformAnyBlock.Split(string(b.Files[b.Entry]), -1) {
		if part = strings.Trim(part, "\n"); part != "" {
			own = append(own, part)
		}
	}
	b.Files[b.Entry] = []byte(strings.Join(own, "\n") + "\n")
	text, e := rulebundle.Encode(b)
	if e != nil {
		return s.SHA
	}
	return reviewHash([]byte(text))
}

// platformEngine is one in-memory engine built like buildWAF, without its
// dashboards, alerts or logs.
type platformEngine struct {
	waf     coraza.WAF
	handler http.Handler
	passed  bool
	seen    map[int]bool
	order   []int // rules the last observed request matched, in the order the WAF records them
}

func platformBuild(rules, candidate, directives string) (*platformEngine, error) {
	wc := coraza.NewWAFConfig()
	var frozen *rulebundle.Filesystem
	if rulebundle.Is(rules) {
		b, e := rulebundle.Decode(rules)
		if e != nil {
			return nil, e
		}
		frozen = b.FS()
		wc = wc.WithRootFS(frozen).WithDirectivesFromFile(b.Entry)
	} else {
		wc = wc.WithDirectives(rules)
	}
	en := &platformEngine{}
	// Replayed requests must never reach the site's audit log.
	wc = wc.WithDirectives(candidate).WithDirectives(directives + "\nSecAuditLog /dev/null\nSecAuditEngine Off\n").
		WithErrorCallback(func(m types.MatchedRule) { en.seen[m.Rule().ID()] = true })
	waf, e := coraza.NewWAF(wc)
	if e == nil && frozen != nil {
		e = frozen.Check()
	}
	if e != nil {
		return nil, e
	}
	en.waf = waf
	en.handler = txhttp.WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { en.passed = true }))
	return en, nil
}

// send replays one request in memory through the same handler live traffic uses.
func (en *platformEngine) send(wire, host string) (passed bool, seen map[int]bool, err error) {
	r, e := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
	if e != nil {
		return false, nil, errors.New("not a valid HTTP request")
	}
	r.Host, r.RemoteAddr = host, "192.0.2.1:40000" // documentation address
	en.passed, en.seen = false, map[int]bool{}
	en.handler.ServeHTTP(httptest.NewRecorder(), r)
	return en.passed, en.seen, nil
}

// observe records every rule a request matches and where it is stopped, in the
// form the Policy Review replay report requires. The response is an empty 200.
func (en *platformEngine) observe(wire, host string) (ruleReplayObservation, error) {
	out := ruleReplayObservation{IDs: []int{}}
	r, e := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
	if e != nil {
		return out, errors.New("not a valid HTTP request")
	}
	en.seen = map[int]bool{}
	tx := en.waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("192.0.2.1", 40000, "", 0)
	tx.ProcessURI(r.URL.String(), r.Method, r.Proto)
	names := make([]string, 0, len(r.Header))
	for name := range r.Header {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, v := range r.Header[name] {
			tx.AddRequestHeader(name, v)
		}
	}
	tx.AddRequestHeader("Host", host)
	tx.SetServerName(host)
	for _, step := range []struct {
		phase string
		run   func() (*types.Interruption, error)
	}{
		{"request_headers", func() (*types.Interruption, error) { return tx.ProcessRequestHeaders(), nil }},
		{"request_body", tx.ProcessRequestBody},
		{"response_headers", func() (*types.Interruption, error) {
			tx.AddResponseHeader("Content-Type", "text/plain")
			tx.AddResponseHeader("Content-Length", "0")
			return tx.ProcessResponseHeaders(http.StatusOK, "HTTP/1.1"), nil
		}},
		{"response_body", tx.ProcessResponseBody},
	} {
		stopped, err := step.run()
		if err != nil {
			return out, errors.New("replay could not be completed")
		}
		if stopped != nil {
			out.Interrupted, out.Phase = true, step.phase
			break
		}
	}
	tx.ProcessLogging()
	seen := map[int]bool{}
	for _, m := range auditRuleOrder(tx.MatchedRules()) {
		if id := m.Rule().ID(); !seen[id] {
			seen[id] = true
			out.IDs = append(out.IDs, id)
		}
	}
	en.order = append([]int{}, out.IDs...)
	sort.Ints(out.IDs)
	return out, nil
}

// platformWire builds the request a test case describes, or says why it cannot.
func platformWire(req map[string]any, host string) (string, string) {
	method, target := "GET", ""
	for k, v := range req {
		s, ok := v.(string)
		switch {
		case !ok:
			return "", "test request member is not text: " + strconv.Quote(k)
		case k == "protocol" && (strings.EqualFold(s, "HTTP") || strings.EqualFold(s, "HTTPS")):
		case k == "method":
			method = strings.ToUpper(s)
		case k == "path" || k == "uri" || k == "request_uri":
			if target != "" && target != s {
				return "", "test request names two different paths"
			}
			target = s
		default:
			return "", "test request uses a condition this command cannot replay: " + strconv.Quote(k)
		}
	}
	if !platformMethod.MatchString(method) || !strings.HasPrefix(target, "/") || strings.ContainsFunc(target, func(r rune) bool { return r <= 0x20 || r == 0x7f }) {
		return "", "test request cannot be sent as valid HTTP"
	}
	return method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: waf-platform-content\r\nAccept: */*\r\n\r\n", ""
}

type platformCase struct {
	FixtureID string `json:"fixture_id"`
	Type      string `json:"type"`
	Expected  string `json:"expected"`
	Observed  string `json:"observed"`
	Result    string `json:"result"`
	// SiteBlocks: the site's current rules already stop this request.
	SiteBlocks bool `json:"site_already_blocks"`
	// NewlyBlocked: only the new rule stops this request.
	NewlyBlocked bool   `json:"newly_blocked,omitempty"`
	Note         string `json:"note,omitempty"`
}

func platformWorst(a, b string) string {
	rank := map[string]int{platformNotRun: 0, platformPass: 1, platformUnsupported: 2, platformInconclusive: 3, platformFail: 4}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// platformReplay runs every test case with and without the new rule.
func platformReplay(rules, directives, candidate, host string, fixtures []platformFixture) (map[string]string, []platformCase, string, error) {
	results := map[string]string{"COMPILE": platformFail, "POSITIVE_REPLAY": platformNotRun, "NEGATIVE_REPLAY": platformNotRun, "EVASION_REPLAY": platformNotRun, "ROLLBACK_VERIFICATION": platformNotRun}
	base, e := platformBuild(rules, "", directives)
	if e != nil {
		return nil, nil, "", errors.New("the site's current rules do not compile")
	}
	if _, e = platformBuild(rules, candidate, directives); e != nil {
		return results, nil, "the new rule does not load with this site's rules; its reserved id may already be in use", nil
	}
	results["COMPILE"] = platformPass
	// The probe proves the engine reached the new rule's position, so "no match"
	// is never confused with "never evaluated".
	with, e := platformBuild(rules, candidate+fmt.Sprintf("SecAction \"id:%d,phase:1,pass,log,msg:'platform replay probe'\"\n", platformProbeID), directives)
	if e != nil {
		return nil, nil, "", errors.New("replay probe id is already used by this site's rules")
	}
	id, blocks := platformRuleID(candidate), platformBlocks(candidate)
	var cases []platformCase
	for _, f := range fixtures {
		c := platformCase{FixtureID: f.ID, Type: f.Type, Expected: f.Expected, Observed: platformNotRun}
		wire, why := platformWire(f.Request, host)
		if why != "" {
			c.Result, c.Note = platformUnsupported, why
		} else if f.Expected != "MATCH" && f.Expected != "NO_MATCH" {
			c.Result, c.Note = platformUnsupported, "unknown expected result"
		} else if before, _, err := base.send(wire, host); err != nil {
			c.Result, c.Note = platformInconclusive, err.Error()
		} else {
			after, seen, err := with.send(wire, host)
			if err != nil {
				return nil, nil, "", err
			}
			// A blocking rule stops the request before the probe can run.
			stopped := blocks && seen[id] && !seen[platformProbeID] && !after
			if before != after && !stopped {
				return nil, nil, "", errors.New("the rule changed the site's decision without matching, or although it only logs; results withheld")
			}
			c.SiteBlocks, c.NewlyBlocked = !before, before && stopped
			c.Observed = "NO_MATCH"
			if seen[id] {
				c.Observed = "MATCH"
			}
			switch {
			case blocks && seen[id] && !stopped:
				c.Result, c.Note = platformFail, "the rule matched but did not stop the request"
			case !seen[platformProbeID] && !stopped:
				c.Observed, c.Result, c.Note = platformNotRun, platformInconclusive, "the site's own rules ended inspection before the new rule"
			case c.Observed == f.Expected:
				c.Result = platformPass
			default:
				c.Result = platformFail
			}
		}
		cases = append(cases, c)
		if key := f.Type + "_REPLAY"; results[key] != "" {
			results[key] = platformWorst(results[key], c.Result)
		}
	}
	return results, cases, "", nil
}

type platformSite struct {
	Snapshot                                 ruleSnapshot
	Directives, Host, ConfigSHA, ReviewedFor string
	Mode                                     string
	Previous                                 string // rules before the last approved change
}

type platformPrepared struct {
	Directory     string `json:"directory"`
	RulesFile     string `json:"rules_file"`
	RulesSHA      string `json:"rules_sha256"`
	ReportFile    string `json:"report_file"`
	ReportSHA     string `json:"report_sha256"`
	PreviousSHA   string `json:"previous_rules_sha256"`
	ChangedByRule int    `json:"requests_newly_logged_or_no_longer_logged"`
	NewlyBlocked  int    `json:"test_requests_newly_blocked"`
	NoLonger      int    `json:"test_requests_no_longer_blocked"`
	ApplyBefore   string `json:"apply_before,omitempty"`
}

// platformPrepare writes the site's rules with the new rule added, plus the
// comparison report, for a person to import in Policy Review. It writes nothing
// unless every test passed and the only difference is this one rule. until is the
// time limit of a blocking rule, and empty for a log-only one.
func platformPrepare(dir string, p *platformPackage, site *platformSite, clean, old string, installed int64, rule, until string, corpus *platformCorpus, results map[string]string, cases []platformCase) (*platformPrepared, error) {
	if !rulebundle.Is(site.Snapshot.Text) {
		return nil, errors.New("this site uses the simple rule format, which cannot hold platform rules; only rule sets with included files can be prepared")
	}
	if installed > p.SignatureVersion {
		return nil, fmt.Errorf("the site already has version %d of this signature", installed)
	}
	if results["COMPILE"] != platformPass || len(cases) != len(corpus.Fixtures) || len(cases) == 0 {
		return nil, errors.New("the new rule did not pass its checks")
	}
	for _, c := range cases {
		if c.Result != platformPass {
			return nil, fmt.Errorf("test %q is %s; every test must pass", c.FixtureID, c.Result)
		}
	}
	if old == rule { // a new time limit alone is not a change
		return nil, errors.New("the site already has exactly this rule")
	}
	text, e := platformAddBlock(clean, rule, until)
	if e != nil {
		return nil, fmt.Errorf("the rule cannot be added to this rule set: %w", e)
	}
	next := ruleSnapshot{SHA: reviewHash([]byte(text)), Text: text}
	var wires []string
	for _, f := range corpus.Fixtures {
		wire, why := platformWire(f.Request, site.Host)
		if why != "" {
			return nil, errors.New(why)
		}
		wires = append(wires, wire)
	}
	out, e := platformReview(dir, site, next, platformRuleID(rule), old, rule, wires, corpus.SHA)
	if out != nil {
		out.ApplyBefore = until
	}
	return out, e
}

// platformReview writes one rule change for Policy Review after proving that
// nothing but rule id differs for the given requests. Once that rule blocks a
// request, before or after the change, the rules behind it see it only on one side.
func platformReview(dir string, site *platformSite, next ruleSnapshot, id int, old, rule string, wires []string, corpusSHA string) (*platformPrepared, error) {
	blockedBy := func(rule string, o ruleReplayObservation) bool {
		i := sort.SearchInts(o.IDs, id)
		return platformBlocks(rule) && o.Interrupted && o.Phase == "request_headers" && i < len(o.IDs) && o.IDs[i] == id
	}
	before, e := platformBuild(site.Snapshot.Text, "", site.Directives)
	if e != nil {
		return nil, errors.New("the site's current rules do not compile")
	}
	after, e := platformBuild(next.Text, "", site.Directives)
	if e != nil {
		return nil, errors.New("the changed rules do not compile")
	}
	rep := ruleReplayEvidence{Schema: "waf-e012-effective-replay-v2", Status: "COMPARED_NOT_APPROVED", Baseline: site.Snapshot.SHA, Candidate: next.SHA, Corpus: corpusSHA,
		Generated: time.Now().UTC().Format(time.RFC3339Nano), PolicySHA: reviewHash([]byte(site.Directives)), Samples: len(wires), Details: []ruleReplayDelta{}}
	for i, wire := range wires {
		d := ruleReplayDelta{Sample: i + 1}
		if d.Baseline, e = before.observe(wire, site.Host); e == nil {
			d.Candidate, e = after.observe(wire, site.Host)
		}
		if e != nil {
			return nil, e
		}
		moved := d.Baseline.Interrupted != d.Candidate.Interrupted || d.Baseline.Phase != d.Candidate.Phase
		own := blockedBy(old, d.Baseline) || blockedBy(rule, d.Candidate)
		if moved && !own {
			return nil, errors.New("the change would alter a blocking decision; nothing was written")
		}
		d.Added, d.Removed = replayDifference(d.Baseline.IDs, d.Candidate.IDs), replayDifference(d.Candidate.IDs, d.Baseline.IDs)
		for _, changed := range append(append([]int{}, d.Added...), d.Removed...) {
			if changed != id && !own {
				return nil, fmt.Errorf("the change would also affect rule %d; nothing was written", changed)
			}
		}
		if len(d.Added)+len(d.Removed) > 0 || moved {
			rep.Changed++
		}
		if d.Candidate.Interrupted && !d.Baseline.Interrupted {
			rep.Newly++
		}
		if d.Baseline.Interrupted && !d.Candidate.Interrupted {
			rep.NoLonger++
		}
		rep.Details = append(rep.Details, d)
	}
	raw, e := json.MarshalIndent(rep, "", "  ")
	if e != nil {
		return nil, e
	}
	raw = append(raw, '\n')
	// The same checks Policy Review makes, so a file it would refuse is never written.
	if !validRuleVersion(&siteRuleVersion{Current: next, Previous: site.Snapshot, ContextSHA: site.ReviewedFor, ReportSHA: reviewHash(raw), Report: string(raw), Action: "update"}) {
		return nil, errors.New("Policy Review would not accept this change")
	}
	out := &platformPrepared{Directory: dir, RulesFile: "rules.bundle", RulesSHA: next.SHA, ReportFile: "replay-report.json", ReportSHA: reviewHash(raw), PreviousSHA: site.Snapshot.SHA, ChangedByRule: rep.Changed, NewlyBlocked: rep.Newly, NoLonger: rep.NoLonger}
	return out, platformWriteNew(dir, map[string][]byte{out.RulesFile: []byte(next.Text), out.ReportFile: raw})
}

// platformWriteNew creates a new private folder, so nothing can be overwritten,
// and removes only what it created if a write fails.
func platformWriteNew(dir string, files map[string][]byte) (err error) {
	if e := os.Mkdir(dir, 0700); e != nil {
		return fmt.Errorf("a new folder inside an existing one is needed: %w", e)
	}
	if err = platformWriteFiles(dir, files); err != nil {
		_ = os.Remove(dir)
	}
	return err
}

// platformWriteFiles adds new private files; it never replaces one.
func platformWriteFiles(dir string, files map[string][]byte) (err error) {
	var made []string
	defer func() {
		if err != nil {
			for _, name := range made {
				_ = os.Remove(name)
			}
		}
	}()
	for name, b := range files {
		path := filepath.Join(dir, name)
		f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return errors.New("a file could not be created")
		}
		made = append(made, path)
		_, e = f.Write(b)
		if e == nil {
			e = f.Sync()
		}
		if ce := f.Close(); e == nil {
			e = ce
		}
		if e != nil {
			return errors.New("a file could not be written")
		}
	}
	return nil
}

// platformLoadSite reads the site's current rules exactly as the WAF would pin
// them. Rules whose full dependency set cannot be captured are refused.
func platformLoadSite(configPath, name, engineVersion string) (*platformSite, error) {
	configPath, e := filepath.Abs(configPath)
	if e != nil {
		return nil, e
	}
	c, e := loadConfig(configPath)
	if e != nil {
		return nil, errors.New("WAF configuration cannot be read")
	}
	var site *SiteConfig
	for i := range c.Sites {
		if c.Sites[i].Name == name {
			if site != nil {
				return nil, errors.New("site name is not unique")
			}
			site = &c.Sites[i]
		}
	}
	if site == nil {
		return nil, errors.New("site not found in the WAF configuration")
	}
	mode := effectiveRuleMode(c, *site)
	if mode != "On" && mode != "DetectionOnly" {
		return nil, errors.New("inspection is off for this site, so a replay would prove nothing")
	}
	var snap *ruleSnapshot
	reason := "the managed rule version or policy is invalid"
	if site.RuleVersion != nil {
		snap = &site.RuleVersion.Current
	} else {
		for _, p := range c.Policies {
			if p.Name == site.Policy {
				path := p.RulesPath
				if !filepath.IsAbs(path) { // the service runs in its config directory
					path = filepath.Join(filepath.Dir(configPath), path)
				}
				if snap = captureEffectiveRules(path); snap == nil {
					reason = "a rule file changed while it was read"
					if _, e := rulebundle.Capture(filepath.Dir(path), path); e != nil {
						reason = e.Error()
					}
				}
			}
		}
	}
	directives, context := ruleEffectiveDirectives(c, *site), ruleContext(c, *site)
	if snap == nil || !validRuleSnapshot(*snap) || directives == "" || context == "" {
		return nil, fmt.Errorf("the site's exact current rules cannot be captured: %.300s", reason)
	}
	host := "localhost"
	for _, h := range site.Hostnames {
		if h != "" && !strings.ContainsAny(h, "* \r\n\t") {
			host = h
			break
		}
	}
	id, _ := json.Marshal([]string{platformHarness, "coraza", engineVersion, buildVersion, buildCommit, context, platformSiteRulesSHA(*snap)})
	out := &platformSite{Snapshot: *snap, Directives: directives, Host: host, ConfigSHA: reviewHash(id), ReviewedFor: context, Mode: mode}
	if site.RuleVersion != nil {
		out.Previous = site.RuleVersion.Previous.Text
	}
	return out, nil
}

// platformEngineVersion reports the engine linked into this binary, not a claim.
func platformEngineVersion() (string, error) {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, d := range info.Deps {
			if d.Path == "github.com/corazawaf/coraza/v3" && d.Replace == nil {
				return strings.TrimPrefix(d.Version, "v"), nil
			}
		}
	}
	return "", errors.New("this binary does not identify its engine version")
}

var platformIsInstalled = platformInstalled // replaced only by tests

// platformInstalled: only a released binary at its installed path, reading the
// installed configuration, may label results as product evidence.
func platformInstalled(configPath string) bool {
	exe, e := os.Executable()
	if e == nil {
		exe, e = filepath.EvalSymlinks(exe)
	}
	return e == nil && (exe == "/usr/local/bin/waf-proxy" || exe == "/usr/bin/waf-proxy") &&
		configPath == platformInstalledConfig && buildVersion != "dev" && buildCommit != "unknown" && buildCommit != ""
}

type platformClient struct {
	name, base, token, tenant, principal string
	http                                 *http.Client
}

func newPlatformClient(raw, token, tenant, principal, caFile string) (*platformClient, error) {
	c, e := newPlatformHTTP("platform", platformTokenEnv, raw, token, caFile)
	if e == nil {
		c.tenant, c.principal = tenant, principal
	}
	return c, e
}
func newPlatformHTTP(name, tokenEnv, raw, token, caFile string) (*platformClient, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New(name + " address must be a plain https origin")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip != nil && ip.IsLoopback()) {
		return nil, errors.New(name + " address must use https (http is allowed only to a loopback address)")
	}
	if len(token) > 4096 || !platformToken.MatchString(token) {
		return nil, errors.New("set the " + name + " token in " + tokenEnv)
	}
	tlsConfig, e := platformTLS(name, caFile)
	if e != nil {
		return nil, e
	}
	return &platformClient{name: name, base: u.Scheme + "://" + u.Host, token: token, http: &http.Client{
		Timeout:       20 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: tlsConfig, DisableCompression: true, MaxResponseHeaderBytes: 32 << 10, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, // never forward the token
	}}, nil
}

func platformTLS(name, caFile string) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		b, e := os.ReadFile(caFile)
		pool := x509.NewCertPool()
		if e != nil || !pool.AppendCertsFromPEM(b) {
			return nil, errors.New(name + " CA file cannot be used")
		}
		c.RootCAs = pool
	}
	return c, nil
}

func (c *platformClient) call(method, path string, body any, key string) (any, error) {
	raw, e := c.send(method, path, body, key, platformMaxResponse)
	if e != nil {
		return nil, e
	}
	return platformDecode(raw)
}
func (c *platformClient) send(method, path string, body any, key string, limit int64) ([]byte, error) {
	var payload io.Reader
	if body != nil {
		b, e := json.Marshal(body)
		if e != nil {
			return nil, e
		}
		payload = bytes.NewReader(b)
	}
	req, e := http.NewRequest(method, c.base+path, payload)
	if e != nil {
		return nil, errors.New(c.name + " request refused")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if c.tenant != "" {
		req.Header.Set("X-Platform-Tenant", c.tenant)
	}
	req.Header.Set("Accept", "application/json")
	if c.principal != "" {
		req.Header.Set("X-Platform-Service-Principal", c.principal)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", key)
	}
	resp, e := c.http.Do(req)
	if e != nil {
		return nil, fmt.Errorf("%s is not reachable: %w", c.name, e)
	}
	defer resp.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if e != nil || int64(len(raw)) > limit {
		return nil, errors.New(c.name + " response could not be read or is too large")
	}
	if resp.StatusCode != http.StatusOK {
		v, _ := platformDecode(raw)
		msg, _ := platformRoot(v).m["error"].(string)
		if strings.Contains(msg, c.token) || !utf8.ValidString(msg) {
			msg = ""
		}
		return nil, &platformStatusError{resp.StatusCode, fmt.Sprintf("%s answered %d %.200q", c.name, resp.StatusCode, msg)}
	}
	return raw, nil
}

type platformStatusError struct {
	code int
	text string
}

func (e *platformStatusError) Error() string { return e.text }

type platformReport struct {
	Schema         string            `json:"schema"`
	Site           string            `json:"site"`
	ExportSHA      string            `json:"export_sha256"`
	SignatureID    string            `json:"signature_id"`
	Version        int64             `json:"signature_version"`
	Signer         string            `json:"signer_fingerprint"`
	CorpusID       string            `json:"corpus_id"`
	Engine         string            `json:"engine"`
	EngineVersion  string            `json:"engine_version"`
	SiteRulesSHA   string            `json:"site_rules_sha256"`
	EngineConfig   string            `json:"engine_config_sha256"`
	ArtifactSHA    string            `json:"product_artifact_sha256"`
	Rule           string            `json:"rule"`
	Enforcement    string            `json:"enforcement"`
	PathComparison string            `json:"path_comparison"`
	Evidence       string            `json:"evidence_class"`
	Results        map[string]string `json:"results"`
	Cases          []platformCase    `json:"cases"`
	Note           string            `json:"note,omitempty"`
	RunID          string            `json:"validation_run_id"`
	Submitted      bool              `json:"submitted"`
	LiveChanged    bool              `json:"live_traffic_changed"`
	Installed      int64             `json:"installed_version,omitempty"`
	Prepared       *platformPrepared `json:"prepared,omitempty"`
	Proof          *platformStage    `json:"rollback_proof,omitempty"`
	Blocking       *platformBlocking `json:"blocking,omitempty"`
}

// platformSubmit sends the labelled complete run first. The older per-test
// results carry no evidence label and count toward deployment, so a lab run
// never sends them.
func platformSubmit(c *platformClient, p *platformPackage, corpus *platformCorpus, r *platformReport, instance, environment string, at time.Time) error {
	common := func() map[string]any {
		return map[string]any{"translation_id": p.TranslationID, "product_instance_id": instance, "engine": p.Engine, "engine_version": p.EngineVersion, "product_artifact_sha256": r.ArtifactSHA}
	}
	run := common()
	for k, v := range map[string]any{"validation_run_id": r.RunID, "engine_config_sha256": r.EngineConfig, "corpus_id": corpus.ID, "corpus_hash": corpus.SHA,
		"evidence_class": r.Evidence, "harness_version": platformHarness, "environment_id": environment, "results": r.Results, "observed_at": at.Unix()} {
		run[k] = v
	}
	if platformBlocks(r.Rule) {
		run["enforcement"] = r.Enforcement // absent means log-only, also for a platform without this member
	}
	path := "/api/v1/detection/exports/" + p.ExportSHA
	if _, e := c.call(http.MethodPost, path+"/validation-runs", run, r.RunID); e != nil {
		return e
	}
	if r.Evidence != platformEvidenceProduct {
		return nil
	}
	for _, test := range []string{"COMPILE", "POSITIVE_REPLAY", "NEGATIVE_REPLAY"} {
		result := r.Results[test]
		if result == platformNotRun {
			continue
		}
		if result == platformUnsupported {
			result = platformInconclusive // this endpoint has no UNSUPPORTED
		}
		body := common()
		body["test_type"], body["result"] = test, result
		if test != "COMPILE" {
			body["corpus_id"], body["corpus_hash"] = corpus.ID, corpus.SHA
		}
		if _, e := c.call(http.MethodPost, path+"/validation-results", body, r.RunID+"-"+strings.ToLower(test)); e != nil {
			return fmt.Errorf("complete run %s was stored, but %s was not: %w", r.RunID, test, e)
		}
	}
	return nil
}

// platformBlocking is what a person must know before a rule may block.
type platformBlocking struct {
	LiveSince string                `json:"log_only_unchanged_since,omitempty"`
	Days      int                   `json:"days_checked"`
	Logged    int                   `json:"real_requests_logged_by_rule"`
	Newest    []platformSeenRequest `json:"newest_logged_requests"`
	PermitID  string                `json:"permit_id,omitempty"`
	Until     string                `json:"permit_expires_at,omitempty"`
}
type platformSeenRequest struct {
	At        string `json:"at"`
	RequestID string `json:"request_id"`
	Method    string `json:"method,omitempty"`
	Status    int    `json:"response_status,omitempty"`
	Blocked   bool   `json:"already_blocked"`
}

// platformAsk reads one console view; the history answers 503 while it is busy.
func platformAsk(admin *platformClient, path string, limit int64, out any) error {
	for try := 0; ; try++ {
		raw, e := admin.send(http.MethodGet, path, nil, "", limit)
		if e == nil {
			if json.Unmarshal(raw, out) != nil {
				return errors.New("the WAF console answer could not be understood")
			}
			return nil
		}
		var status *platformStatusError
		if errors.As(e, &status) && status.code == http.StatusForbidden {
			return errors.New("the WAF console token must be from a signed-in reviewer, operator or administrator; the static token cannot read the history")
		}
		if !errors.As(e, &status) || status.code != http.StatusServiceUnavailable {
			return e
		}
		if try == 10 {
			return errors.New("the WAF's own history is off, unavailable or busy")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// platformSiteAt is one site in a recorded policy: its rules, and everything
// that decides whether this rule inspects a request.
type platformSiteAt struct {
	sha, seen string
	live      bool
}

func platformSiteState(policy reviewPolicySet, name, signatureID, rule string) platformSiteAt {
	var out platformSiteAt
	id := platformRuleID(rule)
	for _, s := range policy.Sites {
		if s.Name != name || s.RuleVersion == nil {
			continue
		}
		mode := s.EngineMode
		if mode == "" {
			mode = policy.EngineMode
		}
		var unseen []PagePolicy // pages this rule does not look at
		for _, p := range s.PagePolicies {
			excluded := p.Mode == "Off"
			for _, x := range p.ExcludeRuleIDs {
				excluded = excluded || x == id
			}
			if excluded {
				unseen = append(unseen, PagePolicy{Path: p.Path, Match: p.Match, Mode: p.Mode})
			}
		}
		pages, _ := json.Marshal(unseen)
		_, found, _, e := platformOwnBlock(s.RuleVersion.Current.Text, signatureID, id)
		out = platformSiteAt{sha: s.RuleVersion.Current.SHA, seen: string(pages), live: e == nil && found == rule && (mode == "On" || mode == "DetectionOnly")}
	}
	return out
}

// platformLiveSince walks the WAF's own record of applied changes backwards and
// requires this exact log-only rule to have inspected the same requests on this
// site for the whole period. Every recorded change must lead to the next one, so
// rules changed in any other way are noticed.
func platformLiveSince(admin *platformClient, site *platformSite, name, signatureID, rule string, now time.Time) (time.Time, error) {
	var none time.Time
	var list struct {
		Healthy  bool `json:"journal_healthy"`
		Versions []struct {
			Version string    `json:"version"`
			State   string    `json:"state"`
			At      time.Time `json:"at"`
		} `json:"versions"`
	}
	if e := platformAsk(admin, "/api/policy-review/history", platformMaxResponse, &list); e != nil {
		return none, e
	}
	if !list.Healthy {
		return none, errors.New("the WAF's record of applied changes is not healthy")
	}
	sort.SliceStable(list.Versions, func(i, k int) bool { return list.Versions[i].At.After(list.Versions[k].At) })
	days := fmt.Sprintf("the log-only rule must run unchanged on this site for %d days first", platformObserveDays)
	cutoff, want, seen, since := now.Add(-platformObserveDays*24*time.Hour), site.Snapshot.SHA, "", now
	for _, v := range list.Versions {
		if v.State != "applied" {
			continue
		}
		if v.At.After(now) {
			return none, errors.New("the WAF's record of applied changes has a date in the future")
		}
		var got struct {
			Snapshot struct {
				Proposal policyReview `json:"proposal"`
			} `json:"snapshot"`
		}
		if e := platformAsk(admin, "/api/policy-review/history?version="+url.QueryEscape(v.Version), 2*reviewHistoryMaxRecord, &got); e != nil {
			return none, e
		}
		proposal := got.Snapshot.Proposal
		if proposal.Account != nil {
			continue // accounts only
		}
		var before, after reviewPolicySet
		if proposal.Version != v.Version || json.Unmarshal(proposal.Before, &before) != nil || json.Unmarshal(proposal.After, &after) != nil {
			return none, errors.New("the WAF's record of applied changes is incomplete")
		}
		new, old := platformSiteState(after, name, signatureID, rule), platformSiteState(before, name, signatureID, rule)
		if new.sha != want {
			return none, errors.New("this site's rules were changed outside Policy Review, so there is no record of how long the rule has run")
		}
		if !new.live || since != now && new.seen != seen {
			return none, fmt.Errorf("%s; it has run only since %s", days, since.UTC().Format(time.RFC3339))
		}
		since = v.At
		if !v.At.After(cutoff) {
			return since, nil
		}
		if !old.live || old.seen != new.seen {
			return none, fmt.Errorf("%s; it has run only since %s", days, since.UTC().Format(time.RFC3339))
		}
		want, seen = old.sha, old.seen
	}
	return none, fmt.Errorf("%s; the WAF has no record of when it was applied", days)
}

// platformRecorded checks that this site's history can show the rule at all. The
// WAF records only some of the rules each request matches, and the site's other
// logged rules can fill those places, so "nothing logged" would prove nothing.
func platformRecorded(site *platformSite, rule string, corpus *platformCorpus) error {
	en, e := platformBuild(site.Snapshot.Text, "", site.Directives)
	if e != nil {
		return errors.New("the site's current rules do not compile")
	}
	id, matched := platformRuleID(rule), 0
	for _, f := range corpus.Fixtures {
		if f.Expected != "MATCH" {
			continue
		}
		wire, why := platformWire(f.Request, site.Host)
		if why != "" {
			return errors.New(why)
		}
		if _, e = en.observe(wire, site.Host); e != nil {
			return e
		}
		place := -1
		for i, x := range en.order {
			if x == id {
				place = i
			}
		}
		if place < 0 || place >= auditRequestRuleLimit {
			return fmt.Errorf("the WAF's history keeps only %d rules for each request, and other logged rules of this site fill them, so the requests this rule logged are not known", auditRequestRuleLimit)
		}
		matched++
	}
	if matched == 0 {
		return errors.New("the package has no matching test request")
	}
	return nil
}

// platformLogged lists the real requests the log-only rule matched in the last
// days: these are the ones that would now be blocked. A record that is off,
// full, too young or has lost entries proves nothing.
func platformLogged(admin *platformClient, name string, id int, out *platformBlocking) error {
	var got auditSearchResult
	query := "/api/audit/search?history=security&mask=metadata&site=" + url.QueryEscape(name)
	if e := platformAsk(admin, query+"&kind=transaction_match&limit=20&rule_id="+strconv.Itoa(id), platformMaxResponse, &got); e != nil {
		return e
	}
	h := got.SecurityHistory
	switch {
	case h == nil || h.State != "ready":
		return errors.New("the WAF's security history is off or full, so the requests this rule logged are not known")
	case h.ProcessDropped+h.ProcessRefused+h.ProcessAppendUncertain > 0:
		return errors.New("the WAF's security history lost entries since the WAF started, so the requests this rule logged are not known")
	case got.RetentionSeconds < platformObserveDays*24*3600 || h.ExpiredRows == 0:
		return fmt.Errorf("the WAF's security history does not reach back %d days yet", platformObserveDays)
	}
	out.Logged = got.Matched
	for _, m := range got.Events {
		if m.OccurredAt == nil || m.RuleID != id || m.Site != name {
			return errors.New("the WAF console answer could not be understood")
		}
		row := platformSeenRequest{At: m.OccurredAt.UTC().Format(time.RFC3339), RequestID: m.RequestID}
		var access auditSearchResult
		if m.RequestID != "" {
			if e := platformAsk(admin, query+"&kind=access&limit=1&request_id="+url.QueryEscape(m.RequestID), platformMaxResponse, &access); e != nil {
				return e
			}
		}
		if len(access.Events) == 1 {
			row.Method, row.Status, row.Blocked = access.Events[0].Method, access.Events[0].HTTPStatus, access.Events[0].SecurityBlock
		}
		out.Newest = append(out.Newest, row)
	}
	return nil
}

// platformPermit asks the platform whether this exact rule may block here now.
// The signature shows who allowed what; only the fresh state shows that nobody
// took it back. Switching a rule off never comes here.
func platformPermit(c *platformClient, p *platformPackage, deployment, instance, site, artifact, config string, corpus *platformCorpus, pins map[string]bool, now time.Time) (id string, until time.Time, err error) {
	v, e := c.call(http.MethodGet, "/api/v1/detection/product-deployments/"+url.PathEscape(deployment)+"/block-permit?product_instance_id="+url.QueryEscape(instance), nil, "")
	if e != nil {
		return "", until, e
	}
	return platformVerifyPermit(v, p, deployment, instance, site, artifact, config, corpus, pins, now)
}
func platformVerifyPermit(v any, p *platformPackage, deployment, instance, site, artifact, config string, corpus *platformCorpus, pins map[string]bool, now time.Time) (id string, until time.Time, err error) {
	r := platformRoot(v)
	if r.m["state"] != "VALID" {
		var why []string
		list, _ := r.m["reasons"].([]any)
		for _, x := range list {
			if s, ok := x.(string); ok {
				why = append(why, fmt.Sprintf("%.300q", s))
			}
		}
		return "", until, fmt.Errorf("the platform does not permit blocking: %s", strings.Join(why, "; "))
	}
	doc := r.obj("permit")
	schema, text, sum, signing := doc.str("schema"), doc.str("canonical_json"), doc.sha("permit_sha256"), doc.obj("signing")
	if *r.err != nil {
		return "", until, fmt.Errorf("blocking permit: %w", *r.err)
	}
	if schema != platformPermitSchema || reviewHash([]byte(text)) != sum {
		return "", until, errors.New("blocking permit: unknown kind or altered content")
	}
	if _, e := platformVerifySigned(signing, text, pins); e != nil {
		return "", until, fmt.Errorf("blocking permit: %w", e)
	}
	value, e := platformDecode([]byte(text))
	if e != nil {
		return "", until, fmt.Errorf("blocking permit: %w", e)
	}
	if again, e := platformCanonicalSHA(value); e != nil || again != sum {
		return "", until, errors.New("blocking permit: not canonical")
	}
	pay := platformRoot(value)
	scope := pay.obj("scope")
	ids, _ := scope.m["scope_ids"].([]any)
	id = pay.str("permit_id")
	version := pay.num("signature_version")
	audience := pay.obj("audience").str("product_instance_id")
	if *pay.err != nil {
		return "", until, fmt.Errorf("blocking permit: %w", *pay.err)
	}
	if scope.m["scope_type"] != "APPLICATION" || len(ids) != 1 || ids[0] != site {
		return "", until, fmt.Errorf("the blocking permit must cover exactly one application, named %q like this site", site)
	}
	for name, want := range map[string]string{"schema": platformPermitSchema, "deployment_id": deployment, "export_sha256": p.ExportSHA, "signature_id": p.SignatureID, "translation_id": p.TranslationID,
		"target_engine": p.Engine, "target_engine_version": p.EngineVersion, "product_artifact_sha256": artifact, "engine_config_sha256": config, "corpus_id": corpus.ID, "corpus_hash": corpus.SHA} {
		if pay.m[name] != want {
			return "", until, fmt.Errorf("the blocking permit is for another %s", name)
		}
	}
	state := pay.m["desired_state"]
	if pay.m["blocking_authorization"] != true || state != "CANARY_BLOCK" && state != "ENABLED_BLOCK" || state != r.m["desired_state"] || audience != instance || version != p.SignatureVersion {
		return "", until, errors.New("the blocking permit does not allow this rule to block on this WAF")
	}
	n, _ := pay.m["expires_at"].(json.Number)
	at, e := n.Float64()
	if e != nil || at < 1 || at > 1e11 {
		return "", until, errors.New("the blocking permit has no valid expiry")
	}
	if until = time.Unix(int64(at), 0).UTC(); !now.Before(until) {
		return "", until, errors.New("the blocking permit has expired")
	}
	return id, until, nil
}

// platformApplyBefore limits how long a prepared blocking change can be used:
// to the end of the next day (UTC), or to the end of the permit. Everyone who
// runs the command on the same day gets the same files.
func platformApplyBefore(now, permit time.Time) string {
	end := now.UTC().Truncate(24 * time.Hour).Add(48 * time.Hour)
	if permit.Before(end) {
		end = permit.UTC().Truncate(time.Second)
	}
	return end.Format(time.RFC3339)
}

// platformRemoval is the output of -remove, which needs no platform at all: a
// withdrawn or unreachable signature must still be removable.
type platformRemoval struct {
	Schema      string            `json:"schema"`
	Site        string            `json:"site"`
	SignatureID string            `json:"signature_id"`
	Removed     int64             `json:"version_to_remove"`
	LiveChanged bool              `json:"live_traffic_changed"`
	Prepared    *platformPrepared `json:"prepared"`
}

var platformPathOf = regexp.MustCompile(`SecRule REQUEST_FILENAME "@(?:streq|contains) ([^"]+)" `)
var platformMethodOf = regexp.MustCompile(`^SecRule REQUEST_METHOD "@streq ([^"]+)" `)

// platformOwnRequest builds a request that an installed platform rule matches.
func platformOwnRequest(rule, host string) (string, error) {
	path := platformPathOf.FindStringSubmatch(rule)
	if path == nil {
		return "", errors.New("the installed platform rule has an unknown shape")
	}
	req := map[string]any{"path": path[1]}
	if !strings.HasPrefix(path[1], "/") {
		req["path"] = "/" + path[1]
	}
	if m := platformMethodOf.FindStringSubmatch(rule); m != nil {
		req["method"] = m[1]
	}
	wire, why := platformWire(req, host)
	if why != "" {
		return "", errors.New(why)
	}
	return wire, nil
}

func platformRemove(dir string, site *platformSite, signatureID string) (*platformPrepared, int64, error) {
	id := platformSignatureRuleID(signatureID)
	clean, rule, version, e := platformOwnBlock(site.Snapshot.Text, signatureID, id)
	if e != nil {
		return nil, 0, e
	}
	if version == 0 {
		return nil, 0, errors.New("this site has no platform rule for that signature")
	}
	match, e := platformOwnRequest(rule, site.Host)
	if e != nil {
		return nil, 0, e
	}
	other, _ := platformWire(map[string]any{"path": "/"}, site.Host)
	out, e := platformReview(dir, site, ruleSnapshot{SHA: reviewHash([]byte(clean)), Text: clean}, id, rule, "", []string{match, other}, reviewHash([]byte(match+other)))
	return out, version, e
}

// platformLive is what the running WAF says about one site.
type platformLive struct{ RulesSHA, Engine string }

// platformRunning asks the running WAF, because the saved configuration only
// says what should be running.
func platformRunning(admin *platformClient, name string) (*platformLive, error) {
	v, e := admin.call(http.MethodGet, "/api/status", nil, "")
	if e != nil {
		return nil, e
	}
	r := platformRoot(v)
	version, commit := r.str("version"), r.str("commit")
	sites, _ := r.m["sites"].([]any)
	if *r.err != nil {
		return nil, *r.err
	}
	if version != buildVersion || commit != buildCommit {
		return nil, errors.New("the running WAF is a different build from this command")
	}
	var out *platformLive
	for _, x := range sites {
		site := platformRoot(x)
		if site.m["name"] != name {
			continue
		}
		if out != nil {
			return nil, errors.New("site name is not unique in the running WAF")
		}
		sha, _ := site.m["rules_sha256"].(string)
		engine, _ := site.m["engine"].(string)
		out = &platformLive{RulesSHA: sha, Engine: engine}
	}
	if out == nil {
		return nil, errors.New("the running WAF does not have this site")
	}
	if !platformSHA.MatchString(out.RulesSHA) {
		return nil, errors.New("the running WAF cannot identify this site's rules")
	}
	if out.Engine != "On" && out.Engine != "DetectionOnly" {
		return nil, errors.New("inspection is off for this site in the running WAF")
	}
	return out, nil
}

// platformRunningSite is platformRunning plus the requirement that the saved
// rules, which this command can read, are the ones in use.
func platformRunningSite(admin *platformClient, name string, site *platformSite) error {
	live, e := platformRunning(admin, name)
	if e != nil {
		return e
	}
	if live.RulesSHA != site.Snapshot.SHA {
		return errors.New("the running rules are not the saved rules; nothing was concluded")
	}
	return nil
}

// platformReadback is the output of -deployment.
type platformReadback struct {
	Schema      string `json:"schema"`
	Site        string `json:"site"`
	SignatureID string `json:"signature_id"`
	Version     int64  `json:"signature_version"`
	Deployment  string `json:"deployment_id"`
	Desired     string `json:"desired_state"`
	Actual      string `json:"actual_state"`
	Installed   int64  `json:"installed_version,omitempty"`
	RulesSHA    string `json:"running_rules_sha256"`
	ArtifactSHA string `json:"product_artifact_sha256"`
	Package     string `json:"package_note,omitempty"`
	NoPermit    string `json:"blocking_without_permit,omitempty"`
	Reported    bool   `json:"reported"`
}

// platformActual names the state of this exact rule in the running rules.
func platformActual(p *platformPackage, site *platformSite, rule string) (string, int64, error) {
	id := platformRuleID(rule)
	_, old, version, e := platformOwnBlock(site.Snapshot.Text, p.SignatureID, id)
	if e != nil {
		return "", 0, e
	}
	switch {
	case old == rule:
		wire, e := platformOwnRequest(rule, site.Host)
		if e != nil {
			return "", 0, e
		}
		engine, e := platformBuild(site.Snapshot.Text, "", site.Directives)
		if e != nil {
			return "", 0, errors.New("the site's current rules do not compile")
		}
		if seen, e := engine.observe(wire, site.Host); e != nil {
			return "", 0, e
		} else if i := sort.SearchInts(seen.IDs, id); i == len(seen.IDs) || seen.IDs[i] != id {
			return "", 0, errors.New("the rule is installed but does not log a matching request")
		} else if platformBlocks(rule) {
			if !seen.Interrupted || seen.Phase != "request_headers" {
				return "", 0, errors.New("the blocking rule is installed but does not block a matching request")
			}
			return "ENABLED_BLOCK", version, nil
		}
		return "ENABLED_DETECT", version, nil
	case old != "" && old == platformCompileBlock(p):
		return "", 0, errors.New("this rule is blocking on this site: add -block, and use the deployment that asked for blocking")
	case old != "" && old == platformCompile(p): // asked about the blocking form, which only logs here
	case version == p.SignatureVersion:
		return "", 0, errors.New("the site has this version, but not this exact rule")
	case version > p.SignatureVersion:
		return "DISABLED", version, nil // replaced by a newer version
	}
	if site.Previous != "" {
		if _, before, _, e := platformOwnBlock(site.Previous, p.SignatureID, id); e == nil && before == rule {
			return "ROLLED_BACK", version, nil
		}
	}
	return "NOT_IMPORTED", version, nil
}

// platformDeployment reads the deployment first, so a wrong id is refused
// before anything is reported against it.
func platformDeployment(c *platformClient, p *platformPackage, id, instance, artifact string) (desired string, err error) {
	v, e := c.call(http.MethodGet, "/api/v1/detection/signatures/"+url.PathEscape(p.SignatureID), nil, "")
	if e != nil {
		return "", e
	}
	list, _ := platformRoot(v).m["deployments"].([]any)
	for _, x := range list {
		d := platformRoot(x)
		if d.m["deployment_id"] != id {
			continue
		}
		version, target := d.num("signature_version"), d.str("product_instance_id")
		desired = d.str("desired_state")
		bound := d.obj("product_binding")
		export, rule := bound.str("export_sha256"), bound.str("product_artifact_sha256")
		if *d.err != nil {
			return "", *d.err
		}
		if target != instance || version != p.SignatureVersion || export != p.ExportSHA || rule != artifact {
			return "", errors.New("that deployment is for another WAF, package or rule")
		}
		return desired, nil
	}
	return "", errors.New("the platform has no such deployment for this signature")
}

func platformReportActual(c *platformClient, r *platformReadback, site *platformSite, rule string, key string) error {
	body := map[string]any{"actual_state": r.Actual, "active_ruleset_sha256": r.RulesSHA, "engine_config_sha256": site.ConfigSHA}
	if r.Actual == "ENABLED_DETECT" || strings.HasSuffix(r.Actual, "_BLOCK") {
		body["product_rule_id"] = strconv.Itoa(platformRuleID(rule))
		body["actual_product_artifact_sha256"], body["actual_native_rule_sha256"] = r.ArtifactSHA, r.ArtifactSHA
	}
	_, e := c.call(http.MethodPost, "/api/v1/detection/deployments/"+url.PathEscape(r.Deployment)+"/actual", body, key)
	return e
}

// platformStage is one of the three observations of a rollback proof.
type platformStage struct {
	Schema      string `json:"schema"`
	Stage       string `json:"stage"`
	Site        string `json:"site"`
	ExportSHA   string `json:"export_sha256"`
	ArtifactSHA string `json:"product_artifact_sha256"`
	Instance    string `json:"product_instance_id"`
	ContextSHA  string `json:"site_context_sha256"`
	Build       string `json:"waf_build"`
	RulesSHA    string `json:"running_rules_sha256"`
	Request     string `json:"test_request"`
	Status      int    `json:"response_status"`
	Logged      bool   `json:"request_logged_by_rule"`
	Result      string `json:"result,omitempty"`
	Note        string `json:"note,omitempty"`
	At          string `json:"observed_at"`
}

func (s *platformStage) same(o *platformStage) bool {
	return s.Schema == o.Schema && s.Site == o.Site && s.ExportSHA == o.ExportSHA && s.ArtifactSHA == o.ArtifactSHA && s.Instance == o.Instance &&
		s.ContextSHA == o.ContextSHA && s.Build == o.Build && s.Request == o.Request
}

func platformReadStage(dir, name string) (*platformStage, error) {
	b, e := os.ReadFile(filepath.Join(dir, name+".json"))
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	s := new(platformStage)
	if e != nil || len(b) > 64<<10 || json.Unmarshal(b, s) != nil || s.Stage != name {
		return nil, errors.New("the rollback proof folder is damaged; start again with a new one")
	}
	return s, nil
}

// platformProve makes the next observation of a rollback proof: before the rule
// is applied, while it is live, and after it was rolled back. The WAF itself is
// changed only by people in Policy Review, between the runs.
func platformProve(dir, probe, probeCA string, admin *platformClient, now *platformStage, site *platformSite, signatureID, rule, logOnly string, corpus *platformCorpus) (*platformStage, error) {
	blocks := platformBlocks(rule)
	before, e := platformReadStage(dir, "before")
	if e != nil {
		return nil, e
	}
	live, e := platformReadStage(dir, "live")
	if e != nil {
		return nil, e
	}
	after, e := platformReadStage(dir, "after")
	if e != nil {
		return nil, e
	}
	if before == nil && (live != nil || after != nil) || live == nil && after != nil {
		return nil, errors.New("the rollback proof folder is damaged; start again with a new one")
	}
	if after != nil && after.Result != platformPass {
		return nil, errors.New("this rollback proof already failed; start again with a new folder")
	}
	wire := ""
	for _, f := range corpus.Fixtures {
		if f.Type == "POSITIVE" && f.Expected == "MATCH" {
			if w, why := platformWire(f.Request, site.Host); why == "" && (strings.HasPrefix(w, "GET ") || strings.HasPrefix(w, "HEAD ")) {
				wire = w
				break
			}
		}
	}
	if wire == "" {
		return nil, errors.New("the package has no matching GET or HEAD test request, and no other kind is sent to a site")
	}
	now.Request, _, _ = strings.Cut(wire, " HTTP/1.1")
	for _, s := range []*platformStage{before, live, after} {
		if s != nil && !s.same(now) {
			return nil, errors.New("the rollback proof was started for another package, site, setting or WAF build")
		}
	}
	id := platformRuleID(rule)
	clean, old, version, e := platformOwnBlock(site.Snapshot.Text, signatureID, id)
	if e != nil {
		return nil, e
	}
	switch {
	case before == nil:
		now.Stage = "before"
		if blocks {
			if old != logOnly {
				return nil, errors.New("this exact rule must be live as log-only before its blocking form is proven")
			}
		} else if version != 0 {
			return nil, fmt.Errorf("the site already has version %d of this signature; the proof must start before it is applied", version)
		}
	case live == nil:
		now.Stage = "live"
		if old != rule {
			return nil, errors.New("the rule is not live yet: apply it in Policy Review, then run this again")
		}
		start := clean
		if blocks { // it replaced the log-only rule, which a rollback brings back
			start = site.Previous
		}
		if reviewHash([]byte(start)) != before.RulesSHA {
			return nil, errors.New("the site's other rules changed since the proof started; start again with a new folder")
		}
	default:
		now.Stage = "after"
		if old == rule {
			return nil, errors.New("the rule is still live: roll it back in Policy Review, then run this again")
		}
	}
	// Ask before and after the request, so a change in between is noticed.
	if e = platformRunningSite(admin, now.Site, site); e != nil {
		return nil, e
	}
	if now.Status, now.Logged, e = platformProbeSite(probe, probeCA, admin, now.Site, site.Host, wire, id); e != nil {
		return nil, e
	}
	if e = platformRunningSite(admin, now.Site, site); e != nil {
		return nil, e
	}
	now.RulesSHA = site.Snapshot.SHA
	if blocks && now.Stage == "live" {
		if now.Status != http.StatusForbidden {
			return nil, fmt.Errorf("the site answered the test request with %d, so the live rule did not block it; nothing was recorded", now.Status)
		}
	} else if before != nil && now.Status != before.Status {
		return nil, fmt.Errorf("the site answered the test request with %d, but %d when the proof started; nothing was recorded", now.Status, before.Status)
	}
	switch now.Stage {
	case "before":
		if now.Logged != blocks {
			if blocks {
				return nil, errors.New("the log-only rule did not log the test request; nothing was recorded")
			}
			return nil, errors.New("the rule id already logs on this site; nothing was recorded")
		}
		if blocks && now.Status == http.StatusForbidden {
			return nil, errors.New("the site already answers the test request with 403, so blocking could not be told apart; nothing was recorded")
		}
	case "live":
		if !now.Logged {
			return nil, errors.New("the live rule did not log the test request; nothing was recorded")
		}
	case "after":
		now.Result = platformPass
		if now.RulesSHA != before.RulesSHA {
			now.Result, now.Note = platformFail, "the rules after the rollback are not the original rules"
		} else if now.Logged != blocks {
			now.Result, now.Note = platformFail, "the rule still logs after the rollback"
			if blocks {
				now.Note = "the log-only rule does not log after the rollback"
			}
		}
		if after != nil { // already recorded: checked again, for example to resend
			if now.Result != platformPass {
				return nil, errors.New("the site changed after the rollback was proven; start again with a new folder")
			}
			return now, nil
		}
	}
	b, e := json.MarshalIndent(now, "", "  ")
	if e != nil {
		return nil, e
	}
	files := map[string][]byte{now.Stage + ".json": append(b, '\n')}
	if before == nil {
		return now, platformWriteNew(dir, files)
	}
	return now, platformWriteFiles(dir, files)
}

// platformProbeSite sends the test request to the real site and reads from the
// WAF's own logs whether this rule logged it. A control request with a unique
// path goes first on the same address: seeing it in the access log proves that
// the address leads to this site, so "not logged" is never "not reached".
func platformProbeSite(address, caFile string, admin *platformClient, site, host, wire string, id int) (int, bool, error) {
	u, e := url.Parse(address)
	if e != nil || u.Hostname() == "" || u.Port() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "https" && u.Scheme != "http") {
		return 0, false, errors.New("-probe must be the test site's own address with a port, for example http://192.0.2.10:80")
	}
	tlsConfig, e := platformTLS("test site", caFile)
	if e != nil {
		return 0, false, e
	}
	tlsConfig.ServerName = host
	raw := make([]byte, 16)
	if _, e = rand.Read(raw); e != nil {
		return 0, false, e
	}
	nonce := "waf-proof-" + hex.EncodeToString(raw)
	send := func(wire string) (int, error) {
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		var conn net.Conn
		var e error
		if u.Scheme == "https" {
			conn, e = tls.DialWithDialer(dialer, "tcp", u.Host, tlsConfig)
		} else {
			conn, e = dialer.Dial("tcp", u.Host)
		}
		if e != nil {
			return 0, fmt.Errorf("the test site is not reachable: %w", e)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		if _, e = io.WriteString(conn, strings.Replace(wire, "\r\n\r\n", "\r\nConnection: close\r\n\r\n", 1)); e != nil {
			return 0, errors.New("the test request could not be sent")
		}
		method, _, _ := strings.Cut(wire, " ")
		resp, e := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
		if e != nil {
			return 0, errors.New("the test site did not answer the test request")
		}
		defer resp.Body.Close()
		return resp.StatusCode, nil
	}
	control, _ := platformWire(map[string]any{"method": "HEAD", "path": "/" + nonce}, host)
	if _, e = send(control); e != nil {
		return 0, false, e
	}
	// The query string marks the request; the rule ignores query strings.
	line, rest, _ := strings.Cut(wire, " HTTP/1.1")
	method, target, _ := strings.Cut(line, " ")
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	status, e := send(line + sep + nonce + "=1 HTTP/1.1" + rest)
	if e != nil {
		return 0, false, e
	}
	reached := func() (bool, error) { // newest first: the test request, then the control
		v, e := admin.call(http.MethodGet, "/api/access?limit=1000", nil, "")
		if e != nil {
			return false, e
		}
		rows, _ := v.([]any)
		found := false
		for _, x := range rows {
			r := platformRoot(x)
			if r.m["site"] != site {
				continue
			}
			if r.m["path"] == "/"+nonce {
				return found, nil
			}
			n, _ := r.m["status"].(json.Number)
			found = found || r.m["method"] == method && n.String() == strconv.Itoa(status)
		}
		return false, nil
	}
	for try := 0; ; try++ {
		ok, e := reached()
		if e != nil {
			return 0, false, e
		}
		if ok {
			break
		}
		if try == 20 {
			return 0, false, errors.New("the test request did not reach this site; check -probe")
		}
		time.Sleep(150 * time.Millisecond)
	}
	v, e := admin.call(http.MethodGet, "/api/matches?limit=250", nil, "")
	if e != nil {
		return 0, false, e
	}
	rows, _ := v.([]any)
	for _, x := range rows {
		r := platformRoot(x)
		n, _ := r.m["rule_id"].(json.Number)
		uri, _ := r.m["uri"].(string)
		if r.m["site"] == site && n.String() == strconv.Itoa(id) && strings.Contains(uri, nonce) {
			return status, true, nil
		}
	}
	return status, false, nil
}

func platformPrint(v any) error {
	out := json.NewEncoder(os.Stdout)
	out.SetEscapeHTML(false)
	out.SetIndent("", "  ")
	return out.Encode(v)
}

func runPlatformContent(args []string) error {
	fs := flag.NewFlagSet("platform-content", flag.ContinueOnError)
	var (
		config      = fs.String("config", platformInstalledConfig, "WAF configuration to read (never changed)")
		site        = fs.String("site", "", "site whose current rules are used")
		platform    = fs.String("platform", "", "Signature Platform address, for example https://platform.example")
		tenant      = fs.String("tenant", "", "platform tenant")
		instance    = fs.String("instance", "", "this WAF's product instance id on the platform")
		principal   = fs.String("principal", "", "platform service principal (omit for a personal access token)")
		signers     = fs.String("signer", "", "trusted signer fingerprint(s), comma separated")
		export      = fs.String("export", "", "SHA-256 of the package to check")
		corpusID    = fs.String("corpus", "", "test set id (needed only when a package has several)")
		caFile      = fs.String("ca", "", "PEM file with the only CA trusted for the platform")
		evidence    = fs.String("evidence", "lab", "lab, or product (installed WAF only)")
		environment = fs.String("environment", "", "label for where this ran; needed with -submit")
		submit      = fs.Bool("submit", false, "send the results to the platform; without it they are only printed")
		prepare     = fs.String("prepare", "", "new folder for the two files to import in Policy Review")
		block       = fs.Bool("block", false, "use the blocking form of the rule (answers 403) instead of the log-only one")
		permit      = fs.String("permit", "", "platform deployment id whose permit allows -block -prepare; needs -admin")
		accept      = fs.Int("accept-logged", 0, "with -block -prepare: the exact number of real requests the log-only rule logged, once you have checked them")
		remove      = fs.String("remove", "", "signature id whose rule to take out; needs only -site, -prepare and -config")
		deployment  = fs.String("deployment", "", "platform deployment id: report whether its rule is running; needs -admin")
		proof       = fs.String("rollback-proof", "", "folder of a rollback proof on a test site; needs -admin and -probe")
		adminAddr   = fs.String("admin", "", "this WAF's console address, for example https://127.0.0.1:9090")
		adminCA     = fs.String("admin-ca", "", "PEM file with the only CA trusted for the console")
		probe       = fs.String("probe", "", "test site's own address with port; receives two real requests")
		probeCA     = fs.String("probe-ca", "", "PEM file with the only CA trusted for the test site")
	)
	if e := fs.Parse(args); e != nil {
		return e
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected argument")
	}
	if *remove != "" {
		var extra []string
		fs.Visit(func(f *flag.Flag) {
			if f.Name != "remove" && f.Name != "site" && f.Name != "prepare" && f.Name != "config" {
				extra = append(extra, "-"+f.Name)
			}
		})
		if len(extra) > 0 || *site == "" || *prepare == "" || !platformSigID.MatchString(*remove) {
			return errors.New("-remove takes a signature id with -site and -prepare, and nothing else except -config")
		}
		version, e := platformEngineVersion()
		if e != nil {
			return e
		}
		current, e := platformLoadSite(*config, *site, version)
		if e != nil {
			return e
		}
		prepared, old, e := platformRemove(*prepare, current, *remove)
		if e != nil {
			return fmt.Errorf("nothing was prepared: %w", e)
		}
		return platformPrint(platformRemoval{Schema: platformHarness, Site: *site, SignatureID: *remove, Removed: old, Prepared: prepared})
	}
	if *deployment != "" && (*proof != "" || *prepare != "") || *proof != "" && *prepare != "" {
		return errors.New("use only one of -prepare, -deployment and -rollback-proof")
	}
	blockPrepare := *block && *prepare != ""
	if blockPrepare != (*permit != "") || *accept != 0 && !blockPrepare || *accept < 0 || blockPrepare && *submit {
		return errors.New("-block -prepare needs -permit and -admin and cannot be combined with -submit; -permit and -accept-logged are only for it")
	}
	if (*adminAddr != "") != (*deployment != "" || *proof != "" || blockPrepare) || (*probe != "") != (*proof != "") {
		return errors.New("-deployment and -permit need -admin; -rollback-proof needs -admin and -probe")
	}
	if *deployment != "" && !platformLabel.MatchString(*deployment) || *permit != "" && !platformLabel.MatchString(*permit) {
		return errors.New("-deployment or -permit is invalid")
	}
	for name, v := range map[string]string{"tenant": *tenant, "instance": *instance} {
		if !platformLabel.MatchString(v) {
			return fmt.Errorf("-%s is required", name)
		}
	}
	if *site == "" || !platformSHA.MatchString(*export) {
		return errors.New("-site and -export (a lowercase SHA-256) are required")
	}
	if *principal != "" && !platformLabel.MatchString(*principal) || *submit && *deployment == "" && !platformLabel.MatchString(*environment) {
		return errors.New("-principal or -environment is missing or invalid")
	}
	pins := map[string]bool{}
	for _, f := range strings.Split(*signers, ",") {
		if f = strings.TrimSpace(f); !platformSHA.MatchString(f) {
			return errors.New("-signer needs at least one lowercase SHA-256 fingerprint")
		}
		pins[f] = true
	}
	class := platformEvidenceLab
	if *evidence == "product" {
		if !platformIsInstalled(*config) {
			return errors.New("product evidence needs the installed WAF binary and " + platformInstalledConfig + "; use -evidence lab")
		}
		class = platformEvidenceProduct
	} else if *evidence != "lab" {
		return errors.New("-evidence must be lab or product")
	}
	if *deployment != "" && *submit && class != platformEvidenceProduct {
		return errors.New("only the installed WAF may report a deployment: add -evidence product, or leave out -submit to just look")
	}
	version, e := platformEngineVersion()
	if e != nil {
		return e
	}
	var admin *platformClient
	if *adminAddr != "" {
		if admin, e = newPlatformHTTP("WAF console", platformAdminTokenEnv, *adminAddr, os.Getenv(platformAdminTokenEnv), *adminCA); e != nil {
			return e
		}
	}
	client, e := newPlatformClient(*platform, os.Getenv(platformTokenEnv), *tenant, *principal, *caFile)
	if e != nil {
		return e
	}

	path, query := "/api/v1/detection/product-exports/"+*export, "?product_instance_id="+url.QueryEscape(*instance)
	response, e := client.call(http.MethodGet, path+query, nil, "")
	if e != nil {
		return e
	}
	verify := platformVerifyExport
	if *deployment != "" { // a withdrawn rule may still be running: that is worth reporting
		verify = platformVerifyPackage
	}
	p, e := verify(response, *export, *instance, pins, time.Now())
	if e != nil {
		return e
	}
	if !platformSigID.MatchString(p.SignatureID) {
		return errors.New("signature id cannot be used in a rule")
	}
	if p.Engine != "coraza" || p.EngineVersion != version {
		return fmt.Errorf("package targets %.40q %.40q but this WAF runs coraza %s", p.Engine, p.EngineVersion, version)
	}
	nonce := make([]byte, 16)
	if _, e = rand.Read(nonce); e != nil {
		return e
	}
	runID := "waf-" + hex.EncodeToString(nonce)
	if *deployment != "" {
		return platformRunReadback(client, admin, p, *config, *site, version, *instance, *deployment, runID, *submit, *block)
	}
	if response, e = client.call(http.MethodGet, path+"/corpora"+query, nil, ""); e != nil {
		return e
	}
	corpus, e := platformVerifyCorpus(response, p, *corpusID)
	if e != nil {
		return e
	}
	current, e := platformLoadSite(*config, *site, version)
	if e != nil {
		return e
	}

	logOnly, enforcement := platformCompile(p), "LOG"
	rule := logOnly
	if *block {
		rule, enforcement = platformCompileBlock(p), "BLOCK"
		if current.Mode != "On" {
			return errors.New("this site only detects and never blocks, so a blocking rule cannot be tested or used on it")
		}
	}
	// An approved earlier version of this rule is replaced, not added twice.
	clean, old, installed, e := platformOwnBlock(current.Snapshot.Text, p.SignatureID, platformRuleID(rule))
	if e != nil {
		return e
	}
	var stage *platformStage
	if *proof != "" {
		stage = &platformStage{Schema: platformHarness, Site: *site, ExportSHA: p.ExportSHA, ArtifactSHA: reviewHash([]byte(rule)), Instance: *instance,
			ContextSHA: current.ReviewedFor, Build: buildVersion + " " + buildCommit, At: time.Now().UTC().Format(time.RFC3339Nano)}
		if stage, e = platformProve(*proof, *probe, *probeCA, admin, stage, current, p.SignatureID, rule, logOnly, corpus); e != nil {
			return e
		}
		if *submit && stage.Stage != "after" {
			_ = platformPrint(stage)
			return fmt.Errorf("the %q step was recorded; there is nothing to send until the rollback is checked", stage.Stage)
		}
	}
	results, cases, note, e := platformReplay(clean, current.Directives, rule, current.Host, corpus.Fixtures)
	if e != nil {
		return e
	}
	if stage != nil && stage.Stage == "after" {
		results["ROLLBACK_VERIFICATION"] = stage.Result
	}
	report := &platformReport{Schema: platformHarness, Site: *site, ExportSHA: p.ExportSHA, SignatureID: p.SignatureID, Version: p.SignatureVersion,
		Signer: p.Signer, CorpusID: corpus.ID, Engine: p.Engine, EngineVersion: version, SiteRulesSHA: current.Snapshot.SHA, EngineConfig: current.ConfigSHA,
		ArtifactSHA: reviewHash([]byte(rule)), Rule: rule, Enforcement: enforcement, PathComparison: "decoded twice, normalized, query string excluded", Evidence: class,
		Results: results, Cases: cases, Note: note, Installed: installed, Proof: stage, RunID: runID}
	var failed error
	if *submit {
		failed = platformSubmit(client, p, corpus, report, *instance, *environment, time.Now())
		report.Submitted = failed == nil
	}
	if *prepare != "" && failed == nil {
		until := ""
		if *block {
			report.Blocking = &platformBlocking{Days: platformObserveDays, Newest: []platformSeenRequest{}}
			until, failed = platformMayBlock(client, admin, p, current, corpus, report, old, logOnly, *permit, *instance, *accept, pins)
		}
		if failed == nil {
			report.Prepared, failed = platformPrepare(*prepare, p, current, clean, old, installed, rule, until, corpus, results, cases)
		}
		if failed != nil {
			report.Prepared = nil
			failed = fmt.Errorf("nothing was prepared: %w", failed)
		}
	}
	if e = platformPrint(report); e != nil {
		return e
	}
	return failed
}

// platformMayBlock decides whether the blocking rule may be prepared, and until
// when it may be applied. The permit is asked for last, so it is fresh.
func platformMayBlock(client, admin *platformClient, p *platformPackage, site *platformSite, corpus *platformCorpus, r *platformReport, old, logOnly, deployment, instance string, accept int, pins map[string]bool) (string, error) {
	if old == r.Rule {
		return "", errors.New("the site already has exactly this rule")
	}
	if old != logOnly {
		return "", errors.New("this exact rule is not live as log-only on this site")
	}
	if e := platformRunningSite(admin, r.Site, site); e != nil {
		return "", e
	}
	since, e := platformLiveSince(admin, site, r.Site, p.SignatureID, logOnly, time.Now())
	if e != nil {
		return "", e
	}
	r.Blocking.LiveSince = since.UTC().Format(time.RFC3339)
	if e = platformRecorded(site, logOnly, corpus); e != nil {
		return "", e
	}
	if e = platformLogged(admin, r.Site, platformRuleID(logOnly), r.Blocking); e != nil {
		return "", e
	}
	if r.Blocking.Logged != accept {
		return "", fmt.Errorf("the log-only rule logged %d real request(s) in the last %d days, and they would be blocked; check them, then add -accept-logged %d", r.Blocking.Logged, platformObserveDays, r.Blocking.Logged)
	}
	now := time.Now()
	id, until, e := platformPermit(client, p, deployment, instance, r.Site, r.ArtifactSHA, r.EngineConfig, corpus, pins, now)
	if e != nil {
		return "", e
	}
	r.Blocking.PermitID, r.Blocking.Until = id, until.Format(time.RFC3339)
	return platformApplyBefore(now, until), nil
}

func platformRunReadback(client, admin *platformClient, p *platformPackage, config, site, version, instance, deployment, key string, submit, block bool) error {
	current, e := platformLoadSite(config, site, version)
	if e != nil {
		return e
	}
	rule := platformCompile(p)
	if block {
		rule = platformCompileBlock(p)
	}
	out := &platformReadback{Schema: platformHarness, Site: site, SignatureID: p.SignatureID, Version: p.SignatureVersion, Deployment: deployment,
		RulesSHA: current.Snapshot.SHA, ArtifactSHA: reviewHash([]byte(rule)), Package: p.Ended}
	if out.Desired, e = platformDeployment(client, p, deployment, instance, out.ArtifactSHA); e != nil {
		return e
	}
	if out.Actual, out.Installed, e = platformActual(p, current, rule); e != nil {
		return e
	}
	if out.Actual == "ENABLED_BLOCK" {
		if out.Desired == "CANARY_BLOCK" {
			out.Actual = out.Desired // one rule on one site is all this WAF can limit a trial to
		}
		out.NoPermit = platformPermitProblem(client, deployment, instance)
	}
	// Last, so the answer is about what runs now.
	if e = platformRunningSite(admin, site, current); e != nil {
		return e
	}
	var failed error
	if submit {
		failed = platformReportActual(client, out, current, rule, key)
		out.Reported = failed == nil
	}
	if e = platformPrint(out); e != nil {
		return e
	}
	if failed == nil && out.NoPermit != "" {
		failed = errors.New("the rule is blocking without a valid permit: switch it back to log-only or remove it, or renew the approval")
	}
	return failed
}

// platformPermitProblem says why a rule that already blocks should no longer do
// so. It never stands in the way of reporting that it does.
func platformPermitProblem(c *platformClient, deployment, instance string) string {
	v, e := c.call(http.MethodGet, "/api/v1/detection/product-deployments/"+url.PathEscape(deployment)+"/block-permit?product_instance_id="+url.QueryEscape(instance), nil, "")
	if e != nil {
		return "the permit could not be checked: " + e.Error()
	}
	r := platformRoot(v)
	if r.m["state"] == "VALID" {
		return ""
	}
	why := "the platform no longer permits it"
	if list, _ := r.m["reasons"].([]any); len(list) > 0 {
		if s, ok := list[0].(string); ok {
			why = fmt.Sprintf("%.300q", s)
		}
	}
	return why
}
