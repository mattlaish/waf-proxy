package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// Local operator-owned startup configuration. A dedicated, independently
// approved clamd service is the trusted scanner, not an arbitrary URL.
// Engine and eligible site bindings are immutable for a running process.
// Explicit opt-in permits reviewed site activation and bounded policy changes,
// including reviewed mode transitions, not a different scanner destination.
type uploadScanningConfig struct {
	Site                  string            `json:"site"`
	Sites                 []string          `json:"sites,omitempty"`
	Socket                string            `json:"unix_socket"`
	UID                   uint32            `json:"service_uid"`
	ReviewManaged         bool              `json:"review_managed,omitempty"`
	ApprovedLocalContract bool              `json:"approved_local_contract"`
	MaxBytes              int               `json:"max_bytes"`
	TimeoutSeconds        int               `json:"timeout_seconds"`
	MaxSignatureAgeHours  int               `json:"max_signature_age_hours"`
	FailureMode           uploadFailureMode `json:"failure_mode"`
	Quarantine            bool              `json:"quarantine"`
	DurableQuarantine     bool              `json:"durable_quarantine,omitempty"`
	QuarantineTTLSeconds  int               `json:"quarantine_ttl_seconds"`
}

// Exactly one legacy site or one explicit bounded site list. Do not infer
// protection from a hostname, pool, wildcard or a partially matched name.
func uploadConfiguredSites(p *uploadScanningConfig) ([]string, error) {
	if p == nil {
		return nil, nil
	}
	names := p.Sites
	if p.Sites == nil {
		names = []string{p.Site}
	} else if p.Site != "" {
		return nil, errors.New("choose site or sites, not both")
	}
	if len(names) == 0 || len(names) > 8 {
		return nil, errors.New("invalid upload site count")
	}
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if !scannerToken(name) || seen[name] {
			return nil, errors.New("invalid or duplicate upload site")
		}
		seen[name] = true
	}
	return append([]string(nil), names...), nil
}

func validateUploadScanning(c Config) error {
	p := c.UploadScanning
	if err := validateUploadSitePolicies(c); err != nil {
		return err
	}
	if p == nil {
		return nil
	}
	names, err := uploadConfiguredSites(p)
	if err != nil {
		return err
	}
	if !p.ApprovedLocalContract || p.UID == 0 || !filepath.IsAbs(p.Socket) || filepath.Clean(p.Socket) != p.Socket || len(p.Socket) > 100 || strings.ContainsAny(p.Socket, "\x00\r\n") || p.MaxBytes <= 0 || p.MaxBytes > scannerMaxBytes || p.TimeoutSeconds <= 0 || p.TimeoutSeconds > 30 || p.MaxSignatureAgeHours <= 0 || p.MaxSignatureAgeHours > 720 || (p.FailureMode != "" && p.FailureMode != uploadBlock) || (!p.Quarantine && p.QuarantineTTLSeconds != 0) || (p.Quarantine && (p.QuarantineTTLSeconds <= 0 || p.QuarantineTTLSeconds > 86400)) {
		return errors.New("invalid local upload scanning contract")
	}
	if p.DurableQuarantine && !p.Quarantine {
		return errors.New("durable quarantine requires explicitly enabled quarantine")
	}
	// HA pairs may scan uploads when they use typed peer transactions: each
	// node keeps its own scanner and boundary; only per-site policy replicates
	// (HA peer lane 8).
	if (c.HA.Enabled && !haPeerLaneConfig(c.HA)) || !nativeLifecycleAllowed(c) {
		return errors.New("upload scanning requires native listeners and, on HA, typed peer transactions")
	}
	// Preserve dedicated numeric listener restriction for every protected site.
	ports := make(map[uint64]int)
	for _, s := range c.Sites {
		_, port, e := net.SplitHostPort(s.Listen)
		pn, pe := strconv.ParseUint(port, 10, 16)
		if e != nil || pe != nil || pn == 0 {
			return errors.New("upload scanning requires numeric site listeners")
		}
		ports[pn]++
	}
	for _, name := range names {
		var found *SiteConfig
		for i := range c.Sites {
			if c.Sites[i].Name == name {
				if found != nil {
					return errors.New("ambiguous upload site")
				}
				found = &c.Sites[i]
			}
		}
		if found == nil || (found.AIMode != "" && found.AIMode != "off") || found.WebSocketProtocol != nil || (found.CSRFContract != nil && found.CSRFContract.Mode == "ENFORCE") || (found.CookieContract != nil && found.CookieContract.Mode == "ENFORCE") {
			return errors.New("upload scanning site or co-binding unsupported")
		}
		_, port, _ := net.SplitHostPort(found.Listen)
		pn, _ := strconv.ParseUint(port, 10, 16)
		if ports[pn] != 1 {
			return errors.New("upload scanning listener must be dedicated")
		}
	}
	return nil
}

func (s *server) uploadStartupBoundary(c Config) error {
	if err := validateUploadScanning(c); err != nil {
		return err
	}
	if !reflect.DeepEqual(c.UploadScanning, s.bootCfg.UploadScanning) {
		return errors.New("upload scanning changes require offline operator configuration and restart")
	}
	if c.UploadScanning == nil {
		return nil
	}
	names, err := uploadConfiguredSites(c.UploadScanning)
	if err != nil {
		return err
	}
	if s.uploadGate == nil || s.scanner == nil || !reflect.DeepEqual(s.uploadGate.siteNames(), names) {
		return errors.New("upload scanner startup binding unavailable")
	}
	for _, name := range names {
		g := s.uploadGate.forSite(name)
		if g == nil || g.drain == nil || g.scanner != s.scanner || g.slot != s.uploadGate.slot || g.failure == nil || g.failure != s.uploadGate.failure {
			return errors.New("invalid upload gate binding")
		}
		var before, after *SiteConfig
		for i := range s.bootCfg.Sites {
			if s.bootCfg.Sites[i].Name == name {
				before = &s.bootCfg.Sites[i]
			}
		}
		for i := range c.Sites {
			if c.Sites[i].Name == name {
				after = &c.Sites[i]
			}
		}
		if before == nil || after == nil || before.Listen != after.Listen || before.Pool != after.Pool || !reflect.DeepEqual(before.Hostnames, after.Hostnames) {
			return errors.New("upload site routing changes require offline operator review")
		}
	}
	return nil
}

func configuredUploadScanning(c Config) (*scannerAdapter, *uploadScanGate, error) {
	if err := validateUploadScanning(c); err != nil {
		return nil, nil, err
	}
	p := c.UploadScanning
	if p == nil || !p.DurableQuarantine {
		if err := checkDormantQuarantine(); err != nil {
			return nil, nil, err
		}
	}
	if p == nil {
		return nil, nil, nil
	}
	if !localClamdSupported() {
		return nil, nil, errors.New("local scanner peer identity unsupported")
	}
	names, err := uploadConfiguredSites(p)
	if err != nil {
		return nil, nil, err
	}
	a, err := newScannerAdapter(&clamdEngine{socket: p.Socket, uid: p.UID}, "ClamAV", p.MaxBytes, time.Duration(p.TimeoutSeconds)*time.Second, time.Duration(p.MaxSignatureAgeHours)*time.Hour)
	if err != nil {
		return nil, nil, err
	}
	g, err := newUploadPolicyGate(names[0], a, uploadFailurePolicy{mode: uploadBlock, quarantine: p.Quarantine, ttl: time.Duration(p.QuarantineTTLSeconds) * time.Second})
	if err != nil {
		return nil, nil, err
	}
	// One stable gate identity per site, one process-wide slot, scanner and
	// quarantine budget. No per-site multiplier or shared receipt identity.
	if len(names) > 1 {
		g.boundSites = append([]string(nil), names...)
		g.children = make(map[string]*uploadScanGate, len(names)-1)
		for _, name := range names[1:] {
			g.children[name] = &uploadScanGate{site: name, drain: &uploadRequestDrain{}, scanner: a, slot: g.slot, failure: g.failure}
		}
	}
	if p.DurableQuarantine {
		if err := validateQuarantineVolume(); err != nil {
			return nil, nil, err
		}
		store, items, total, err := openQuarantineStore(quarantineDir, names)
		if err != nil {
			return nil, nil, err
		}
		g.failure.store = store
		g.failure.items = items
		g.failure.bytes = total
	}
	return a, g, nil
}

type clamdEngine struct {
	socket string
	uid    uint32
}

var errClamdProtocol = errors.New("local scanner protocol unavailable or incomplete")

// Only fixed protocol commands; no filename, arbitrary command, network URL,
// or engine reply is logged. Every connection checks local peer credentials.
func (e *clamdEngine) exchange(ctx context.Context, command string, data []byte, expectedPID int32) (string, int32, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", e.socket)
	if err != nil {
		return "", 0, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	deadline, ok := ctx.Deadline()
	if !ok {
		return "", 0, errClamdProtocol
	}
	if err = c.SetDeadline(deadline); err != nil {
		return "", 0, err
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return "", 0, errClamdProtocol
	}
	pid, err := localClamdPeer(uc, e.uid)
	if err != nil || (expectedPID != 0 && pid != expectedPID) {
		return "", 0, errClamdProtocol
	}
	write := func(b []byte) error {
		for len(b) > 0 {
			n, er := c.Write(b)
			if er != nil {
				return er
			}
			if n <= 0 {
				return io.ErrShortWrite
			}
			b = b[n:]
		}
		return nil
	}
	if err = write([]byte("z" + command + "\x00")); err != nil {
		return "", 0, err
	}
	if command == "INSTREAM" {
		var size [4]byte
		for len(data) > 0 {
			n := len(data)
			if n > 64<<10 {
				n = 64 << 10
			}
			binary.BigEndian.PutUint32(size[:], uint32(n))
			if err = write(size[:]); err != nil {
				return "", 0, err
			}
			if err = write(data[:n]); err != nil {
				return "", 0, err
			}
			data = data[n:]
		}
		binary.BigEndian.PutUint32(size[:], 0)
		if err = write(size[:]); err != nil {
			return "", 0, err
		}
	}
	r := bufio.NewReaderSize(c, 4096)
	b, err := r.ReadSlice(0)
	if err != nil || len(b) < 2 {
		return "", 0, errClamdProtocol
	}
	reply := string(b[:len(b)-1])
	if strings.ContainsAny(reply, "\r\n\x00") {
		return "", 0, errClamdProtocol
	}
	if _, err = r.ReadByte(); err != io.EOF {
		return "", 0, errClamdProtocol
	}
	if ctx.Err() != nil {
		return "", 0, ctx.Err()
	}
	return reply, pid, nil
}

func parseClamdVersion(reply string) (scannerEngineHealth, error) {
	p := strings.Split(reply, "/")
	if len(p) != 3 || !strings.HasPrefix(p[0], "ClamAV ") {
		return scannerEngineHealth{}, errClamdProtocol
	}
	v := strings.TrimPrefix(p[0], "ClamAV ")
	if !scannerToken(v) || !scannerToken(p[1]) {
		return scannerEngineHealth{}, errClamdProtocol
	}
	for _, ch := range p[1] {
		if ch < '0' || ch > '9' {
			return scannerEngineHealth{}, errClamdProtocol
		}
	}
	// Dedicated daemon must use UTC. VERSION has no explicit timezone.
	at, err := time.Parse(time.ANSIC, p[2])
	if err != nil {
		return scannerEngineHealth{}, errClamdProtocol
	}
	return scannerEngineHealth{Ready: true, Engine: "ClamAV", EngineVersion: v, SignatureVersion: p[1], SignaturesUpdatedAt: at.UTC()}, nil
}
func (e *clamdEngine) probe(ctx context.Context, expectedPID int32) (scannerEngineHealth, int32, error) {
	reply, pid, err := e.exchange(ctx, "PING", nil, expectedPID)
	if err != nil || reply != "PONG" {
		return scannerEngineHealth{}, 0, errClamdProtocol
	}
	reply, _, err = e.exchange(ctx, "VERSION", nil, pid)
	if err != nil {
		return scannerEngineHealth{}, 0, err
	}
	h, err := parseClamdVersion(reply)
	return h, pid, err
}
func (e *clamdEngine) Health(ctx context.Context) (scannerEngineHealth, error) {
	h, _, err := e.probe(ctx, 0)
	return h, err
}
func (e *clamdEngine) Scan(ctx context.Context, data []byte) (scannerEngineResult, error) {
	if len(data) == 0 || len(data) > scannerMaxBytes {
		return scannerEngineResult{}, errScannerRefused
	}
	h, pid, err := e.probe(ctx, 0)
	if err != nil {
		return scannerEngineResult{}, err
	}
	reply, _, err := e.exchange(ctx, "INSTREAM", data, pid)
	if err != nil {
		return scannerEngineResult{}, err
	}
	after, _, err := e.probe(ctx, pid)
	if err != nil || !sameScannerHealth(h, after) {
		return scannerEngineResult{}, errClamdProtocol
	}
	out := scannerEngineResult{Health: after}
	switch {
	case reply == "stream: OK":
		out.Verdict = scannerClean
		out.Complete = true
		out.BytesScanned = len(data)
	case strings.HasPrefix(reply, "stream: ") && strings.HasSuffix(reply, " FOUND"):
		name := strings.TrimSuffix(strings.TrimPrefix(reply, "stream: "), " FOUND")
		if name == "" || strings.HasPrefix(name, "Heuristics.Limits.Exceeded") || strings.HasPrefix(name, "Heuristics.Encrypted") {
			out.Verdict = scannerUnknown
			return out, nil
		}
		// FOUND is a detection, not proof of full coverage. Never disclose signature.
		out.Verdict = scannerInfected
		out.BytesScanned = len(data)
	case strings.HasSuffix(reply, " ERROR"):
		out.Verdict = scannerError
	default:
		out.Verdict = scannerUnknown
	}
	return out, nil
}
