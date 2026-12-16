package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
)

func TestE062R33DeliveryReasonProjection(t *testing.T) {
	const secret = "r33_CANARY_path_token_abc"
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"plain", errors.New("Bearer " + secret), "delivery failed"},
		{"wrapped", fmt.Errorf("%s: %w", secret, errors.New(secret)), "delivery failed"},
		{"url", &url.Error{Op: "Post", URL: "https://example.test/" + secret, Err: errors.New("token=" + secret)}, "delivery failed"},
		{"typed nested", &url.Error{Op: secret, URL: secret, Err: &net.OpError{Op: secret, Net: "tcp", Err: syscall.ECONNREFUSED}}, "connection refused"},
		{"DNS", &net.DNSError{Err: secret, Name: secret, Server: secret}, "DNS resolution failed"},
		{"storage", &os.PathError{Op: secret, Path: secret, Err: syscall.ENOSPC}, "no space left on device"},
		{"timeout", fmt.Errorf("%s: %w", secret, context.DeadlineExceeded), "request timeout"},
		{"status", errors.New("webhook HTTP 503"), "webhook HTTP 503"},
		{"fake status", errors.New("webhook HTTP 503 " + secret), "delivery failed"},
		{"invalid status", errors.New("webhook HTTP 999"), "delivery failed"},
		{"control", errors.New("\n\x00" + secret), "delivery failed"},
		{"receipt", errSIEMReceipt, "SIEM receipt missing or invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var h deliveryHealth
			h.fail(h.current(), tc.err)
			got := h.snapshot(true, 0, 1, 0)["last_error"]
			if got != tc.want || strings.Contains(fmt.Sprint(got), secret) {
				t.Fatalf("unexpected projected reason: %q", got)
			}
			if v := deliveryStorageReason(tc.err); v != tc.want {
				t.Fatalf("storage reason: %q", v)
			}
			h.record(true)
			if h.snapshot(true, 0, 1, 0)["last_error"] != "" {
				t.Fatal("stale error")
			}
		})
	}
}

// Actual local network requests; HTTP is an explicitly opted-in synthetic
// transport here, not the SIEM HTTPS qualification. TLS failure is separate.
func TestE062R33WebhookFailureSurfaces(t *testing.T) {
	const secret = "r33_CANARY_webhook_token_abc"
	var forwarded atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { forwarded.Add(1); w.WriteHeader(200) }))
	defer target.Close()
	for _, status := range []int{302, 401, 429, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Secret", secret)
				w.Header().Set("Location", target.URL+"/"+secret)
				w.WriteHeader(status)
				_, _ = io.WriteString(w, secret)
			}))
			defer srv.Close()
			var logs bytes.Buffer
			n := newNotifierBase(slog.New(slog.NewTextHandler(&logs, nil)))
			c := defaultNotifyConfig()
			c.WebhookKind = "generic"
			c.WebhookAllowHTTP = true
			c.WebhookAllowPrivate = true
			c.WebhookURL = srv.URL + "/" + secret + "?token=" + secret
			n.configure(c)
			retry, err := n.sendWebhook(c.WebhookURL, c.WebhookKind, notification{EventID: strings.Repeat("a", 32), Title: "fixture"}, c)
			if err == nil || retry != (status == 429 || status >= 500) {
				t.Fatal("unexpected failure disposition")
			}
			b, _ := json.Marshal(n.delivery.snapshot(true, 0, 1, 0))
			all := string(b) + logs.String() + err.Error()
			if strings.Contains(all, secret) || !strings.Contains(string(b), fmt.Sprintf("webhook HTTP %d", status)) {
				t.Fatal("unsafe or incorrect diagnostics")
			}
		})
	}
	if forwarded.Load() != 0 {
		t.Fatal("redirect was followed")
	}
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("untrusted TLS request reached handler") }))
	defer tls.Close()
	var logs bytes.Buffer
	n := newNotifierBase(slog.New(slog.NewTextHandler(&logs, nil)))
	c := defaultNotifyConfig()
	c.WebhookKind = "generic"
	c.WebhookAllowPrivate = true
	c.WebhookURL = tls.URL + "/" + secret
	retry, err := n.sendWebhook(c.WebhookURL, c.WebhookKind, notification{EventID: strings.Repeat("a", 32), Title: "fixture"}, c)
	if err == nil || !retry {
		t.Fatal("untrusted TLS must fail")
	}
	b, _ := json.Marshal(n.delivery.snapshot(true, 0, 1, 0))
	if strings.Contains(string(b)+logs.String()+err.Error(), secret) {
		t.Fatal("TLS failure leaked token")
	}
}
