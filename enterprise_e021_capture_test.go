package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

type e021BrokenBody struct {
	sent   bool
	closed bool
}

func (b *e021BrokenBody) Read(p []byte) (int, error) {
	if b.sent {
		return 0, io.EOF
	}
	b.sent = true
	return copy(p, `{"query":"{viewer{id}}"}`), errors.New("synthetic interrupted read")
}
func (b *e021BrokenBody) Close() error { b.closed = true; return nil }

type e021TrackedBody struct {
	io.Reader
	closed bool
}

func (b *e021TrackedBody) Close() error { b.closed = true; return nil }

func TestEnterpriseE021CaptureReadFailure(t *testing.T) {
	body := &e021BrokenBody{}
	req := httptest.NewRequest("POST", "http://example.test/graphql", nil)
	req.Body = body
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	called := false
	requestBodyPrefixWrap(false, false, true, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(rr, req)
	if called || rr.Code != 400 {
		t.Fatalf("interrupted capture forwarded=%v status=%d", called, rr.Code)
	}
}
func TestEnterpriseE021CaptureReplayClose(t *testing.T) {
	for _, n := range []int{passiveBodyLimit - 1, passiveBodyLimit, passiveBodyLimit + 1, passiveBodyLimit + 10} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			original := strings.Repeat("z", n)
			body := &e021TrackedBody{Reader: strings.NewReader(original)}
			req := httptest.NewRequest("POST", "http://example.test/graphql", nil)
			req.Body = body
			req.Header.Set("Content-Type", "application/json")
			requestBodyPrefixWrap(false, false, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got, err := io.ReadAll(r.Body)
				if err != nil || string(got) != original {
					t.Fatal("replay did not preserve bytes")
				}
				if requestBodyTruncatedFromRequest(r) != (n > passiveBodyLimit) || len(requestBodyPrefixFromRequest(r)) != min(n, passiveBodyLimit) {
					t.Fatal("incorrect capture bounds")
				}
				if err := r.Body.Close(); err != nil {
					t.Fatal(err)
				}
				w.WriteHeader(204)
			})).ServeHTTP(httptest.NewRecorder(), req)
			if !body.closed {
				t.Fatal("original body close was lost")
			}
		})
	}
}

// The adapter rejects undecodable envelopes solely for this component test.
// It is deliberately not described as an execution of the WAF policy chain.
func TestEnterpriseE021CaptureEnvelopeLoopback(t *testing.T) {
	receipts := make(chan string, 16)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read failed", 400)
			return
		}
		receipts <- string(body)
		w.WriteHeader(204)
	}))
	defer backend.Close()
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	frontend := httptest.NewServer(requestBodyPrefixWrap(false, false, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		env, recognized, err := decodeGraphQLEnvelope(r)
		if err != nil || !recognized || env.Query == "" {
			http.Error(w, "fixture rejects envelope", 422)
			return
		}
		proxy.ServeHTTP(w, r)
	})))
	defer frontend.Close()
	cases := []struct {
		name, method, path, ct, body string
		status                       int
	}{
		{"json", "POST", "/graphql", "application/json", `{"query":"{viewer{id}}","variables":{"A":1,"a":2}}`, 204},
		{"raw", "POST", "/graphql", "application/graphql", "{ viewer { id } }", 204},
		{"get", "GET", "/graphql?query=%7Bviewer%7Bid%7D%7D", "", "", 204},
		{"duplicate-get", "GET", "/graphql?query=%7Ba%7D&query=%7Bb%7D", "", "", 422},
		{"duplicate-json", "POST", "/graphql", "application/json", `{"query":"{a}","query":"{b}"}`, 422},
		{"trailing-json", "POST", "/graphql", "application/json", `{"query":"{a}"}{}`, 422},
		{"nested-duplicate", "POST", "/graphql", "application/json", `{"query":"{a}","variables":{"x":1,"x":2}}`, 422},
		{"bad-get-escape", "GET", "/graphql?query=%zz", "", "", 422},
		{"unrecognized-media", "POST", "/graphql", "text/plain", "{a}", 422},
		{"truncated-envelope", "POST", "/graphql", "application/json", `{"query":"{a}","variables":{"x":"` + strings.Repeat("a", passiveBodyLimit) + `"}}`, 422},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, frontend.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", tc.ct)
			resp, err := frontend.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			// Drain any receipt even when status is wrong so a failing parent
			// negative-control case cannot contaminate the next case.
			select {
			case body := <-receipts:
				if tc.status != 204 || body != tc.body {
					t.Fatal("unexpected upstream receipt")
				}
			default:
				if tc.status == 204 {
					t.Fatal("missing upstream receipt")
				}
			}
			if resp.StatusCode != tc.status {
				t.Fatalf("status=%d want=%d", resp.StatusCode, tc.status)
			}
		})
	}
}
