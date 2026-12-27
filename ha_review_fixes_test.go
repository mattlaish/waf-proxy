package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSleepHAPeerRetryStopsOnDraining(t *testing.T) {
	s := &server{}
	a := &adminServer{srv: s}
	go func() {
		time.Sleep(30 * time.Millisecond)
		s.draining.Store(true)
	}()
	start := time.Now()
	ok := a.sleepHAPeerRetry(5 * time.Second)
	elapsed := time.Since(start)
	if ok {
		t.Fatal("expected sleepHAPeerRetry to return false when draining")
	}
	if elapsed > time.Second {
		t.Fatalf("expected prompt exit on draining, took %v", elapsed)
	}
}

func TestHAEffectivePrimaryDualClaimTieBreak(t *testing.T) {
	// Split brain where both claimed epoch 5: higher node ID wins deterministically on both nodes.
	stA := haEpochState{Version: 1, NodeID: "node-a", Own: 5, PeerSeen: 5}
	stB := haEpochState{Version: 1, NodeID: "node-b", Own: 5, PeerSeen: 5}
	if haEffectivePrimary(stA, "node-a", "node-b") {
		t.Fatal("node-a should step down on equal epoch tie")
	}
	if !haEffectivePrimary(stB, "node-b", "node-a") {
		t.Fatal("node-b should hold primary on equal epoch tie")
	}
}

func TestHAPeerGetStoreEnvelopeHeadroomAndLimit(t *testing.T) {
	digest := strings.Repeat("a", 64)
	validReply := haStoreIntentReply{
		Name:   "identity",
		SHA256: digest,
		Intent: json.RawMessage(`{"ok":true}`),
	}
	validBody, err := json.Marshal(validReply)
	if err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("name") {
		case "identity":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(validBody)
		case "oversized":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("x", haStoreIntentMax+4096+16)))
		}
	}))
	defer ts.Close()

	cfg := HAConfig{PeerURL: ts.URL, PeerToken: "tok"}
	got, err := haPeerGetStore(context.Background(), ts.Client(), cfg, "identity", nil)
	if err != nil || got.Name != "identity" || got.SHA256 != digest {
		t.Fatalf("expected valid reply, got %+v err=%v", got, err)
	}
	if _, err := haPeerGetStore(context.Background(), ts.Client(), cfg, "oversized", nil); err == nil {
		t.Fatal("expected oversized response to be rejected")
	}
}

func TestHALocalEpochMissingReturnsZero(t *testing.T) {
	dir := t.TempDir()
	cfgPath := dir + "/config.json"
	if err := os.WriteFile(cfgPath, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	s := &server{configPath: cfgPath}
	if got := s.haLocalEpoch(); got != 0 {
		t.Fatalf("expected epoch 0 with nil runtime, got %d", got)
	}
}
