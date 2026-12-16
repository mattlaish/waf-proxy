package main

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// Deferred qualification fixture: no external connections.
func TestWebSocketExactOperatorTermination(t *testing.T) {
	epoch := strings.Repeat("1", 32)
	l := newWSLifecycle(epoch, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &wsSession{id: strings.Repeat("2", 32), startEvent: strings.Repeat("3", 32), cancel: cancel}
	other := &wsSession{id: strings.Repeat("4", 32)}
	if !l.register(s) || !l.register(other) {
		t.Fatal("register")
	}
	req := wsTerminateRequest{RuntimeEpoch: epoch, SessionID: s.id}
	if l.terminationTarget(req) != nil || s.stopIf(wsEndOperator, true) {
		t.Fatal("handshake admitted")
	}
	front, fp := net.Pipe()
	back, bp := net.Pipe()
	defer fp.Close()
	defer bp.Close()
	defer front.Close()
	defer back.Close()
	if !s.attachBackend(back) || !s.attachFrontend(front) {
		t.Fatal("attach")
	}
	if l.terminationTarget(wsTerminateRequest{RuntimeEpoch: strings.Repeat("5", 32), SessionID: s.id}) != nil || l.terminationTarget(req) != s {
		t.Fatal("selector")
	}
	if !s.stopIf(wsEndOperator, true) || s.stopIf(wsEndOperator, true) || ctx.Err() == nil || s.reason != wsEndOperator || other.stopped || l.terminationTarget(req) != nil {
		t.Fatal("one exact local stop")
	}
	for _, p := range []net.Conn{fp, bp} {
		_ = p.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := p.Read(make([]byte, 1)); err != io.EOF {
			t.Fatal("local socket closure", err)
		}
	}
	l.drain(wsEndDrain)
	if s.reason != wsEndOperator || l.register(&wsSession{}) {
		t.Fatal("drain/first reason")
	}
}
func TestWebSocketTerminationMutationBoundary(t *testing.T) {
	const route = "POST /api/security/websocket-governance/terminate"
	if !policyReviewMutationAllowed("POST", route) || policyReviewMutationAllowed("PUT", route) || policyReviewMutationAllowed("DELETE", route) || policyReviewMutationAllowed("POST", "POST /api/security/websocket-governance/terminate-all") {
		t.Fatal("mutation scope")
	}
}
