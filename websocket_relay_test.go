package main

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// Deferred regression: invoke the same io.Copy interface selection as the
// existing ReverseProxy. No real HTTP/101, backend or native qualification.
func TestWebSocketRelayReciprocalClose(t *testing.T) {
	for _, clientFirst := range []bool{true, false} {
		front, client := net.Pipe()
		back, server := net.Pipe()
		s := &wsSession{id: "fixture", relay: newWSRelay(), deadline: time.Now().Add(3 * time.Second)}
		if !s.attachBackend(back) || !s.attachFrontend(front) {
			t.Fatal("attach")
		}
		defer s.stop()
		defer client.Close()
		defer server.Close()
		for _, c := range []net.Conn{client, server, back} {
			_ = c.SetDeadline(s.deadline)
		}
		d := &wsDuplex{session: s, backend: back, in: wsParser{masked: true, session: s}, out: wsParser{session: s}}
		f := &wsBufferedConn{Conn: front, reader: bufio.NewReader(front)}
		finished := make(chan error, 2)
		go func() { _, err := io.Copy(d, f); finished <- err }()
		go func() { _, err := io.Copy(f, d); finished <- err }()
		transfer := func(from, to net.Conn, masked bool) {
			t.Helper()
			wire := e141Frame(8, true, masked, append([]byte{3, 232}, []byte("private")...))
			want := e141Frame(8, true, masked, []byte{3, 232})
			written := make(chan error, 1)
			go func() { _, err := from.Write(wire); written <- err }()
			got := make([]byte, len(want))
			if _, err := io.ReadFull(to, got); err != nil || !bytes.Equal(got, want) {
				t.Fatal("redacted close", err)
			}
			if err := <-written; err != nil {
				t.Fatal(err)
			}
		}
		if clientFirst {
			transfer(client, server, true)
		} else {
			transfer(server, client, false)
		}
		select {
		case <-finished:
			t.Fatal("relay exited before reciprocal close")
		default:
		}
		if clientFirst {
			transfer(server, client, false)
		} else {
			transfer(client, server, true)
		}
		for i := 0; i < 2; i++ {
			select {
			case err := <-finished:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("join timed out")
			}
		}
		s.relay.sealAndJoin()
		closing, both, joined := s.relay.snapshot()
		if !closing || !both || !joined || s.reason != wsEndPeerClose {
			t.Fatal("missing local completion evidence", s.reason)
		}
		if s.relay.begin(wsToBackend) {
			t.Fatal("late entry")
		}
	}
}

func TestWebSocketRelayCloseExpiryAndHardStop(t *testing.T) {
	for _, hard := range []bool{false, true} {
		s := &wsSession{relay: newWSRelay()}
		s.relay.observeClose(s)
		if hard {
			s.stopReason(wsEndDrain)
			s.relay.markForwarded(s, wsToBackend)
		} else {
			// Model a late successful local write without waiting five seconds.
			s.relay.mu.Lock()
			s.relay.closeDeadline = time.Now().Add(-time.Second)
			s.relay.mu.Unlock()
			s.relay.markForwarded(s, wsToBackend)
		}
		select {
		case <-s.relay.done:
		default:
			t.Fatal("not stopped")
		}
		_, both, joined := s.relay.snapshot()
		if both || joined {
			t.Fatal("fabricated completion")
		}
		if (hard && s.reason != wsEndDrain) || (!hard && s.reason != wsEndCloseTimeout) {
			t.Fatal(s.reason)
		}
		s.relay.sealAndJoin()
		if s.relay.begin(wsToClient) {
			t.Fatal("late start")
		}
	}
}

func TestWebSocketRelayRejectsNewDataDuringClose(t *testing.T) {
	s := &wsSession{id: "fixture", relay: newWSRelay()}
	defer s.stop()
	first := wsParser{masked: true, session: s}
	other := wsParser{session: s}
	var b bytes.Buffer
	if err := e141Feed(&first, e141Frame(8, true, true, []byte{3, 232}), &b); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	if err := e141Feed(&other, e141Frame(1, true, false, []byte("ok")), &b); err == nil || b.Len() != 0 {
		t.Fatal("new data emitted during close")
	}
}
