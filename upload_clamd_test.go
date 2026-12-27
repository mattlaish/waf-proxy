//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func startMockClamd(t *testing.T, replyFor func(cmd string, payload []byte) string, versionFor func(call int) string) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "clamd.ctl")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	var mu sync.Mutex
	verCalls := 0
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		_ = ln.Close()
	})

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReaderSize(c, 4096)
				rawCmd, err := r.ReadSlice(0)
				if err != nil || len(rawCmd) < 2 || rawCmd[0] != 'z' {
					return
				}
				cmd := string(rawCmd[1 : len(rawCmd)-1])
				var payload bytes.Buffer
				if cmd == "INSTREAM" {
					var sizeBuf [4]byte
					for {
						if _, err := io.ReadFull(r, sizeBuf[:]); err != nil {
							return
						}
						n := binary.BigEndian.Uint32(sizeBuf[:])
						if n == 0 {
							break
						}
						if _, err := io.CopyN(&payload, r, int64(n)); err != nil {
							return
						}
					}
				}
				var reply string
				switch cmd {
				case "PING":
					reply = "PONG"
				case "VERSION":
					mu.Lock()
					verCalls++
					n := verCalls
					mu.Unlock()
					reply = versionFor(n)
				case "INSTREAM":
					reply = replyFor(cmd, payload.Bytes())
				default:
					reply = "UNKNOWN COMMAND"
				}
				_, _ = c.Write([]byte(reply + "\x00"))
			}(conn)
		}
	}()
	return sock
}

func TestParseClamdVersion(t *testing.T) {
	h, err := parseClamdVersion("ClamAV 1.4.2/27500/Wed Dec 25 12:00:00 2026")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !h.Ready || h.Engine != "ClamAV" || h.EngineVersion != "1.4.2" || h.SignatureVersion != "27500" {
		t.Fatalf("unexpected health: %+v", h)
	}
	for _, bad := range []string{
		"",
		"OtherAV 1.0/1/Wed Dec 25 12:00:00 2026",
		"ClamAV 1.4.2/abc/Wed Dec 25 12:00:00 2026",
		"ClamAV 1.4.2/27500/not-a-date",
		"ClamAV 1.4.2/27500",
	} {
		if _, err := parseClamdVersion(bad); err == nil {
			t.Fatalf("expected error for malformed version %q", bad)
		}
	}
}

func TestClamdEngineMockProtocol(t *testing.T) {
	const stableVer = "ClamAV 1.4.2/27500/Wed Dec 25 12:00:00 2026"
	uid := uint32(os.Getuid())

	t.Run("clean_infected_unknown_error", func(t *testing.T) {
		sock := startMockClamd(t, func(_ string, payload []byte) string {
			switch string(payload) {
			case "clean-bytes":
				return "stream: OK"
			case "eicar-bytes":
				return "stream: Eicar-Test-Signature FOUND"
			case "encrypted-bytes":
				return "stream: Heuristics.Encrypted.Zip FOUND"
			case "error-bytes":
				return "stream: size limit exceeded ERROR"
			default:
				return "stream: WEIRD_STATUS"
			}
		}, func(int) string { return stableVer })

		eng := &clamdEngine{socket: sock, uid: uid}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		h, err := eng.Health(ctx)
		if err != nil || !h.Ready || h.SignatureVersion != "27500" {
			t.Fatalf("Health failed: h=%+v err=%v", h, err)
		}

		cases := []struct {
			body     string
			verdict  scannerVerdict
			complete bool
			bytes    int
		}{
			{"clean-bytes", scannerClean, true, len("clean-bytes")},
			{"eicar-bytes", scannerInfected, false, len("eicar-bytes")},
			{"encrypted-bytes", scannerUnknown, false, 0},
			{"error-bytes", scannerError, false, 0},
			{"weird-bytes", scannerUnknown, false, 0},
		}
		for _, tc := range cases {
			res, err := eng.Scan(ctx, []byte(tc.body))
			if err != nil {
				t.Fatalf("Scan(%q) unexpected err: %v", tc.body, err)
			}
			if res.Verdict != tc.verdict || res.Complete != tc.complete || res.BytesScanned != tc.bytes {
				t.Fatalf("Scan(%q) got %+v, want verdict=%v complete=%v bytes=%d", tc.body, res, tc.verdict, tc.complete, tc.bytes)
			}
		}

		if _, err := eng.Scan(ctx, nil); err != errScannerRefused {
			t.Fatalf("empty Scan got err=%v, want errScannerRefused", err)
		}
		if _, err := eng.Scan(ctx, make([]byte, scannerMaxBytes+1)); err != errScannerRefused {
			t.Fatalf("oversized Scan got err=%v, want errScannerRefused", err)
		}
	})

	t.Run("mid_scan_signature_drift_refused", func(t *testing.T) {
		sock := startMockClamd(t, func(string, []byte) string {
			return "stream: OK"
		}, func(call int) string {
			if call == 1 {
				return stableVer
			}
			return "ClamAV 1.4.2/27501/Wed Dec 25 12:05:00 2026"
		})
		eng := &clamdEngine{socket: sock, uid: uid}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := eng.Scan(ctx, []byte("hello")); err != errClamdProtocol {
			t.Fatalf("expected errClamdProtocol on signature drift, got %v", err)
		}
	})

	t.Run("wrong_uid_refused", func(t *testing.T) {
		sock := startMockClamd(t, func(string, []byte) string { return "stream: OK" }, func(int) string { return stableVer })
		eng := &clamdEngine{socket: sock, uid: uid + 1}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := eng.Health(ctx); err != errClamdProtocol {
			t.Fatalf("expected errClamdProtocol on UID mismatch, got %v", err)
		}
	})
}
