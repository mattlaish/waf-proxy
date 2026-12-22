package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const maxEventBytes = 64 << 10

// eventHandler receives WAF webhook deliveries. It records only the drill
// request IDs found in the payload plus its size: payload bodies are not
// stored, so the receiver never retains attack strings or client data.
func eventHandler(run string, out *jsonlWriter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxEventBytes+1))
		if err != nil || len(body) > maxEventBytes {
			http.Error(w, "event too large", http.StatusRequestEntityTooLarge)
			return
		}
		if err := out.write(EventRecord{At: time.Now().UTC(), Transport: "webhook", Source: hostOnly(r.RemoteAddr), IDs: drillIDsIn(run, body), Bytes: len(body)}); err != nil {
			http.Error(w, "record unavailable", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

func serveSyslogUDP(ctx context.Context, conn net.PacketConn, run string, out *jsonlWriter) {
	buf := make([]byte, maxEventBytes)
	for ctx.Err() == nil {
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			continue
		}
		_ = out.write(EventRecord{At: time.Now().UTC(), Transport: "syslog-udp", Source: hostOnly(addr.String()), IDs: drillIDsIn(run, buf[:n]), Bytes: n})
	}
}

func serveSyslogTCP(ctx context.Context, ln net.Listener, run string, out *jsonlWriter) {
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			s := bufio.NewScanner(c)
			s.Buffer(make([]byte, 4096), maxEventBytes)
			for s.Scan() {
				line := s.Bytes()
				_ = out.write(EventRecord{At: time.Now().UTC(), Transport: "syslog-tcp", Source: hostOnly(c.RemoteAddr().String()), IDs: drillIDsIn(run, line), Bytes: len(line)})
			}
		}(c)
	}
}

func runEvents(args []string) error {
	fs := flag.NewFlagSet("events", flag.ContinueOnError)
	run := fs.String("run", "", "8-hex run id used by the traffic generator")
	webhook := fs.String("webhook", "", "address for the webhook receiver, e.g. 127.0.0.1:18090 (empty = off)")
	udp := fs.String("syslog-udp", "", "address for a syslog UDP receiver (empty = off)")
	tcp := fs.String("syslog-tcp", "", "address for a syslog TCP receiver (empty = off)")
	out := fs.String("out", "", "event JSONL file to create (must not exist)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !validRunID(*run) || *out == "" {
		return errors.New("--run (8 lowercase hex) and --out are required")
	}
	if *webhook == "" && *udp == "" && *tcp == "" {
		return errors.New("enable at least one of --webhook, --syslog-udp, --syslog-tcp")
	}
	w, err := createJSONL(*out, 5_000_000)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var srv *http.Server
	if *webhook != "" {
		srv = &http.Server{Addr: *webhook, Handler: eventHandler(*run, w), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second}
		go func() {
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				fmt.Fprintln(os.Stderr, "wafdrill events webhook:", err)
				stop()
			}
		}()
	}
	if *udp != "" {
		pc, err := net.ListenPacket("udp", *udp)
		if err != nil {
			_ = w.close()
			return err
		}
		defer pc.Close()
		go serveSyslogUDP(ctx, pc, *run, w)
	}
	if *tcp != "" {
		ln, err := net.Listen("tcp", *tcp)
		if err != nil {
			_ = w.close()
			return err
		}
		go serveSyslogTCP(ctx, ln, *run, w)
	}
	fmt.Fprintf(os.Stderr, "wafdrill events for run %s -> %s\n", *run, *out)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-t.C:
			_ = w.flush()
		}
	}
	if srv != nil {
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = srv.Shutdown(sctx)
		cancel()
	}
	return w.close()
}
