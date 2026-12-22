package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const drillSessionCookie = "wafdrill_session"

// receiptHandler is the drill backend. It plays the protected application:
// it records a receipt for every request carrying a drill ID, issues an
// application session cookie when none is presented, and tells the client
// which WAF node forwarded the request (the TCP peer it saw).
func receiptHandler(label string, out *jsonlWriter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		session := ""
		if c, err := r.Cookie(drillSessionCookie); err == nil && len(c.Value) == 32 {
			session = c.Value
		} else {
			var b [16]byte
			if _, err := rand.Read(b[:]); err != nil {
				http.Error(w, "session unavailable", http.StatusServiceUnavailable)
				return
			}
			session = hex.EncodeToString(b[:])
			http.SetCookie(w, &http.Cookie{Name: drillSessionCookie, Value: session, Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode})
		}
		if validRequestID(id) {
			remote, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				remote = r.RemoteAddr
			}
			if err := out.write(Receipt{ID: id, At: time.Now().UTC(), Remote: remote, Host: r.Host, Method: r.Method, Path: r.URL.Path, Session: session, Backend: label}); err != nil {
				http.Error(w, "receipt unavailable", http.StatusInternalServerError)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]string{"id": id, "via": hostOnly(r.RemoteAddr), "backend": label, "session": session})
	})
}

func hostOnly(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

func runBackend(args []string) error {
	fs := flag.NewFlagSet("backend", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:18081", "address to listen on (plain HTTP behind the WAF)")
	out := fs.String("out", "", "receipt JSONL file to create (must not exist)")
	label := fs.String("label", "backend-a", "backend label recorded in receipts")
	limit := fs.Int("max-records", 5_000_000, "hard cap on receipts written")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("--out is required")
	}
	w, err := createJSONL(*out, *limit)
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: *listen, Handler: receiptHandler(*label, w), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	flushDone := make(chan struct{})
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				close(flushDone)
				return
			case <-t.C:
				_ = w.flush()
			}
		}
	}()
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	fmt.Fprintf(os.Stderr, "wafdrill backend %s listening on %s, receipts -> %s\n", *label, *listen, *out)
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			stop()
			<-flushDone
			_ = w.close()
			return err
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
	<-flushDone
	return w.close()
}
