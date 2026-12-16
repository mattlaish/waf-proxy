package tlsfront

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Explicitly opt in on a disposable host with nginx. Real process, TLS and
// Unix backend; only the ceiling is reduced to two and scratch paths relocated.
// No installed nginx service/config or production certificate is used.
func TestNginxResourceAdmission(t *testing.T) {
	if os.Getenv("WAF_TEST_REAL_NGINX") != "1" {
		t.Skip("set WAF_TEST_REAL_NGINX=1 on isolated qualification host")
	}
	nginx, err := exec.LookPath("nginx")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "waf-nginx-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	t.Setenv("WAF_TLS_FRONTEND_SOCKET_DIR", dir)
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	cert := fixture.TLS.Certificates[0]
	fixture.Close()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		t.Fatal(err)
	}
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := reservation.Addr().String()
	reservation.Close()
	backend, err := net.Listen("unix", InternalSocketPath(addr))
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	var receipts atomic.Int64
	app := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receipts.Add(1)
		if r.URL.Path == "/hold" {
			entered <- struct{}{}
			<-release
		}
		fmt.Fprint(w, "ok")
	})}
	go app.Serve(backend)
	defer app.Close()
	live := LiveConfig{TLSAcceleration: AccelerationConfig{Mode: ModeFrontend, WorkerProcesses: 1, WorkerConnections: 64, HTTP2: boolPtr(false)}, Sites: []Site{{Name: "fixture", Listen: addr, Hostnames: []string{"*"}, TLSCert: certPath, TLSKey: keyPath}}, ReadTimeoutSec: 1, IdleTimeoutSec: 1, BackendTimeoutSec: 3}
	raw, err := RenderNginx(live, Resolved{}, dir)
	if err != nil {
		t.Fatal(err)
	}
	original := fmt.Sprintf("limit_conn waf_frontend_requests %d;", FrontendRequestLimit)
	if bytes.Count(raw, []byte(original)) != 1 {
		t.Fatal("missing exact production ceiling")
	}
	config := strings.Replace(string(raw), original, "limit_conn waf_frontend_requests 2;", 1)
	// All fixture-owned temp/lock paths are private; packaged defaults untouched.
	tempDirs := ""
	for _, name := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		p := filepath.Join(dir, name)
		tempDirs += fmt.Sprintf("  %s_temp_path %s;\n", name, p)
	}
	config = strings.Replace(config, "http {\n", "http {\n"+tempDirs, 1)
	config = "lock_file " + filepath.Join(dir, "nginx.lock") + ";\n" + config
	path := filepath.Join(dir, "nginx.conf")
	if err = os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-p", dir + "/", "-c", path, "-g", "daemon off; master_process off;"}
	check := exec.Command(nginx, append(append([]string{}, args...), "-t")...)
	if out, e := check.CombinedOutput(); e != nil {
		t.Fatalf("nginx -t: %v %s", e, out)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, nginx, args...)
	logFile, e := os.Create(filepath.Join(dir, "nginx.log"))
	if e != nil {
		t.Fatal(e)
	}
	defer logFile.Close()
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() {
		cancel()
		cmd.Wait()
		if t.Failed() {
			b, _ := os.ReadFile(logFile.Name())
			t.Log(string(b))
		}
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, e := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if e == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("nginx did not bind")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Silent pre-ClientHello sockets are timed out by nginx's own header deadline.
	silent, e := net.DialTimeout("tcp", addr, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	silent.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, e = silent.Read(make([]byte, 1))
	silent.Close()
	if e == nil {
		t.Fatal("silent handshake not closed")
	}
	if ne, ok := e.(net.Error); ok && ne.Timeout() {
		t.Fatal("client deadline reached instead of nginx closure")
	}
	roots := x509.NewCertPool()
	parsed, e := x509.ParseCertificate(cert.Certificate[0])
	if e != nil {
		t.Fatal(e)
	}
	roots.AddCert(parsed)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 6 * time.Second}
	request := func(path string) (int, error) {
		resp, e := client.Get("https://" + addr + path)
		if e != nil {
			return 0, e
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, nil
	}
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			code, e := request("/hold")
			if e == nil && code != 200 {
				e = fmt.Errorf("held request returned %d", code)
			}
			done <- e
		}()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("backend not entered")
		}
	}
	code, e := request("/reject")
	if e != nil || code != 503 || receipts.Load() != 2 {
		t.Fatalf("saturated status=%d receipts=%d err=%v", code, receipts.Load(), e)
	}
	unblock()
	for i := 0; i < 2; i++ {
		select {
		case e := <-done:
			if e != nil {
				t.Fatal(e)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("held request did not finish")
		}
	}
	code, e = request("/recovery")
	if e != nil || code != 200 || receipts.Load() != 3 {
		t.Fatalf("recovery status=%d receipts=%d err=%v", code, receipts.Load(), e)
	}
	t.Log("real nginx TLS: pre-ClientHello deadline closed; 2 held requests reached Unix backend; 503 refused without receipt; recovery 200; test-only ceiling=2; production renderer=512")
}
