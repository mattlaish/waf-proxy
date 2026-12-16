package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func uploadFixture(t *testing.T, verdict func([]byte) scannerVerdict, max int) *uploadScanGate {
	t.Helper()
	h := scannerFixtureHealth()
	a, e := newScannerAdapter(scannerFixture{healthFn: func(context.Context) (scannerEngineHealth, error) { return h, nil }, scanFn: func(_ context.Context, b []byte) (scannerEngineResult, error) {
		v := verdict(b)
		n := len(b)
		b[0] ^= 1
		return scannerEngineResult{v, true, n, h}, nil
	}}, "fixture", max, time.Second, 24*time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	g, e := newUploadScanGate("site", a)
	if e != nil {
		t.Fatal(e)
	}
	return g
}
func uploadRequest(data []byte, typ string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "https://example.test/upload", bytes.NewReader(data))
	r.Header.Set("Content-Type", typ)
	return r
}
func uploadMultipart(t *testing.T, parts int, data []byte) ([]byte, string) {
	t.Helper()
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for i := 0; i < parts; i++ {
		p, e := w.CreateFormFile("file", "file.bin")
		if e != nil {
			t.Fatal(e)
		}
		if _, e = p.Write(data); e != nil {
			t.Fatal(e)
		}
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	return b.Bytes(), w.FormDataContentType()
}
func uploadZIP(t *testing.T, name string, data []byte, method uint16) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	p, e := w.CreateHeader(&zip.FileHeader{Name: name, Method: method})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.Write(data); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	return b.Bytes()
}
func TestE112ActualProxyExactBytes(t *testing.T) {
	data, typ := uploadMultipart(t, 2, []byte("original bytes"))
	var calls atomic.Int32
	var scanned atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, e := io.ReadAll(r.Body)
		if e != nil || !bytes.Equal(b, data) || r.Header.Get("Content-Type") != typ || r.ContentLength != int64(len(data)) || scanned.Load() != 3 {
			t.Error("backend received wrong or premature body")
		}
		w.WriteHeader(204)
	}))
	defer backend.Close()
	u, e := url.Parse(backend.URL)
	if e != nil {
		t.Fatal(e)
	}
	g := uploadFixture(t, func([]byte) scannerVerdict { scanned.Add(1); return scannerClean }, scannerMaxBytes)
	proxy := httputil.NewSingleHostReverseProxy(u)
	h := g.capture(g.forward(proxy))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, uploadRequest(data, typ))
	if w.Code != 204 || calls.Load() != 1 {
		t.Fatalf("code %d calls %d", w.Code, calls.Load())
	}
}
func TestE112NoForwardOnNonCleanOrMalformed(t *testing.T) {
	for _, v := range []scannerVerdict{scannerInfected, scannerUnknown, scannerError} {
		t.Run(string(v), func(t *testing.T) {
			g := uploadFixture(t, func([]byte) scannerVerdict { return v }, scannerMaxBytes)
			h := g.capture(g.forward(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("forwarded non-clean") })))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, uploadRequest([]byte("file"), "application/octet-stream"))
			if w.Code < 400 || len(g.slot) != 0 {
				t.Fatal("refusal or cleanup missing")
			}
		})
	}
	g := uploadFixture(t, func([]byte) scannerVerdict { return scannerClean }, scannerMaxBytes)
	h := g.capture(g.forward(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("forwarded malformed") })))
	for _, r := range []*http.Request{uploadRequest([]byte("file"), "text/plain"), uploadRequest([]byte("file"), "multipart/form-data; boundary=x"), uploadRequest(nil, "application/octet-stream")} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code < 400 {
			t.Fatal("malformed accepted")
		}
	}
}
func TestE112ReceiptMutationAndMissing(t *testing.T) {
	g := uploadFixture(t, func([]byte) scannerVerdict { return scannerClean }, scannerMaxBytes)
	end := g.forward(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("forwarded without exact receipt") }))
	for _, mutate := range []func(*http.Request){func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("xxxx")) }, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, func(r *http.Request) { r.URL.Path = "/other" }, func(r *http.Request) { r.ContentLength++ }, func(r *http.Request) { r.Trailer = http.Header{"X-Test": []string{"x"}} }} {
		h := g.capture(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { mutate(r); end.ServeHTTP(w, r) }))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, uploadRequest([]byte("file"), "application/octet-stream"))
		if w.Code < 400 {
			t.Fatal("mutation accepted")
		}
	}
	w := httptest.NewRecorder()
	end.ServeHTTP(w, uploadRequest([]byte("file"), "application/octet-stream"))
	if w.Code < 400 {
		t.Fatal("missing receipt accepted")
	}
}
func TestE112MultipartLimitsAndPartVerdict(t *testing.T) {
	g := uploadFixture(t, func(b []byte) scannerVerdict {
		if string(b) == "part" {
			return scannerInfected
		}
		return scannerClean
	}, scannerMaxBytes)
	data, typ := uploadMultipart(t, 1, []byte("part"))
	if g.inspect(context.Background(), typ, data) != scannerInfected {
		t.Fatal("decoded part not inspected")
	}
	g = uploadFixture(t, func([]byte) scannerVerdict { return scannerClean }, scannerMaxBytes)
	data, typ = uploadMultipart(t, uploadMaxParts+1, []byte("a"))
	if g.inspect(context.Background(), typ, data) != scannerUnknown {
		t.Fatal("part count")
	}
	data, typ = uploadMultipart(t, 1, []byte("a"))
	if g.inspect(context.Background(), typ, data) != scannerClean {
		t.Fatal("canonical fixture refused")
	}
	data = append(data, []byte("epilogue")...)
	if g.inspect(context.Background(), typ, data) != scannerUnknown {
		t.Fatal("epilogue accepted")
	}
}
func TestE112ZIPDepthRatioEncryptionAndOverlay(t *testing.T) {
	g := uploadFixture(t, func(b []byte) scannerVerdict {
		if string(b) == "infected" {
			return scannerInfected
		}
		return scannerClean
	}, scannerMaxBytes)
	safe := uploadZIP(t, "a.bin", []byte("safe"), zip.Store)
	bad := uploadZIP(t, "a.bin", []byte("infected"), zip.Store)
	if g.inspect(context.Background(), "application/octet-stream", safe) != scannerClean || g.inspect(context.Background(), "application/octet-stream", bad) != scannerInfected {
		t.Fatal("ZIP member verdict")
	}
	encrypted := append([]byte(nil), safe...)
	binary.LittleEndian.PutUint16(encrypted[6:], binary.LittleEndian.Uint16(encrypted[6:])|1)
	central := int(binary.LittleEndian.Uint32(encrypted[len(encrypted)-6:]))
	binary.LittleEndian.PutUint16(encrypted[central+8:], binary.LittleEndian.Uint16(encrypted[central+8:])|1)
	nested := safe
	for i := 0; i < uploadMaxDepth; i++ {
		nested = uploadZIP(t, "nested.zip", nested, zip.Store)
	}
	for _, b := range [][]byte{encrypted, nested, uploadZIP(t, "large.bin", bytes.Repeat([]byte("a"), 4096), zip.Deflate), append(append([]byte(nil), safe...), 1), []byte("7z\xbc\xaf\x27\x1c")} {
		if g.inspect(context.Background(), "application/octet-stream", b) != scannerUnknown {
			t.Fatal("unsafe archive accepted")
		}
	}
}
func TestE112AdmissionBusySizeCancellationAndReuse(t *testing.T) {
	g := uploadFixture(t, func([]byte) scannerVerdict { return scannerClean }, 16)
	var calls int
	forward := g.forward(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(204) }))
	h := g.capture(forward)
	g.slot <- struct{}{}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, uploadRequest([]byte("a"), "application/octet-stream"))
	<-g.slot
	if w.Code != 503 {
		t.Fatal("busy admitted")
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, uploadRequest(make([]byte, 17), "application/octet-stream"))
	if w.Code != 413 || len(g.slot) != 0 {
		t.Fatal("size/cleanup")
	}
	r := uploadRequest([]byte("a"), "application/octet-stream")
	ctx, cancel := context.WithCancel(r.Context())
	cancel()
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r.WithContext(ctx))
	if w.Code < 400 || calls != 0 {
		t.Fatal("canceled admitted")
	}
	twice := g.capture(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forward.ServeHTTP(w, r)
		second := httptest.NewRecorder()
		forward.ServeHTTP(second, r)
		if second.Code < 400 {
			t.Error("receipt reused")
		}
	}))
	w = httptest.NewRecorder()
	twice.ServeHTTP(w, uploadRequest([]byte("a"), "application/octet-stream"))
	if calls != 1 || len(g.slot) != 0 {
		t.Fatal("unexpected calls or slot")
	}
}

func TestE112ZIPCountAndExpandedBudget(t *testing.T) {
	g := uploadFixture(t, func([]byte) scannerVerdict { return scannerClean }, scannerMaxBytes)
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for i := 0; i < uploadMaxEntries+1; i++ {
		p, e := w.CreateHeader(&zip.FileHeader{Name: fmt.Sprintf("f%d.bin", i), Method: zip.Store})
		if e != nil {
			t.Fatal(e)
		}
		if _, e = p.Write([]byte("a")); e != nil {
			t.Fatal(e)
		}
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	if g.inspect(context.Background(), "application/octet-stream", b.Bytes()) != scannerUnknown {
		t.Fatal("archive count admitted")
	}
	safe := uploadZIP(t, "a.bin", []byte("safe"), zip.Store)
	budget := &uploadBudget{expanded: uploadExpandedLimit - 3}
	if g.inspectFile(context.Background(), safe, "a.zip", "", 0, budget) != scannerUnknown {
		t.Fatal("expanded budget admitted")
	}
	damaged := append([]byte(nil), safe...)
	damaged[30+len("a.bin")] ^= 1
	if g.inspect(context.Background(), "application/octet-stream", damaged) != scannerUnknown {
		t.Fatal("CRC mismatch admitted")
	}
}
