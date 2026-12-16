package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Authored only. No engine or backend execution in this delivery.
func TestE11UploadModeDrainAdmission(t *testing.T) {
	d := &uploadRequestDrain{}
	if !d.admit(func() bool { return true }) || !d.hold() {
		t.Fatal("initial admission")
	}
	if d.admit(func() bool { return true }) {
		t.Fatal("held site admitted request")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if d.wait(ctx) {
		t.Fatal("active request treated as drained")
	}
	d.leave()
	if !d.wait(context.Background()) {
		t.Fatal("drained site not observed")
	}
	d.release()
	if d.admit(func() bool { return false }) {
		t.Fatal("retired runtime admitted request")
	}
	w := httptest.NewRecorder()
	d.wrap(func() bool { return true }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, n := d.observe()
		if n != 1 {
			t.Error("handler not counted")
		}
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	held, n := d.observe()
	if held || n != 0 || w.Code != http.StatusNoContent {
		t.Fatal("handler return not observed")
	}
}
