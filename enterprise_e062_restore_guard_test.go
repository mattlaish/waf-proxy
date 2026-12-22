package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestE062R28RestoredDeliveryHolds(t *testing.T) {
	for _, location := range []string{".", "notification-outbox", "active-incidents"} {
		t.Run(location, func(t *testing.T) {
			root, _, _ := r22Fixture(t)
			op := filepath.Join(root, "notification-outbox")
			ip := filepath.Join(root, "active-incidents")
			// Pending tmp would normally be removed on open. HOLD must precede it.
			if e := os.WriteFile(filepath.Join(op, "state.tmp"), []byte("uncertain evidence"), 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.WriteFile(filepath.Join(root, location, restoreHoldName), []byte("malformed still holds"), 0600); e != nil {
				t.Fatal(e)
			}
			before := r21Bytes(t, root)
			if _, e := guardedRuntimeOutboxPath(filepath.Join(root, "config.json"), ""); !errors.Is(e, errRestoreHold) {
				t.Fatal(e)
			}
			if _, e := guardedRuntimeOutboxPath("/unused/config.json", op); !errors.Is(e, errRestoreHold) {
				t.Fatal(e)
			}
			if o, e := openNotificationOutbox(op); o != nil || !errors.Is(e, errRestoreHold) {
				t.Fatal(o, e)
			}
			if i, e := openIncidentStore(ip); i != nil || !errors.Is(e, errRestoreHold) {
				t.Fatal(i, e)
			}
			n := newPersistentNotifier(slog.New(slog.NewTextHandler(io.Discard, nil)), op)
			if n.outbox != nil || n.outboxDone != nil || n.outboxStop != nil {
				t.Fatal("held queue worker started")
			}
			n.startIncidentRecovery(ip)
			if n.incidentStore != nil || !n.incidentFenced {
				t.Fatal("held incident opened")
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			// A configured durable outbox that was held closed cannot confirm
			// a clean shutdown; it must say so rather than report success.
			if e := n.stopOutbox(ctx); e == nil || !strings.Contains(e.Error(), "persistent outbox unavailable") {
				t.Fatal(e)
			}
			n.closeIncidentRecovery()
			if !reflect.DeepEqual(before, r21Bytes(t, root)) {
				t.Fatal("held evidence changed")
			}
		})
	}
}

func TestE062R28MarkerTypesFailClosed(t *testing.T) {
	for _, kind := range []string{"file", "directory", "dangling", "non_directory_parent"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			out := filepath.Join(base, "notification-outbox")
			mark := filepath.Join(base, restoreHoldName)
			var e error
			switch kind {
			case "file":
				e = os.WriteFile(mark, nil, 0600)
			case "directory":
				e = os.Mkdir(mark, 0700)
			case "dangling":
				e = os.Symlink("missing", mark)
			case "non_directory_parent":
				e = os.WriteFile(out, nil, 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			if e = runtimeRestoreGuard(out); !errors.Is(e, errRestoreHold) {
				t.Fatal(e)
			}
		})
	}
}

func TestE062R28FreshAndLegacyNoHold(t *testing.T) {
	root := t.TempDir()
	out := filepath.Join(root, "custom-queue")
	if p, e := guardedRuntimeOutboxPath("/unused/config.json", out); e != nil || p != out {
		t.Fatal(p, e)
	}
	if _, e := os.Lstat(out); !os.IsNotExist(e) {
		t.Fatal("guard created state", e)
	}
	o, e := openNotificationOutbox(out)
	if e != nil {
		t.Fatal(e)
	}
	o.close()
	o, e = openNotificationOutbox(out)
	if e != nil {
		t.Fatal(e)
	}
	o.close()
	i, e := openIncidentStore(filepath.Join(root, "active-incidents"))
	if e != nil {
		t.Fatal(e)
	}
	i.lock.Close()
	if e := os.WriteFile(filepath.Join(out, restoreHoldName), nil, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := guardedRuntimeOutboxPath("/unused/config.json", out); !errors.Is(e, errRestoreHold) {
		t.Fatal(e)
	}
}

// Exercise the actual R27 receipt store and exact R21 audit correlation with
// one preparation, one local report, and one external signature.
func TestE062R28ThreeExactAuditReferences(t *testing.T) {
	root, h, a, p := r21Fixture(t, false)
	q, _ := r27Sign(t, p, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")
	got, e := h.recordExternalSignature(p.Bundle, q, p.Preparation.User, a, func() bool { return true })
	if e != nil || got.Local == nil || got.ExternalSignature == nil {
		t.Fatal(e)
	}
	r21Close(t, h, a)
	v, e := verifyEvidenceDirectory(root)
	if e != nil || v.ReceiptRecords != 1 || v.RegistryReferences != 3 || v.ExactReferences != 3 {
		t.Fatal(v, e)
	}
	if target := os.Getenv("WAF_R28_TRIPLE_DIR"); target != "" {
		for rel := range r21Bytes(t, root) {
			path := filepath.Join(target, rel)
			if e = os.MkdirAll(filepath.Dir(path), 0700); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(path, r9Read(t, filepath.Join(root, rel)), 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
}
