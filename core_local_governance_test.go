package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestR33LocalGovernanceRetainsMixedActorChain(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	now := time.Now().UTC()
	old := r11State(t, h, now)
	c := r11Input(old, "set_policy")
	c.Days = 8
	actor := localReviewActor("acct_" + strings.Repeat("a", 32))
	v, e := h.changeRetention(context.Background(), c, actor, now, func() bool { return true })
	if e != nil || len(v.Revisions) != 1 || v.Revisions[0].Actor != actor {
		t.Fatal("local stable revision not committed", e)
	}
	c = r11Input(v, "set_policy")
	c.Days = 9
	if _, e = h.changeRetention(context.Background(), c, "ordinary-name", now, func() bool { return true }); e == nil {
		t.Fatal("username became durable actor")
	}
	v = r11Change(t, h, c, now)
	r6Stop(t, h)
	if e = verifyPackageGovernanceDir(dir); e != nil {
		t.Fatal("committed governance checker refused", e)
	}
	h = r6Open(t, dir)
	got := r11State(t, h, now)
	if got.Head != v.Head || len(got.Revisions) != 2 || got.Revisions[0].Actor != actor || got.Revisions[1].Actor != e052User("d") {
		t.Fatal("mixed history changed")
	}
}
func TestR33LocalPreservationReportRetainsExactActor(t *testing.T) {
	h, a, p, _ := r17Fixture(t)
	q := receiptRequest{Bundle: p.Bundle, PreparationID: p.Preparation.EventID}
	actor := localReviewActor("acct_" + strings.Repeat("b", 32))
	got, e := h.reportReceipt(q, actor, a, func() bool { return true })
	if e != nil || got.Local == nil || got.Local.User != actor || !got.valid() {
		t.Fatal("stable report not committed", e)
	}
	again, e := h.reportReceipt(q, actor, a, func() bool { return true })
	if e != nil || again.Local == nil || *again.Local != *got.Local {
		t.Fatal("exact retry changed receipt", e)
	}
	if _, e = h.reportReceipt(q, localReviewActor("acct_"+strings.Repeat("c", 32)), a, func() bool { return true }); e == nil {
		t.Fatal("different stable actor reused report")
	}
}
