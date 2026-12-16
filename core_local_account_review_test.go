package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestR33AccountChangeRedactedExactTransition(t *testing.T) {
	u := UserConfig{AccountID: "acct_" + strings.Repeat("a", 32), Username: "named", Role: roleViewer, PasswordHash: "old-verifier-marker"}
	create := reviewAccountChange{Operation: "create", After: accountPublic(u)}
	if !create.matches(nil, []UserConfig{u}) {
		t.Fatal("exact create refused")
	}
	del := reviewAccountChange{Operation: "delete", Before: accountPublic(u)}
	if !del.matches([]UserConfig{u}, nil) {
		t.Fatal("exact delete refused")
	}
	next := u
	next.PasswordHash = "new-verifier-marker"
	change := reviewAccountChange{Operation: "password", Before: accountPublic(u), After: accountPublic(next)}
	if !change.matches([]UserConfig{u}, []UserConfig{next}) {
		t.Fatal("exact password change refused")
	}
	raw, e := json.Marshal(change)
	if e != nil || bytes.Contains(raw, []byte("verifier-marker")) {
		t.Fatal("verifier leaked")
	}
	next.Role = roleAdmin
	if change.matches([]UserConfig{u}, []UserConfig{next}) {
		t.Fatal("mixed role/password change accepted")
	}
}

func TestR33SOCStableLocalActorNeedsAuditLink(t *testing.T) {
	zero := uint64(0)
	op := socOperation{Change: socChange{OperationID: strings.Repeat("a", 32), Action: "enable", Expected: &zero, Reason: "operator_request"}, Actor: "local:acct_" + strings.Repeat("b", 32), At: time.Now().UTC(), Revision: 1}
	j := socJournal{Version: 1, Operations: []socOperation{op}}
	if _, e := projectSOC(j); e == nil {
		t.Fatal("unlinked local actor accepted")
	}
	j.Operations[0].AuditEventID = strings.Repeat("c", 32)
	if _, e := projectSOC(j); e != nil {
		t.Fatal("linked local actor rejected", e)
	}
}
