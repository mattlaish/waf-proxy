package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestAwaitFinalSnapshotReturnsResult(t *testing.T) {
	ch := make(chan error, 1)
	ch <- nil
	if err := awaitFinalSnapshot(context.Background(), ch); err != nil {
		t.Fatalf("expected nil, got %v", err)
	}

	sentinel := errors.New("disk full")
	ch2 := make(chan error, 1)
	ch2 <- sentinel
	if err := awaitFinalSnapshot(context.Background(), ch2); !errors.Is(err, sentinel) {
		t.Fatalf("expected %v, got %v", sentinel, err)
	}
}

func TestAwaitFinalSnapshotTimesOutWhenBlocked(t *testing.T) {
	ch := make(chan error) // never sends, simulating stalled filesystem I/O
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	err := awaitFinalSnapshot(ctx, ch)
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	if !strings.Contains(err.Error(), "timed out waiting for final snapshot") {
		t.Fatalf("unexpected error text: %v", err)
	}
}

func TestAwaitFinalSnapshotNilChannel(t *testing.T) {
	if err := awaitFinalSnapshot(context.Background(), nil); err != nil {
		t.Fatalf("expected nil for nil channel, got %v", err)
	}
}
