package daemon

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestParentWatchStopsWhenParentChanges(t *testing.T) {
	var ppid atomic.Int64
	ppid.Store(4242)
	stopped := make(chan struct{})
	go parentWatch(context.Background(), 4242, 5*time.Millisecond, func() int { return int(ppid.Load()) }, func() { close(stopped) })
	select {
	case <-stopped:
		t.Fatal("stopped while the parent was alive")
	case <-time.After(50 * time.Millisecond):
	}
	ppid.Store(1) // the parent died: init has the process now
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("did not stop after the parent died")
	}
}

func TestParentWatchStopsAtOnceWhenParentIsAlreadyGone(t *testing.T) {
	stopped := make(chan struct{})
	parentWatch(context.Background(), 4242, time.Hour, func() int { return 1 }, func() { close(stopped) })
	select {
	case <-stopped:
	default:
		t.Fatal("did not stop")
	}
}

func TestParentWatchEndsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		parentWatch(ctx, 7, 5*time.Millisecond, func() int { return 7 }, func() { t.Error("stopped") })
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the watch outlived its context")
	}
}
