package storage

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestWatchUntilAvailableFiresOnceWhenDatabaseReturns(t *testing.T) {
	var calls, up atomic.Int32
	probe := func(context.Context) error {
		if calls.Add(1) < 3 {
			return errors.New("connection refused")
		}
		return nil
	}
	done := make(chan struct{})
	go func() {
		WatchUntilAvailable(context.Background(), 5*time.Millisecond, probe, func() { up.Add(1) })
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not finish")
	}
	if up.Load() != 1 || calls.Load() != 3 {
		t.Fatalf("onUp=%d probes=%d, want 1 and 3", up.Load(), calls.Load())
	}
}

func TestWatchUntilAvailableStopsOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var up atomic.Int32
	done := make(chan struct{})
	go func() {
		WatchUntilAvailable(ctx, 5*time.Millisecond, func(context.Context) error { return errors.New("down") }, func() { up.Add(1) })
		close(done)
	}()
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("watcher ignored cancellation")
	}
	if up.Load() != 0 {
		t.Fatal("onUp must not fire while the database is down")
	}
}
