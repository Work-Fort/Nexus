package service_test

import (
	"context"
	"sync"
	"testing"
	"time"
)

// Shutdown is ordered: the readings and the runner end first, and only then is the store
// closed. A query made after the close fails with an error; it never faults. The caller of
// Queue sleeps between calls, so nothing here keeps a core busy.
func TestShutdownJoinsTheStoreUsersBeforeTheStoreCloses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	e.svc.StartReadings(ctx)

	stop := make(chan struct{})
	var users sync.WaitGroup
	users.Go(func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
			}
			if _, err := e.svc.Queue(context.Background()); err != nil {
				return // a closed store is an error, not a fault
			}
		}
	})
	e.run(func() bool { time.Sleep(20 * time.Millisecond); return true }, nil) // the runner starts and stops

	cancel()
	e.svc.WaitReadings()
	close(stop)
	users.Wait()
	if err := e.store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := e.svc.Queue(context.Background()); err == nil {
		t.Error("a query after the store closed must fail")
	}
}
