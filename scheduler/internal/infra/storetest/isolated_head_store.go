package storetest

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Concurrent decisions based on the same intent: exactly one CAS wins, and the head job is never
// in legacy jobs.
func testIsolatedHeadIntentCAS(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	defer func() { _ = s.Close() }()
	in := domain.IsolatedHeadIntent{HeadJob: "hj", HeadGeneration: 1, Version: 1, RetriesLeft: 1}
	if err := s.CreateIsolatedHeadJob(ctx, "hj", []byte(`{"id":"hj","isolation":{"profile":1}}`), domain.IsolationReq{Profile: 1}, in); err != nil {
		t.Fatal(err)
	}
	var wins int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var next domain.IsolatedHeadIntent
			if i%2 == 0 {
				next, _ = domain.PlanIsolatedDispatch(in, "head", "m", "sha256:x", domain.IsolationReq{Profile: 1})
			} else {
				next, _ = domain.PlanIsolatedRequeue(in)
			}
			err := s.CASIsolatedHeadIntent(ctx, "hj", in, next)
			if err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			} else if !errors.Is(err, domain.ErrIsolatedCASConflict) {
				t.Errorf("cas: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d decisions won, want exactly 1", wins)
	}
	got, err := s.IsolatedHeadIntent(ctx, "hj")
	if err != nil || got.Version != 2 {
		t.Fatalf("stored intent: %+v %v", got, err)
	}
	var n int
	_ = s.Statements().QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs").Scan(&n)
	if n != 0 {
		t.Errorf("legacy jobs = %d, want 0", n)
	}
}
