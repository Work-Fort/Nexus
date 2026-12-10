// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

type countingFetcher struct {
	calls atomic.Int32
	gate  chan struct{}
}

func (f *countingFetcher) FetchCommit(_ context.Context, _, commit, destDir string) error {
	f.calls.Add(1)
	if f.gate != nil {
		<-f.gate
	}
	return os.WriteFile(filepath.Join(destDir, "COMMIT"), []byte(commit), 0o644)
}

func TestSharedCheckout_SingleFlightDeduplication(t *testing.T) {
	t.Parallel()
	fetcher := &countingFetcher{gate: make(chan struct{})}
	mgr := &service.SharedCheckoutManager{
		RootDir: t.TempDir(),
		Fetcher: fetcher,
	}

	const workers = 8
	paths := make([]string, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			paths[idx], errs[idx] = mgr.EnsureCheckout(context.Background(), "https://example.org/repo.git", "abc123")
		}(i)
	}
	close(fetcher.gate)
	wg.Wait()

	if got := fetcher.calls.Load(); got != 1 {
		t.Fatalf("FetchCommit called %d times, want 1", got)
	}
	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d err: %v", i, errs[i])
		}
		if paths[i] != paths[0] {
			t.Fatalf("worker %d path %q != %q", i, paths[i], paths[0])
		}
	}
	// Second round uses cached ready directory with zero additional fetches.
	p2, err := mgr.EnsureCheckout(context.Background(), "https://example.org/repo.git", "abc123")
	if err != nil || p2 != paths[0] || fetcher.calls.Load() != 1 {
		t.Fatalf("cached EnsureCheckout = %q, %v, calls=%d", p2, err, fetcher.calls.Load())
	}
}

func TestJobGroupTracker_ReadyAndCascadeCancel(t *testing.T) {
	t.Parallel()
	plan, err := domain.ExpandJobGroup(domain.JobGroupSpec{
		GroupID:        "g1",
		Owner:          "bob",
		RepoURL:        "https://example.org/repo.git",
		Commit:         "deadbeef",
		ToolchainImage: "reg/img@sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Tasks: []domain.MiseTaskNode{
			{Name: "fmt", Nexus: domain.MiseTaskNexusConfig{MemoryGiB: 1}},
			{Name: "test", Depends: []string{"fmt"}, Nexus: domain.MiseTaskNexusConfig{MemoryGiB: 2, Shards: 2}},
			{Name: "publish", Depends: []string{"test"}, Nexus: domain.MiseTaskNexusConfig{MemoryGiB: 1}},
		},
	})
	if err != nil {
		t.Fatalf("ExpandJobGroup: %v", err)
	}
	tr := service.NewJobGroupTracker(plan)

	ready := tr.ReadyJobs()
	if len(ready) != 1 || ready[0].ID != "g1.fmt" {
		t.Fatalf("initial ready = %+v, want [g1.fmt]", ready)
	}
	if err := tr.MarkRunning("g1.fmt"); err != nil {
		t.Fatal(err)
	}
	if err := tr.MarkDone("g1.fmt"); err != nil {
		t.Fatal(err)
	}

	ready = tr.ReadyJobs()
	if len(ready) != 2 {
		t.Fatalf("second wave ready = %+v, want 2 shards", ready)
	}

	if err := tr.MarkRunning("g1.test.s0"); err != nil {
		t.Fatal(err)
	}
	if err := tr.MarkDone("g1.test.s0"); err != nil {
		t.Fatal(err)
	}
	// Publish must still wait for s1.
	if r := tr.ReadyJobs(); len(r) != 1 || r[0].ID != "g1.test.s1" {
		t.Fatalf("ready before s1 = %+v, want [g1.test.s1]", r)
	}

	cancelled, err := tr.MarkFailed("g1.test.s1", "assertion failed")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cancelled, []string{"g1.publish"}) {
		t.Errorf("cancelled = %v, want [g1.publish]", cancelled)
	}
	if sum := tr.Summary(); sum.State != "failed" || sum.Done != 2 || sum.Failed != 1 || sum.Cancelled != 1 {
		t.Errorf("summary = %+v", sum)
	}
}
