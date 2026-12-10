// SPDX-License-Identifier: Apache-2.0
package dtlto

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestDistributorLocalShellAndOutputCheck(t *testing.T) {
	dir := t.TempDir()
	outA := filepath.Join(dir, "a.o")
	outB := filepath.Join(dir, "b.o")
	outC := filepath.Join(dir, "c.o")

	payload := map[string]any{
		"common": map[string]any{
			"file": "/bin/sh",
			"args": []string{"-c"},
		},
		"jobs": []map[string]any{
			{"args": []string{"echo ok > " + outA}, "outputs": []string{outA}},
			{"args": []string{"echo ok > " + outB}, "outputs": []string{outB}},
			{"args": []string{"echo ok > " + outC}, "outputs": []string{outC}},
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	jsonPath := filepath.Join(dir, "jobs.json")
	if err := os.WriteFile(jsonPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	dist := &Distributor{Executor: &LocalShardExecutor{Concurrency: 2}}
	sum, err := dist.RunFile(context.Background(), jsonPath, Options{
		GroupID:   "local-test",
		BatchSize: 2,
	})
	if err != nil {
		t.Fatalf("RunFile: %v", err)
	}
	if sum.Tasks != 3 || sum.Batches != 2 || sum.Group.Done != 2 || sum.Group.State != "done" {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	for _, p := range []string{outA, outB, outC} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("missing output %s: %v", p, err)
		}
	}
}

type failingExecutor struct {
	mu      sync.Mutex
	started []string
	cancel  atomic.Bool
}

func (f *failingExecutor) ExecuteBatch(ctx context.Context, shardID string, tasks []domain.DTLTOTask) error {
	f.mu.Lock()
	f.started = append(f.started, shardID)
	f.mu.Unlock()
	if tasks[0].Index == 0 {
		return errors.New("boom shard 0")
	}
	<-ctx.Done()
	f.cancel.Store(true)
	return ctx.Err()
}

func TestDistributorCancelsPeersOnShardFailure(t *testing.T) {
	raw := []byte(`{
		"common": {"file": "/bin/true"},
		"jobs": [
			{"outputs": ["a.o"]},
			{"outputs": ["b.o"]}
		]
	}`)
	fx := &failingExecutor{}
	dist := &Distributor{Executor: fx}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sum, err := dist.RunBytes(ctx, raw, Options{GroupID: "fail-grp", BatchSize: 1})
	if err == nil {
		t.Fatal("expected error from failing shard")
	}
	if !fx.cancel.Load() {
		t.Fatal("expected peer shard context to be cancelled on sibling failure")
	}
	if sum.Group.Failed == 0 {
		t.Fatalf("expected failed count > 0 in summary, got %+v", sum.Group)
	}
}

func TestRemoteClusterExecutor(t *testing.T) {
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/jobs":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"job-shard-1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/jobs/job-shard-1":
			n := polls.Add(1)
			state := "running"
			if n >= 2 {
				state = "done"
			}
			_, _ = w.Write([]byte(`{"state":"` + state + `"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	exec := &RemoteClusterExecutor{
		ServerURL:    srv.URL,
		ToolName:     "clang",
		PollInterval: 5 * time.Millisecond,
	}
	err := exec.ExecuteBatch(context.Background(), "grp/dtlto-0000", []domain.DTLTOTask{
		{Index: 0, File: "/usr/bin/clang", Args: []string{"-c", "a.bc"}, Outputs: []string{"a.o"}},
	})
	if err != nil {
		t.Fatalf("RemoteClusterExecutor: %v", err)
	}
	if polls.Load() < 2 {
		t.Fatalf("expected >= 2 polls, got %d", polls.Load())
	}
}
