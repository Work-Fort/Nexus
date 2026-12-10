// SPDX-License-Identifier: Apache-2.0
package dtlto

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// ShardExecutor executes one batch of resolved ThinLTO backend tasks.
type ShardExecutor interface {
	ExecuteBatch(ctx context.Context, shardID string, tasks []domain.DTLTOTask) error
}

// LocalShardExecutor executes ThinLTO backend tasks directly via subprocesses.
type LocalShardExecutor struct {
	Concurrency int
	WorkDir     string
}

// ExecuteBatch runs all tasks in the shard concurrently up to Concurrency and verifies outputs exist.
func (e *LocalShardExecutor) ExecuteBatch(ctx context.Context, shardID string, tasks []domain.DTLTOTask) error {
	workers := e.Concurrency
	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers < 1 {
			workers = 1
		}
	}
	sem := make(chan struct{}, workers)

	batchCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		firstErr error
		errMu    sync.Mutex
	)
	recordErr := func(err error) {
		errMu.Lock()
		defer errMu.Unlock()
		if firstErr == nil {
			firstErr = err
			cancel()
		}
	}

	for _, task := range tasks {
		if batchCtx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(t domain.DTLTOTask) {
			defer wg.Done()
			defer func() { <-sem }()

			cmd := exec.CommandContext(batchCtx, t.File, t.Args...)
			if e.WorkDir != "" {
				cmd.Dir = e.WorkDir
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				recordErr(fmt.Errorf("%s task %d (%s): %w: %s", shardID, t.Index, t.File, err, strings.TrimSpace(string(out))))
				return
			}
			for _, outPath := range t.Outputs {
				if _, statErr := os.Stat(outPath); statErr != nil {
					recordErr(fmt.Errorf("%s task %d missing declared output %q: %w", shardID, t.Index, outPath, statErr))
					return
				}
			}
		}(task)
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	return batchCtx.Err()
}

// RemoteClusterExecutor dispatches ThinLTO batches to the unified Nexus HTTP API (/v1/jobs).
type RemoteClusterExecutor struct {
	ServerURL     string
	Owner         string
	ServerProfile string
	ToolName      string
	HTTPClient    *http.Client
	PollInterval  time.Duration
}

type remoteJobStep struct {
	Tool string   `json:"tool"`
	Args []string `json:"args"`
}

type remoteJobRequest struct {
	ID     string          `json:"id,omitempty"`
	Owner  string          `json:"owner"`
	Server string          `json:"server,omitempty"`
	Steps  []remoteJobStep `json:"steps"`
}

// ExecuteBatch submits one shard batch as a Nexus job, polls until completion, and cancels on ctx cancellation.
func (e *RemoteClusterExecutor) ExecuteBatch(ctx context.Context, shardID string, tasks []domain.DTLTOTask) error {
	base := strings.TrimRight(strings.TrimSpace(e.ServerURL), "/")
	if base == "" {
		return errors.New("server URL is required for remote DTLTO execution")
	}
	client := e.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	owner := e.Owner
	if owner == "" {
		owner = "dtlto"
	}
	interval := e.PollInterval
	if interval <= 0 {
		interval = 250 * time.Millisecond
	}

	steps := make([]remoteJobStep, 0, len(tasks))
	for _, t := range tasks {
		tool := e.ToolName
		if tool == "" {
			tool = t.File
		}
		steps = append(steps, remoteJobStep{Tool: tool, Args: t.Args})
	}
	jobID := strings.NewReplacer("/", "-", " ", "-").Replace(shardID)
	payload, err := json.Marshal(remoteJobRequest{
		ID:     jobID,
		Owner:  owner,
		Server: e.ServerProfile,
		Steps:  steps,
	})
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/jobs", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("submit dtlto shard %s: %w", shardID, err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("submit dtlto shard %s: HTTP %d: %s", shardID, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &created); err == nil && created.ID != "" {
		jobID = created.ID
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		status, detailErr := e.pollJob(ctx, client, base, jobID)
		if detailErr != nil {
			return fmt.Errorf("poll dtlto shard %s: %w", shardID, detailErr)
		}
		switch status {
		case "done":
			return nil
		case "failed", "cancelled":
			return fmt.Errorf("dtlto shard %s job %s ended with state %s", shardID, jobID, status)
		}

		select {
		case <-ctx.Done():
			cancelCtx, cancelFn := context.WithTimeout(context.Background(), 2*time.Second)
			_ = e.cancelJob(cancelCtx, client, base, jobID)
			cancelFn()
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (e *RemoteClusterExecutor) pollJob(ctx context.Context, client *http.Client, base, jobID string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/jobs/"+jobID, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var doc struct {
		State string `json:"state"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", err
	}
	return doc.State, nil
}

func (e *RemoteClusterExecutor) cancelJob(ctx context.Context, client *http.Client, base, jobID string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/jobs/"+jobID+"/cancel", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

// Options configures a DTLTO distribution run.
type Options struct {
	GroupID        string
	ToolchainImage string
	BatchSize      int
	MaxParallel    int
}

// Summary reports counts and group summary after executing a DTLTO job file.
type Summary struct {
	Tasks   int                  `json:"tasks"`
	Batches int                  `json:"batches"`
	Group   service.GroupSummary `json:"group"`
}

// Distributor coordinates LLVM DTLTO job files onto Nexus JobGroupTrackers and ShardExecutors.
type Distributor struct {
	Executor ShardExecutor
}

// RunBytes parses LLVM's distributor JSON, partitions tasks into balanced shards, and executes
// them concurrently while cascading cancellation on first shard failure.
func (d *Distributor) RunBytes(ctx context.Context, raw []byte, opts Options) (*Summary, error) {
	if d.Executor == nil {
		return nil, errors.New("dtlto shard executor is required")
	}
	jf, err := domain.ParseDTLTOJobFile(raw)
	if err != nil {
		return nil, err
	}
	tasks, err := jf.ResolveTasks()
	if err != nil {
		return nil, err
	}
	groupID := opts.GroupID
	if groupID == "" {
		groupID = fmt.Sprintf("dtlto-%d", time.Now().UnixNano())
	}
	plan, batches, err := domain.BuildDTLTOJobGroup(groupID, opts.ToolchainImage, tasks, opts.BatchSize)
	if err != nil {
		return nil, err
	}
	tracker := service.NewJobGroupTracker(plan)
	if len(batches) == 0 {
		return &Summary{Tasks: 0, Batches: 0, Group: tracker.Summary()}, nil
	}

	parallel := opts.MaxParallel
	if parallel <= 0 {
		parallel = len(batches)
	}
	sem := make(chan struct{}, parallel)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		firstErr error
		errMu    sync.Mutex
	)
	for i, batch := range batches {
		shardID := plan.Jobs[i].ID
		_ = tracker.MarkRunning(shardID)

		sem <- struct{}{}
		wg.Add(1)
		go func(id string, b []domain.DTLTOTask) {
			defer wg.Done()
			defer func() { <-sem }()

			if err := d.Executor.ExecuteBatch(runCtx, id, b); err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
					cancel()
				}
				_, _ = tracker.MarkFailed(id, err.Error())
				errMu.Unlock()
				return
			}
			_ = tracker.MarkDone(id)
		}(shardID, batch)
	}
	wg.Wait()

	sum := tracker.Summary()
	if firstErr != nil {
		return &Summary{Tasks: len(tasks), Batches: len(batches), Group: sum}, firstErr
	}
	return &Summary{Tasks: len(tasks), Batches: len(batches), Group: sum}, nil
}

// RunFile reads raw JSON from jsonPath and executes it through RunBytes.
func (d *Distributor) RunFile(ctx context.Context, jsonPath string, opts Options) (*Summary, error) {
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		return nil, fmt.Errorf("read dtlto jobs file %q: %w", jsonPath, err)
	}
	return d.RunBytes(ctx, data, opts)
}
