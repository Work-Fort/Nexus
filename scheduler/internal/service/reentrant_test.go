// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func setReentrant(e *env, toolName string) {
	e.t.Helper()
	tl := e.cfg.Policy.Tools[toolName]
	tl.Reentrant = true
	tl.Resumable = true
	e.cfg.Policy.Tools[toolName] = tl
}

func TestReentrant_GracefulPauseAndResumePreservesPartialBytes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	setReentrant(e, "fetch")
	e.build()

	ctx := context.Background()
	hold := filepath.Join(e.dir, "hold-pause")
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(hold) })

	e.submit(e.bg("mf-pause", 5, "--spans", "2", "--sleep", "0.01", "--hold", hold))
	var partFile string
	e.run(e.is("mf-pause", domain.JobPaused), func() {
		e.stepWith("mf-pause", func(s domain.StepResult) bool { return s.PID != 0 && s.Out != "" })
		j := e.job("mf-pause")
		partFile = filepath.Join(j.Run.Steps[0].Out, "weights.part")
		if err := os.MkdirAll(filepath.Dir(partFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(partFile, []byte("partial-model-bytes"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.PauseJob(ctx, "mf-pause", domain.PauseGraceful, ""); err != nil {
			t.Fatalf("PauseJob: %v", err)
		}
	})

	// Graceful pause parked immediately without losing partial bytes.
	if got := e.job("mf-pause").State; got != domain.JobPaused {
		t.Fatalf("state = %s, want paused", got)
	}
	raw, err := os.ReadFile(partFile)
	if err != nil || string(raw) != "partial-model-bytes" {
		t.Fatalf("partial bytes lost during pause: data=%q err=%v", raw, err)
	}

	if _, err := e.svc.ResumeJob(ctx, "mf-pause"); err != nil {
		t.Fatalf("ResumeJob: %v", err)
	}
	e.run(e.is("mf-pause", domain.JobDone), func() {
		_ = os.Remove(hold)
	})
	if raw, err := os.ReadFile(partFile); err != nil || string(raw) != "partial-model-bytes" {
		t.Fatalf("partial bytes lost on resume: data=%q err=%v", raw, err)
	}
}

func TestReentrant_StepTimeoutParksToPausedInsteadOfFailing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	setReentrant(e, "fetch")
	clk, hold := e.timedClock()
	ctx := context.Background()

	// Job timeout 10 min, step timeout 0.05 min (3s).
	e.timedJob("mf-timeout", domain.LaneBackground, "fetch", 10, 0.05, "--spans", "1", "--sleep", "0.01", "--hold", hold)

	var partFile string
	e.run(func() bool {
		st := e.job("mf-timeout").State
		return st == domain.JobPaused || st == domain.JobFailed || st == domain.JobDone
	}, func() {
		e.stepWith("mf-timeout", func(s domain.StepResult) bool { return s.PID != 0 && s.Out != "" })
		j := e.job("mf-timeout")
		partFile = filepath.Join(j.Run.Steps[0].Out, "shard.part")
		if err := os.MkdirAll(filepath.Dir(partFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(partFile, []byte("half-shard"), 0o600); err != nil {
			t.Fatal(err)
		}
		clk.Add(5 * time.Second)
	})

	j := e.job("mf-timeout")
	if j.State != domain.JobPaused {
		t.Fatalf("state = %s (err=%s detail=%q), want paused", j.State, j.Error, j.Run.ErrorDetail)
	}
	if _, err := e.svc.ResumeJob(ctx, "mf-timeout"); err != nil {
		t.Fatalf("ResumeJob: %v", err)
	}
	e.run(e.is("mf-timeout", domain.JobDone), func() {
		clk.Add(1 * time.Second)
		_ = os.Remove(hold)
	})
	raw, err := os.ReadFile(partFile)
	if err != nil || string(raw) != "half-shard" {
		t.Fatalf("partial file lost across step timeout resume: data=%q err=%v", raw, err)
	}
}

func TestReentrant_UnlimitedRebootRecovery(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.cfg.MaxResumes = 1 // tight cap that would fail non-reentrant tools after 1 crash
	setReentrant(e, "fetch")
	e.build()

	hold := filepath.Join(e.dir, "hold-reboot")
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(hold) })

	e.submit(e.bg("mf-reboot", 5, "--spans", "1", "--sleep", "0.01", "--hold", hold))

	var partFile string
	for crash := range 3 {
		e.run(func() bool {
			for _, s := range e.job("mf-reboot").Run.Steps {
				if s.Outcome == domain.OutcomeRunning && s.PID != 0 {
					return true
				}
			}
			return false
		}, nil)
		if crash == 0 {
			partFile = filepath.Join(e.job("mf-reboot").Run.Steps[0].Out, "chunk.part")
			if err := os.MkdirAll(filepath.Dir(partFile), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(partFile, []byte("reboot-safe-bytes"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// Simulate host reboot / unclean daemon stop while running.
		e.build()
	}

	e.run(e.is("mf-reboot", domain.JobDone), func() {
		_ = os.Remove(hold)
	})
	j := e.job("mf-reboot")
	if j.State != domain.JobDone || j.Run.Resumes < 3 {
		t.Fatalf("expected JobDone after >=3 reboots, got state=%s err=%s resumes=%d", j.State, j.Error, j.Run.Resumes)
	}
	raw, err := os.ReadFile(partFile)
	if err != nil || string(raw) != "reboot-safe-bytes" {
		t.Fatalf("partial bytes lost across reboots: data=%q err=%v", raw, err)
	}
}
