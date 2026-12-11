// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func TestRebootRecovery_FailsInterruptedMainJobInsteadOfCrashLoop(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.cfg.MaxResumes = 2
	bootID := "boot-aaa"
	e.cfg.BootIDFn = func() string { return bootID }
	// Use a resumable tool to verify that even resumable main jobs do NOT auto-resume across
	// a host reboot (preventing unrecoverable OOM/freeze boot loops).
	resumableTool := e.cfg.Policy.Tools["fake"]
	resumableTool.Resumable = true
	resumableTool.NoServer = true
	e.cfg.Policy.Tools["resumable-test"] = resumableTool
	e.build()

	ctx := context.Background()
	hold := filepath.Join(e.dir, "hold-main")
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(hold) })

	e.submit(e.doc("j-running", `"stopped"`, 0, "resumable-test", "--no-server", "--spans", "2", "--sleep", "0.01", "--hold", hold))
	e.run(func() bool {
		return e.job("j-running").State == domain.JobRunning
	}, nil)

	// Simulate an unclean reboot while the job was actively running.
	bootID = "boot-bbb"
	e.build()
	e.runAll()

	got := e.job("j-running")
	if got.State != domain.JobFailed || got.Error != domain.CodeInterruptedByReboot {
		t.Fatalf("after reboot: state=%s error=%q, want failed/%s", got.State, got.Error, domain.CodeInterruptedByReboot)
	}
	if got.Run.Resumes != 0 {
		t.Fatalf("expected 0 auto-resumes across reboot, got %d", got.Run.Resumes)
	}

	// Simulate a job that froze the host while still in JobInstalling.
	jInstall, err := e.svc.Submit(ctx, []byte(e.doc("j-install", `"stopped"`, 0, "resumable-test", "--no-server", "--spans", "1")))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetJobState(ctx, jInstall.ID, domain.JobInstalling); err != nil {
		t.Fatal(err)
	}

	bootID = "boot-ccc"
	e.build()
	e.runAll()

	gotInstall := e.job("j-install")
	if gotInstall.State != domain.JobFailed || gotInstall.Error != domain.CodeInterruptedByReboot {
		t.Fatalf("installing job after reboot: state=%s error=%q, want failed/%s", gotInstall.State, gotInstall.Error, domain.CodeInterruptedByReboot)
	}
}

func TestRebootRecovery_ReentrantBackgroundJobStillResumes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.cfg.MaxResumes = 1
	bootID := "boot-111"
	e.cfg.BootIDFn = func() string { return bootID }
	setReentrant(e, "fetch")
	e.build()

	hold := filepath.Join(e.dir, "hold-reentrant")
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(hold) })

	e.submit(e.bg("bg-fetch", 5, "--spans", "1", "--sleep", "0.01", "--hold", hold))
	e.run(func() bool {
		j := e.job("bg-fetch")
		return j.State == domain.JobRunning && len(j.Run.Steps) > 0 && j.Run.Steps[0].PID != 0
	}, nil)

	bootID = "boot-222"
	e.build()
	e.run(e.is("bg-fetch", domain.JobDone), func() {
		_ = os.Remove(hold)
	})

	j := e.job("bg-fetch")
	if j.State != domain.JobDone || j.Run.Resumes < 1 {
		t.Fatalf("expected reentrant background job to resume after reboot, got state=%s err=%q resumes=%d", j.State, j.Error, j.Run.Resumes)
	}
}
