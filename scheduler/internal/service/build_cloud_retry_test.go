package service_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/cloudstage"
	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cloud/cloudfake"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
)

// retryCloudEnv is a cloud build env whose profile has retries and a short backoff.
func retryCloudEnv(t *testing.T, retries int, backoff time.Duration) (*buildEnv, *cloudfake.Runtime, *cloudfake.Store, *steprun.RemoteRunner) {
	t.Helper()
	be, rt, st, rr := cloudBuildEnv(t)
	be.prof.Retries = retries
	be.cfg.CloudRetryBackoff = backoff
	be.build()
	return be, rt, st, rr
}

// endTaskWith waits for the n-th submission, then ends task with reason, as the provider
// does when it reclaims a spot task.
func endTaskWith(t *testing.T, rt *cloudfake.Runtime, task string, n int, reason string) {
	t.Helper()
	go func() {
		for deadline := time.Now().Add(20 * time.Second); len(rt.Submissions()) < n && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		_ = rt.Start(task)
		_ = rt.Finish(task, rootdomain.ExitRecord{ExitCode: 137, Reason: reason})
	}()
}

func ended(be *buildEnv, id string) func() bool {
	return func() bool {
		s := be.job(id).State
		return s == domain.JobDone || s == domain.JobFailed || s == domain.JobCancelled
	}
}

func noStaged(t *testing.T, st *cloudfake.Store, prefix string) {
	t.Helper()
	for _, k := range st.Keys() {
		if strings.HasPrefix(k, prefix) {
			t.Errorf("staged object %q of the ended attempt was not deleted", k)
		}
	}
}

// A spot reclaim of the first task gives the build a fresh attempt under a new task name
// and staging prefix; the second task passes and its artifact is kept.
func TestCloudBuildInterruptedIsRetried(t *testing.T) {
	be, rt, st, rr := retryCloudEnv(t, 2, time.Millisecond)
	first := steprun.CloudTaskName(rr.ClusterID, "r1")
	second := domain.CloudAttemptTask(first, 2)
	endTaskWith(t, rt, first, 1, domain.CodeCloudInterrupted)
	driveTaskAfter(t, rt, st, rr, second, []int{0, 0}, 2)
	be.submit(be.buildDoc("r1", be.commits[1]))
	be.run(ended(be, "r1"), nil)
	j := be.job("r1")
	eq(t, "state", j.State.String(), domain.JobDone.String())
	eq(t, "steps", outcomes(j), "ok ok ok")
	subs := rt.Submissions()
	if len(subs) != 2 || subs[0].ID != first || subs[1].ID != second {
		t.Fatalf("submissions = %d, want %q then %q", len(subs), first, second)
	}
	b := j.Run.Build
	eq(t, "stored task", b.CloudTask, second)
	if len(b.CloudAttempts) != 1 || b.CloudAttempts[0].Code != domain.CodeCloudInterrupted || b.CloudAttempts[0].Task != first {
		t.Fatalf("attempts = %+v", b.CloudAttempts)
	}
	if len(b.Artifacts) != 1 || b.Artifacts[0].Name != "target/release/cli" {
		t.Fatalf("artifacts = %+v", b.Artifacts)
	}
	noStaged(t, st, rr.JobPrefix(first))
	if j.Error != "" {
		t.Errorf("error = %q", j.Error)
	}
}

// A staging failure at submit and a lost task are retried too.
func TestCloudBuildStagingAndLostAreRetried(t *testing.T) {
	t.Run("staging", func(t *testing.T) {
		be, rt, st, rr := retryCloudEnv(t, 1, time.Millisecond)
		st.FailNext(cloudfake.OpUpload, context.DeadlineExceeded)
		second := domain.CloudAttemptTask(steprun.CloudTaskName(rr.ClusterID, "r2"), 2)
		driveTaskAfter(t, rt, st, rr, second, []int{0, 0}, 1)
		be.submit(be.buildDoc("r2", be.commits[1]))
		be.run(ended(be, "r2"), nil)
		j := be.job("r2")
		eq(t, "state", j.State.String(), domain.JobDone.String())
		if a := j.Run.Build.CloudAttempts; len(a) != 1 || a[0].Code != domain.CodeCloudStaging {
			t.Fatalf("attempts = %+v", a)
		}
	})
	t.Run("lost", func(t *testing.T) {
		be, rt, st, rr := retryCloudEnv(t, 1, time.Millisecond)
		first := steprun.CloudTaskName(rr.ClusterID, "r3")
		go func() {
			for deadline := time.Now().Add(20 * time.Second); len(rt.Submissions()) < 1 && time.Now().Before(deadline); {
				time.Sleep(time.Millisecond)
			}
			rt.Vanish(first)
		}()
		driveTaskAfter(t, rt, st, rr, domain.CloudAttemptTask(first, 2), []int{0, 0}, 2)
		be.submit(be.buildDoc("r3", be.commits[1]))
		be.run(ended(be, "r3"), nil)
		j := be.job("r3")
		eq(t, "state", j.State.String(), domain.JobDone.String())
		if a := j.Run.Build.CloudAttempts; len(a) != 1 || a[0].Code != domain.CodeCloudLost {
			t.Fatalf("attempts = %+v", a)
		}
	})
}

// A build whose every attempt is queued past max_queue_minutes fails with cloud_capacity
// once its retries are spent: one first attempt plus one retry.
func TestCloudBuildRetriesExhausted(t *testing.T) {
	be, rt, _, rr := retryCloudEnv(t, 1, time.Millisecond)
	rr.MaxQueue = 30 * time.Millisecond
	be.submit(be.buildDoc("r4", be.commits[1]))
	be.run(ended(be, "r4"), nil)
	j := be.job("r4")
	eq(t, "state", j.State.String(), domain.JobFailed.String())
	eq(t, "error", j.Error, domain.CodeCloudCapacity)
	if n := len(rt.Submissions()); n != 2 {
		t.Fatalf("submissions = %d, want 2", n)
	}
	if a := j.Run.Build.CloudAttempts; len(a) != 1 || a[0].Code != domain.CodeCloudCapacity {
		t.Fatalf("attempts = %+v", a)
	}
	for _, tk := range rt.Tasks() {
		if tk.Exit == nil {
			t.Errorf("task %q was not terminated", tk.Spec.ID)
		}
	}
}

// A failed command, or a code that would fail the same way again, is never retried.
func TestCloudBuildNotRetried(t *testing.T) {
	t.Run("step exit", func(t *testing.T) {
		be, rt, st, rr := retryCloudEnv(t, 2, time.Millisecond)
		driveTask(t, rt, st, rr, steprun.CloudTaskName(rr.ClusterID, "r5"), []int{3})
		be.submit(be.buildDoc("r5", be.commits[1]))
		be.run(ended(be, "r5"), nil)
		j := be.job("r5")
		eq(t, "error", j.Error, domain.CodeStepFailed)
		if n := len(rt.Submissions()); n != 1 || len(j.Run.Build.CloudAttempts) != 0 {
			t.Fatalf("submissions = %d, attempts = %+v; want no retry", n, j.Run.Build.CloudAttempts)
		}
	})
	for _, code := range []string{domain.CodeCloudImagePull, domain.CodeCloudSecret, domain.CodeCloudLimits} {
		t.Run(code, func(t *testing.T) {
			be, rt, _, rr := retryCloudEnv(t, 2, time.Millisecond)
			endTaskWith(t, rt, steprun.CloudTaskName(rr.ClusterID, "r6"), 1, code)
			be.submit(be.buildDoc("r6", be.commits[1]))
			be.run(ended(be, "r6"), nil)
			j := be.job("r6")
			eq(t, "error", j.Error, code)
			if n := len(rt.Submissions()); n != 1 || len(j.Run.Build.CloudAttempts) != 0 {
				t.Fatalf("submissions = %d, attempts = %+v; want no retry", n, j.Run.Build.CloudAttempts)
			}
		})
	}
	t.Run("credentials", func(t *testing.T) {
		be, rt, _, _ := retryCloudEnv(t, 2, time.Millisecond)
		rt.FailNext(cloudfake.OpRun, rootdomain.ErrForbidden)
		be.submit(be.buildDoc("r7", be.commits[1]))
		be.run(ended(be, "r7"), nil)
		j := be.job("r7")
		eq(t, "error", j.Error, domain.CodeCloudCredentials)
		if len(j.Run.Build.CloudAttempts) != 0 {
			t.Fatalf("attempts = %+v; want no retry", j.Run.Build.CloudAttempts)
		}
	})
	t.Run("no retries", func(t *testing.T) {
		be, rt, _, rr := retryCloudEnv(t, 0, time.Millisecond)
		endTaskWith(t, rt, steprun.CloudTaskName(rr.ClusterID, "r8"), 1, domain.CodeCloudInterrupted)
		be.submit(be.buildDoc("r8", be.commits[1]))
		be.run(ended(be, "r8"), nil)
		j := be.job("r8")
		eq(t, "error", j.Error, domain.CodeCloudInterrupted)
		if n := len(rt.Submissions()); n != 1 {
			t.Fatalf("submissions = %d, want 1", n)
		}
	})
}

// A cancel during the backoff ends the job cancelled, with no second task.
func TestCloudBuildCancelledDuringBackoff(t *testing.T) {
	be, rt, st, rr := retryCloudEnv(t, 2, time.Hour)
	first := steprun.CloudTaskName(rr.ClusterID, "r9")
	endTaskWith(t, rt, first, 1, domain.CodeCloudInterrupted)
	be.submit(be.buildDoc("r9", be.commits[1]))
	cancelled := false
	be.run(func() bool {
		if b := be.job("r9").Run.Build; !cancelled && b != nil && len(b.CloudAttempts) == 1 {
			cancelled = true
			if _, err := be.svc.Cancel(context.Background(), "r9"); err != nil {
				t.Errorf("cancel: %v", err)
			}
		}
		return ended(be, "r9")()
	}, nil)
	j := be.job("r9")
	eq(t, "state", j.State.String(), domain.JobCancelled.String())
	if n := len(rt.Submissions()); n != 1 {
		t.Fatalf("submissions = %d, want 1", n)
	}
	noStaged(t, st, rr.JobPrefix(first))
}

// putInterrupted uploads the status the stager reports for task's first step when the
// task is told to stop.
func putInterrupted(t *testing.T, st *cloudfake.Store, rr *steprun.RemoteRunner, task string) {
	t.Helper()
	b, err := json.Marshal(cloudstage.StepStatus{ExitCode: 143, Interrupted: true, Signal: "SIGTERM", Error: "the task was interrupted by SIGTERM"})
	if err != nil {
		t.Error(err)
		return
	}
	if err := st.Upload(context.Background(), rr.JobPrefix(task)+"steps/0.json", bytes.NewReader(b), int64(len(b))); err != nil {
		t.Error(err)
	}
}

// A step the stager reports as interrupted gets a fresh attempt, as the provider's own
// reclaim report does.
func TestCloudBuildStepReportedInterruptedIsRetried(t *testing.T) {
	be, rt, st, rr := retryCloudEnv(t, 1, time.Millisecond)
	first := steprun.CloudTaskName(rr.ClusterID, "r10")
	driveTaskAfter(t, rt, st, rr, domain.CloudAttemptTask(first, 2), []int{0, 0}, 2)
	be.submit(be.buildDoc("r10", be.commits[1]))
	reported := false
	be.run(func() bool {
		if !reported && len(rt.Submissions()) == 1 {
			reported = true
			_ = rt.Start(first)
			putInterrupted(t, st, rr, first)
		}
		return ended(be, "r10")()
	}, nil)
	j := be.job("r10")
	eq(t, "state", j.State.String(), domain.JobDone.String())
	if a := j.Run.Build.CloudAttempts; len(a) != 1 || a[0].Code != domain.CodeCloudInterrupted {
		t.Fatalf("attempts = %+v", a)
	}
}

// Cancelling a job terminates its task, whose stager then also reports the step as
// interrupted: the job is cancelled all the same, and not run again.
func TestCloudBuildCancelReportedInterruptedStaysCancelled(t *testing.T) {
	be, rt, st, rr := retryCloudEnv(t, 2, time.Millisecond)
	task := steprun.CloudTaskName(rr.ClusterID, "r11")
	be.submit(be.buildDoc("r11", be.commits[1]))
	cancelled := false
	be.run(func() bool {
		if !cancelled && len(rt.Submissions()) == 1 {
			cancelled = true
			_ = rt.Start(task)
			if _, err := be.svc.Cancel(context.Background(), "r11"); err != nil {
				t.Errorf("cancel: %v", err)
			}
			putInterrupted(t, st, rr, task)
		}
		return ended(be, "r11")()
	}, nil)
	j := be.job("r11")
	eq(t, "state", j.State.String(), domain.JobCancelled.String())
	eq(t, "error", j.Error, domain.CodeCancelled)
	if n := len(rt.Submissions()); n != 1 {
		t.Fatalf("submissions = %d, want 1", n)
	}
}
