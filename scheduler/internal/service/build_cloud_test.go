package service_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/cloudstage"
	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cloud/cloudfake"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
)

// cloudBuildEnv is a build env whose profile runs in the fake cloud pool "test".
func cloudBuildEnv(t *testing.T) (*buildEnv, *cloudfake.Runtime, *cloudfake.Store, *steprun.RemoteRunner) {
	t.Helper()
	be := newBuildEnv(t, 4)
	be.prof.Wrapper = nil
	be.prof.Image = "registry.example/app@sha256:" + strings.Repeat("a", 64)
	be.prof.Runtime = "cloud:test"
	rt := cloudfake.NewRuntime("test")
	st := cloudfake.NewStore()
	rr := &steprun.RemoteRunner{Pool: "test", Runtime: rt, Store: st, Prefix: "pfx", ClusterID: "cluster-0123456789",
		Poll: time.Millisecond, AdoptWait: 50 * time.Millisecond, LogGrace: 50 * time.Millisecond}
	be.steps = &steprun.Mux{Base: be.cmds, Remote: map[string]*steprun.RemoteRunner{"test": rr}}
	be.build()
	return be, rt, st, rr
}

// driveTask plays the stager with its real wire format: once the task exists it frames
// each step's output with the manifest's nonce markers, reports every step as a
// cloudstage.StepStatus with exit code codes[i] and ends the task. A passing run
// uploads out.tar.zst laid out as workspace/<rel> and artifacts/<rel>.
func driveTask(t *testing.T, rt *cloudfake.Runtime, st *cloudfake.Store, rr *steprun.RemoteRunner, task string, codes []int) {
	t.Helper()
	driveTaskAfter(t, rt, st, rr, task, codes, 1)
}

// driveTaskAfter is driveTask that waits until the provider has seen subs submissions.
func driveTaskAfter(t *testing.T, rt *cloudfake.Runtime, st *cloudfake.Store, rr *steprun.RemoteRunner, task string, codes []int, subs int) {
	t.Helper()
	outDir := t.TempDir()
	go func() {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if len(rt.Submissions()) >= subs {
				break
			}
			time.Sleep(time.Millisecond)
		}
		ctx := context.Background()
		mb, _ := st.Get(rr.JobPrefix(task) + "manifest.json")
		m, err := cloudstage.DecodeManifest(bytes.NewReader(mb))
		if err != nil {
			t.Errorf("staged manifest: %v", err)
			return
		}
		_ = rt.Start(task)
		_ = rt.AppendLog(task, "nexus-stager: outside any step")
		last := 0
		for i, c := range codes {
			_ = rt.AppendLog(task, cloudstage.MarkerLine(m.Nonce, cloudstage.MarkerStart, i, 0),
				fmt.Sprintf("hello from cloud step %d", i),
				cloudstage.MarkerLine(m.Nonce, cloudstage.MarkerEnd, i, c))
			ss := cloudstage.StepStatus{Index: i, Name: m.Steps[i].Name, ExitCode: c}
			if c != 0 {
				ss.Error = fmt.Sprintf("exit status %d", c)
			}
			b, _ := json.Marshal(ss)
			_ = st.Upload(ctx, rr.JobPrefix(task)+"steps/"+strconv.Itoa(i)+".json", bytes.NewReader(b), int64(len(b)))
			last = c
			time.Sleep(5 * time.Millisecond)
			if c != 0 {
				break
			}
		}
		if last == 0 {
			// the profile's artifact glob target/release/{package}, and a file the step
			// wrote to the task's artifacts directory
			_ = os.MkdirAll(filepath.Join(outDir, cloudstage.OutWorkspace, "target", "release"), 0o700)
			_ = os.WriteFile(filepath.Join(outDir, cloudstage.OutWorkspace, "target", "release", "cli"), []byte("cloud-built-bin!"), 0o600)
			_ = os.MkdirAll(filepath.Join(outDir, cloudstage.OutArtifacts, "reports"), 0o700)
			_ = os.WriteFile(filepath.Join(outDir, cloudstage.OutArtifacts, "reports", "junit.xml"), []byte("<ok/>"), 0o600)
			var out bytes.Buffer
			if _, err := steprun.PackDir(outDir, &out, 1<<20); err == nil {
				_ = st.Upload(ctx, rr.JobPrefix(task)+"out.tar.zst", bytes.NewReader(out.Bytes()), int64(out.Len()))
			}
		}
		_ = rt.Finish(task, rootdomain.ExitRecord{ExitCode: last})
	}()
}

// A build whose profile names a cloud pool runs as one task: one submission for all its
// steps, the unit stored is the cloud unit, and the step logs come from the provider.
func TestCloudBuildRunsAsOneTask(t *testing.T) {
	be, rt, st, rr := cloudBuildEnv(t)
	task := steprun.CloudTaskName(rr.ClusterID, "c1")
	driveTask(t, rt, st, rr, task, []int{0, 0})
	be.submit(be.buildDoc("c1", be.commits[1]))
	be.run(func() bool {
		j := be.job("c1")
		return j.State == domain.JobDone || j.State == domain.JobFailed
	}, nil)
	j := be.job("c1")
	eq(t, "steps", outcomes(j), "ok ok ok")
	if n := len(rt.Submissions()); n != 1 {
		t.Fatalf("submissions = %d, want 1", n)
	}
	sub := rt.Submissions()[0]
	eq(t, "task", sub.ID, task)
	eq(t, "job label", sub.Labels["nexus.job"], "c1")
	for i, rec := range j.Run.Steps[1:] { // step 0 fetches the source on the node
		if want := domain.CloudStepUnit("test", task, i); rec.Unit != want {
			t.Errorf("step %d unit = %q, want %q", i, rec.Unit, want)
		}
	}
	if len(be.cmds.all()) != 0 {
		t.Errorf("the local runner got %d commands", len(be.cmds.all()))
	}
	b := j.Run.Build
	if len(b.Artifacts) != 1 || b.Artifacts[0].Name != "target/release/cli" || b.Artifacts[0].Bytes != 16 {
		t.Fatalf("artifacts: %+v", b.Artifacts)
	}
	if _, found, _ := st.Stat(context.Background(), rr.JobPrefix(task)+"out.tar.zst"); found {
		t.Errorf("the staged outputs were not removed after collection")
	}
	// the task's artifacts directory lands in the job's, as a local step's does
	dest := filepath.Join(be.cfg.ResultsRoot, "c1", domain.ArtifactsDir)
	if got, err := os.ReadFile(filepath.Join(dest, "reports", "junit.xml")); err != nil || string(got) != "<ok/>" {
		t.Errorf("artifacts-directory file = %q, %v", got, err)
	}
	// each step's log holds its own lines only, without the markers
	for i, rec := range j.Run.Steps[1:] {
		got, _ := os.ReadFile(rec.Log)
		if want := fmt.Sprintf("hello from cloud step %d\n", i); string(got) != want {
			t.Errorf("step %d log = %q, want %q", i, got, want)
		}
	}
}

// A failing cloud step fails the job like a local one.
func TestCloudBuildStepFailure(t *testing.T) {
	be, rt, st, rr := cloudBuildEnv(t)
	task := steprun.CloudTaskName(rr.ClusterID, "c2")
	driveTask(t, rt, st, rr, task, []int{3})
	be.submit(be.buildDoc("c2", be.commits[1]))
	be.run(be.is("c2", domain.JobFailed), nil)
	if n := len(rt.Submissions()); n != 1 {
		t.Fatalf("submissions = %d, want 1", n)
	}
	j := be.job("c2")
	if e := j.Run.Steps[1].Exit; e == nil || *e != 3 {
		t.Fatalf("step exit = %v, want 3", e)
	}
	if !strings.Contains(j.Run.ErrorDetail, "exit status 3") {
		t.Errorf("error detail = %q, want the stager's error", j.Run.ErrorDetail)
	}
}

// A cloud job for a pool this node does not broker waits pending: it is neither run nor
// sent to the local runner.
func TestCloudBuildUnbrokeredPoolWaits(t *testing.T) {
	be := newBuildEnv(t, 4)
	be.prof.Wrapper = nil
	be.prof.Image = "registry.example/app@sha256:" + strings.Repeat("a", 64)
	be.prof.Runtime = "cloud:other"
	be.submit(be.buildDoc("c3", be.commits[1]))
	polls := 0
	be.run(func() bool { polls++; return polls > 25 }, nil)
	if j := be.job("c3"); j.State != domain.JobPending {
		t.Fatalf("state = %v, want pending", j.State)
	}
	if len(be.cmds.all()) != 0 {
		t.Errorf("a cloud step fell through to the local runner")
	}
}

// A cloud job waiting for its pool does not hold up a local build queued behind it: cloud
// jobs are a lane of their own (design 7.7).
func TestCloudJobDoesNotBlockLocalBuild(t *testing.T) {
	be := newBuildEnv(t, 4)
	cloud := *be.prof
	cloud.Name = "cloudapp"
	cloud.Wrapper = nil
	cloud.Image = "registry.example/app@sha256:" + strings.Repeat("a", 64)
	cloud.Runtime = "cloud:other"
	be.env.cfg.Policy.Builds.Profiles["cloudapp"] = &cloud
	be.build()
	be.submit(strings.Replace(be.buildDoc("c5", be.commits[1]), `"profile":"app"`, `"profile":"cloudapp"`, 1))
	be.submit(be.buildDoc("l5", be.commits[1]))
	be.run(func() bool {
		j := be.job("l5")
		return j.State == domain.JobDone || j.State == domain.JobFailed
	}, nil)
	eq(t, "local build", be.job("l5").State.String(), domain.JobDone.String())
	if j := be.job("c5"); j.State != domain.JobPending {
		t.Fatalf("cloud job state = %v, want pending", j.State)
	}
}

// A cloud task still queued past max_queue_minutes is terminated: the job fails with
// cloud_capacity and its staged objects are deleted (design 7.10 guard 4, section 10).
func TestCloudBuildQueuedTooLongFailsWithCapacity(t *testing.T) {
	be, rt, st, rr := cloudBuildEnv(t)
	rr.MaxQueue = 30 * time.Millisecond
	task := steprun.CloudTaskName(rr.ClusterID, "c6")
	be.submit(be.buildDoc("c6", be.commits[1]))
	be.run(be.is("c6", domain.JobFailed), nil)
	j := be.job("c6")
	eq(t, "error", j.Error, domain.CodeCloudCapacity)
	if n := len(rt.Submissions()); n != 1 {
		t.Fatalf("submissions = %d, want 1", n)
	}
	for _, tk := range rt.Tasks() {
		if tk.Exit == nil {
			t.Errorf("task %+v was not terminated", tk.Spec.ID)
		}
	}
	for _, k := range st.Keys() {
		if strings.HasPrefix(k, rr.JobPrefix(task)) {
			t.Errorf("staged object %q was not deleted", k)
		}
	}
}

// A staging failure at submit ends the job with cloud_staging, read from the typed reason.
func TestCloudBuildStagingFailure(t *testing.T) {
	be, rt, st, _ := cloudBuildEnv(t)
	st.FailNext(cloudfake.OpUpload, context.DeadlineExceeded)
	be.submit(be.buildDoc("c7", be.commits[1]))
	be.run(be.is("c7", domain.JobFailed), nil)
	eq(t, "error", be.job("c7").Error, domain.CodeCloudStaging)
	if n := len(rt.Submissions()); n != 0 {
		t.Fatalf("submissions = %d, want 0", n)
	}
}

// A cloud job cannot be paused.
func TestCloudJobRefusesPause(t *testing.T) {
	be, _, _, _ := cloudBuildEnv(t)
	be.submit(be.buildDoc("c8", be.commits[1]))
	if _, err := be.svc.PauseJob(context.Background(), "c8", "", ""); err == nil || !strings.Contains(err.Error(), "cloud job cannot be paused") {
		t.Fatalf("pause: %v", err)
	}
}

// A stop that ends the job terminates its cloud task. The next start submits a new task
// under a resume name instead of adopting the ended one, and the job completes.
func TestCloudBuildResumeAfterStopResubmits(t *testing.T) {
	be, rt, st, rr := cloudBuildEnv(t)
	task := steprun.CloudTaskName(rr.ClusterID, "c9")
	be.submit(be.buildDoc("c9", be.commits[1]))
	stop := be.startDaemon()
	be.await("the step is running", func() bool {
		j := be.job("c9")
		return len(rt.Submissions()) == 1 && len(j.Run.Steps) > 1 && j.Run.Steps[1].Outcome == domain.OutcomeRunning
	}, stop)
	be.svc.StopDaemon(true)
	stop()
	eq(t, "step", be.job("c9").Run.Steps[1].Outcome, domain.OutcomeInterrupted)

	be.build()
	next := task + "-r1"
	go func() {
		for deadline := time.Now().Add(20 * time.Second); len(rt.Submissions()) < 2 && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		_ = rt.Start(next)
		for _, i := range []string{"0", "1"} {
			b := []byte(`{"index":` + i + `,"exit_code":0}`)
			_ = st.Upload(context.Background(), rr.JobPrefix(next)+"steps/"+i+".json", bytes.NewReader(b), int64(len(b)))
		}
		_ = rt.Finish(next, rootdomain.ExitRecord{})
	}()
	be.run(func() bool {
		j := be.job("c9")
		return j.State == domain.JobDone || j.State == domain.JobFailed
	}, nil)
	j := be.job("c9")
	subs := rt.Submissions()
	if len(subs) != 2 || subs[1].ID != next {
		t.Fatalf("submissions = %+v, want a second one named %q", subs, next)
	}
	eq(t, "stored task", j.Run.Build.CloudTask, next)
	eq(t, "unit", j.Run.Steps[1].Unit, domain.CloudStepUnit("test", next, 0))
	// the profile's artifact was never uploaded here, so only the steps are checked
	eq(t, "steps", outcomes(j), "ok ok ok")
}

// A submission the provider refuses ends the job with cloud_credentials.
func TestCloudBuildRefusedCredentials(t *testing.T) {
	be, rt, _, _ := cloudBuildEnv(t)
	rt.FailNext(cloudfake.OpRun, rootdomain.ErrForbidden)
	be.submit(be.buildDoc("c10", be.commits[1]))
	be.run(be.is("c10", domain.JobFailed), nil)
	eq(t, "error", be.job("c10").Error, domain.CodeCloudCredentials)
}

// A step that fails while its task still runs ends the job, and the task is terminated
// and its staged objects deleted: only a cloud_staging while the outputs are collected
// keeps them (design 7.10 row 10).
func TestCloudBuildStepFailedWhileRunningTerminatesTask(t *testing.T) {
	be, rt, st, rr := cloudBuildEnv(t)
	task := steprun.CloudTaskName(rr.ClusterID, "c11")
	go func() {
		for deadline := time.Now().Add(20 * time.Second); len(rt.Submissions()) == 0 && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		_ = rt.Start(task)
		b := []byte(`{"index":0,"exit_code":1,"error":"exit status 1"}`)
		_ = st.Upload(context.Background(), rr.JobPrefix(task)+"steps/0.json", bytes.NewReader(b), int64(len(b)))
		// the task is left running: the node must end it
	}()
	be.submit(be.buildDoc("c11", be.commits[1]))
	terminated := func() bool {
		for _, tk := range rt.Tasks() {
			if tk.Spec.ID == task && tk.Exit != nil {
				return true
			}
		}
		return false
	}
	be.run(func() bool { return be.job("c11").State == domain.JobFailed && terminated() }, nil)
	eq(t, "error", be.job("c11").Error, domain.CodeStepFailed)
	for _, k := range st.Keys() {
		if strings.HasPrefix(k, rr.JobPrefix(task)) {
			t.Errorf("staged object %q was not deleted", k)
		}
	}
}

// A recovered cloud job whose pool this node no longer brokers ends with
// cloud_pool_not_brokered, not step_failed.
func TestCloudBuildRecoveredUnbrokeredPool(t *testing.T) {
	be, rt, _, _ := cloudBuildEnv(t)
	be.submit(be.buildDoc("c12", be.commits[1]))
	stop := be.startDaemon()
	be.await("the step is running", func() bool {
		j := be.job("c12")
		return len(rt.Submissions()) == 1 && len(j.Run.Steps) > 1 && j.Run.Steps[1].Outcome == domain.OutcomeRunning
	}, stop)
	be.svc.StopDaemon(true)
	stop()
	eq(t, "step", be.job("c12").Run.Steps[1].Outcome, domain.OutcomeInterrupted)

	// the pool is removed from this node's configuration
	be.steps = &steprun.Mux{Base: be.cmds, Remote: map[string]*steprun.RemoteRunner{}}
	be.build()
	be.run(be.is("c12", domain.JobFailed), nil)
	j := be.job("c12")
	eq(t, "error", j.Error, domain.CodeCloudPoolNotBrokered)
	if len(be.cmds.all()) != 0 {
		t.Errorf("a cloud step fell through to the local runner")
	}
}

// A cloud job that recovery finishes (cancelled while no daemon ran) has its task
// terminated and its stage directory removed beside the lane.
func TestCloudBuildRecoveryEndsTaskBesideLane(t *testing.T) {
	be, rt, st, rr := cloudBuildEnv(t)
	task := steprun.CloudTaskName(rr.ClusterID, "c13")
	be.submit(be.buildDoc("c13", be.commits[1]))
	stop := be.startDaemon()
	be.await("the step is running", func() bool {
		j := be.job("c13")
		return len(rt.Submissions()) == 1 && len(j.Run.Steps) > 1 && j.Run.Steps[1].Outcome == domain.OutcomeRunning
	}, stop)
	be.svc.StopDaemon(true)
	stop()
	if _, err := be.svc.Cancel(context.Background(), "c13"); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	// the stop ended the first task: a second, still running task with staged objects
	// stands for one the stop could not reach
	live := task + "-live"
	spec := rt.Submissions()[0]
	spec.ID = live
	if _, err := rt.Run(context.Background(), spec); err != nil {
		t.Fatalf("seed task: %v", err)
	}
	_ = rt.Start(live)
	j := be.job("c13")
	j.Run.Build.CloudTask = live
	if err := be.store.UpdateJob(context.Background(), j); err != nil {
		t.Fatalf("store: %v", err)
	}
	b := []byte("staged")
	_ = st.Upload(context.Background(), rr.JobPrefix(live)+"src.tar.zst", bytes.NewReader(b), int64(len(b)))
	stage := filepath.Join(be.cfg.ResultsRoot, "c13", "stage")
	_ = os.MkdirAll(stage, 0o700)
	be.build()
	terminated := func() bool {
		for _, k := range st.Keys() {
			if strings.HasPrefix(k, rr.JobPrefix(live)) {
				return false
			}
		}
		for _, tk := range rt.Tasks() {
			if tk.Spec.ID == live && tk.Exit != nil {
				return true
			}
		}
		return false
	}
	gone := func() bool { _, err := os.Stat(stage); return os.IsNotExist(err) }
	be.run(func() bool { return be.job("c13").State == domain.JobCancelled && terminated() && gone() }, nil)
}
