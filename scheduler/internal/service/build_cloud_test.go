package service_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
		Poll: time.Millisecond, AdoptWait: 50 * time.Millisecond}
	be.steps = &steprun.Mux{Base: be.cmds, Remote: map[string]*steprun.RemoteRunner{"test": rr}}
	be.build()
	return be, rt, st, rr
}

// driveTask plays the stager: once the task exists it reports every step with exit code
// codes[i] and ends the task.
func driveTask(t *testing.T, rt *cloudfake.Runtime, st *cloudfake.Store, rr *steprun.RemoteRunner, task string, codes []int) {
	t.Helper()
	outDir := t.TempDir()
	go func() {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if len(rt.Submissions()) > 0 {
				break
			}
			time.Sleep(time.Millisecond)
		}
		_ = rt.Start(task)
		_ = rt.AppendLog(task, "hello from the cloud")
		ctx := context.Background()
		last := 0
		for i, c := range codes {
			b := []byte(`{"exit":` + string(rune('0'+c)) + `}`)
			_ = st.Upload(ctx, rr.JobPrefix(task)+"steps/"+string(rune('0'+i))+".json", bytes.NewReader(b), int64(len(b)))
			last = c
			time.Sleep(5 * time.Millisecond)
		}
		if last == 0 {
			// the stager's outputs: the profile's artifact glob target/release/{package}
			_ = os.MkdirAll(filepath.Join(outDir, "target", "release"), 0o700)
			_ = os.WriteFile(filepath.Join(outDir, "target", "release", "cli"), []byte("cloud-built-bin!"), 0o600)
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
