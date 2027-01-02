package steprun

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/internal/cloudstage"
	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cloud/cloudfake"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// fakeClock is a mutex-guarded clock the remote runner's Sleep advances.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Now()} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type remoteFixture struct {
	clock *fakeClock
	rt    *cloudfake.Runtime
	store *cloudfake.Store
	r     *RemoteRunner
	dir   string
}

const testPool = "gpu-a"

func newRemoteFixture(t *testing.T) *remoteFixture {
	t.Helper()
	clk := newFakeClock()
	rt := cloudfake.NewRuntime(testPool, cloudfake.WithClock(clk.Now))
	store := cloudfake.NewStore(cloudfake.WithStoreClock(clk.Now))
	r := &RemoteRunner{
		Pool:        testPool,
		Runtime:     rt,
		Store:       store,
		Prefix:      "nexus",
		ClusterID:   "cluster1",
		StagerImage: "stager:1",
		Poll:        time.Millisecond,
		AdoptWait:   time.Minute,
		LogGrace:    20 * time.Millisecond,
		Now:         clk.Now,
		Sleep: func(ctx context.Context, d time.Duration) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			clk.Advance(d)
			time.Sleep(100 * time.Microsecond)
			return ctx.Err()
		},
	}
	return &remoteFixture{clock: clk, rt: rt, store: store, r: r, dir: t.TempDir()}
}

func (f *remoteFixture) command(t *testing.T, step int) domain.StepCommand {
	t.Helper()
	src := filepath.Join(f.dir, "src")
	if err := os.MkdirAll(src, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	task := CloudTaskName("cluster1", "job-1")
	return domain.StepCommand{
		Image:      "builder:1",
		Runtime:    string(rootdomain.CloudRuntimeKind(testPool)),
		JobID:      "job-1",
		StepIndex:  step,
		LogPath:    filepath.Join(f.dir, "step.log"),
		StatusPath: filepath.Join(f.dir, "status", "step.json"),
		Remote: &domain.RemotePlan{
			TaskName:  task,
			Steps:     []domain.RemoteStep{{Name: "build", Argv: []string{"make"}}, {Name: "test", Argv: []string{"make", "test"}}},
			Timeout:   time.Hour,
			SourceDir: src,
		},
	}
}

func waitDone(t *testing.T, p domain.StepProcess) {
	t.Helper()
	select {
	case <-p.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("step did not finish")
	}
}

func notDoneYet(t *testing.T, p domain.StepProcess) {
	t.Helper()
	select {
	case <-p.Done():
		t.Fatalf("step finished early with exit %d", p.ExitCode())
	case <-time.After(20 * time.Millisecond):
	}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCloudUnitRoundTrip(t *testing.T) {
	task := CloudTaskName("cluster-id-long", "job/1:x")
	if task != "nexus-cluster--job-1-x" {
		t.Fatalf("task name = %q", task)
	}
	if long := CloudTaskName("c", strings.Repeat("a", 300)); len(long) != 128 {
		t.Fatalf("long task name length = %d", len(long))
	}
	unit := CloudUnit("pool-1", task, 3)
	if !IsCloudUnit(unit) {
		t.Fatalf("%q not a cloud unit", unit)
	}
	pool, gotTask, step, err := ParseCloudUnit(unit)
	if err != nil || pool != "pool-1" || gotTask != task || step != 3 {
		t.Fatalf("parse = %q %q %d %v", pool, gotTask, step, err)
	}
	for _, bad := range []string{
		"nexus-job.service", "cloud:", "cloud:/task#0", "cloud:pool", "cloud:pool/task",
		"cloud:pool/#1", "cloud:pool/task#x", "cloud:pool/task#-1", "cloud:pool/task#",
	} {
		if _, _, _, err := ParseCloudUnit(bad); err == nil {
			t.Errorf("ParseCloudUnit(%q) succeeded", bad)
		}
	}
	if IsCloudUnit("nexus-step.service") {
		t.Error("local unit reported as cloud")
	}
}

func TestRemoteStartStagesAndSubmitsOnce(t *testing.T) {
	f := newRemoteFixture(t)
	c := f.command(t, 0)
	p, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Stop(context.Background())
	prefix := f.r.JobPrefix(c.Remote.TaskName)
	if prefix != "nexus/cluster1/"+c.Remote.TaskName+"/" {
		t.Fatalf("prefix = %q", prefix)
	}
	for _, k := range []string{stageSource, stageManifest} {
		if _, ok := f.store.Get(prefix + k); !ok {
			t.Fatalf("%s not staged; keys %v", k, f.store.Keys())
		}
	}
	// The manifest is the stager's own type: its strict decoder (unknown fields refused,
	// nonce required) accepts it.
	mb, _ := f.store.Get(prefix + stageManifest)
	m, err := cloudstage.DecodeManifest(bytes.NewReader(mb))
	if err != nil {
		t.Fatalf("stager refuses the manifest: %v\n%s", err, mb)
	}
	if m.Version != 1 || m.Job != "job-1" || m.TaskName != c.Remote.TaskName || len(m.Steps) != 2 || m.Source.SHA256 == "" || m.Nonce == "" {
		t.Fatalf("manifest = %+v", m)
	}
	if m.Steps[0].TimeoutS != 3600 || m.Steps[0].StatusUpload.Method == "" {
		t.Fatalf("step 0 = %+v", m.Steps[0])
	}
	// The staged source unpacks to the checkout.
	src, _ := f.store.Get(prefix + stageSource)
	out := t.TempDir()
	if err := UnpackArchive(bytes.NewReader(src), out, 1<<20); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(out, "main.go")); err != nil || string(b) != "package main\n" {
		t.Fatalf("unpacked source = %q %v", b, err)
	}
	subs := f.rt.Submissions()
	if len(subs) != 1 {
		t.Fatalf("submissions = %d", len(subs))
	}
	spec := subs[0]
	if spec.ID != c.Remote.TaskName || spec.Init == nil || spec.Init.Image != "stager:1" || spec.Labels["nexus.job"] != "job-1" {
		t.Fatalf("spec = %+v", spec)
	}
	// The stager image's ENTRYPOINT is the binary; the command is its arguments.
	if got := strings.Join(spec.Init.Command, " "); got != "init" {
		t.Fatalf("init command = %q", got)
	}
	if got := p.Handle().Unit; got != CloudUnit(testPool, c.Remote.TaskName, 0) {
		t.Fatalf("unit = %q", got)
	}

	// A second Start of step 0 adopts the existing task.
	p2, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Stop(context.Background())
	if n := len(f.rt.Submissions()); n != 1 {
		t.Fatalf("submissions after adopt = %d", n)
	}
}

func TestRemoteStartWithoutStagerImageHasNoInit(t *testing.T) {
	f := newRemoteFixture(t)
	f.r.StagerImage = ""
	p, err := f.r.Start(context.Background(), f.command(t, 0))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Stop(context.Background())
	if subs := f.rt.Submissions(); len(subs) != 1 || subs[0].Init != nil {
		t.Fatalf("submissions = %+v", subs)
	}
}

func TestRemoteStartRefusesBadCommands(t *testing.T) {
	f := newRemoteFixture(t)
	ctx := context.Background()
	c := f.command(t, 0)
	noPlan := c
	noPlan.Remote = nil
	otherPool := c
	otherPool.Runtime = string(rootdomain.CloudRuntimeKind("other"))
	outside := c
	outside.StepIndex = 5
	for name, cmd := range map[string]domain.StepCommand{"no plan": noPlan, "other pool": otherPool, "outside": outside} {
		if _, err := f.r.Start(ctx, cmd); err == nil {
			t.Errorf("%s: Start succeeded", name)
		}
	}
	// A later step whose task is missing is lost at once.
	if _, err := f.r.Start(ctx, f.command(t, 1)); err == nil || !strings.Contains(err.Error(), ReasonCloudLost) {
		t.Errorf("step 1 without task: %v", err)
	}
	if n := len(f.rt.Submissions()); n != 0 {
		t.Fatalf("submissions = %d", n)
	}
}

func TestRemoteStepFinishesOnStepObject(t *testing.T) {
	f := newRemoteFixture(t)
	c := f.command(t, 0)
	p, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.rt.Start(c.Remote.TaskName); err != nil {
		t.Fatal(err)
	}
	notDoneYet(t, p)
	body := []byte(`{"index":0,"exit_code":3,"error":"exit status 3"}`)
	key := f.r.JobPrefix(c.Remote.TaskName) + "steps/0.json"
	if err := f.store.Upload(context.Background(), key, bytes.NewReader(body), int64(len(body))); err != nil {
		t.Fatal(err)
	}
	waitDone(t, p)
	if p.ExitCode() != 3 || p.(*remoteProc).Detail() != "exit status 3" {
		t.Fatalf("exit = %d detail = %q", p.ExitCode(), p.(*remoteProc).Detail())
	}
	st, ok := readStatus(c.StatusPath)
	if !ok || st.Exit != 3 || st.Error != "exit status 3" {
		t.Fatalf("status file = %+v %v", st, ok)
	}

	// Step 1 binds to the same task and finishes on its own object.
	c1 := f.command(t, 1)
	p1, err := f.r.Start(context.Background(), c1)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(f.rt.Submissions()); n != 1 {
		t.Fatalf("submissions = %d", n)
	}
	body = []byte(`{"index":1,"exit_code":0}`)
	key = f.r.JobPrefix(c.Remote.TaskName) + "steps/1.json"
	if err := f.store.Upload(context.Background(), key, bytes.NewReader(body), int64(len(body))); err != nil {
		t.Fatal(err)
	}
	waitDone(t, p1)
	if p1.ExitCode() != 0 {
		t.Fatalf("step 1 exit = %d", p1.ExitCode())
	}
}

func TestRemoteTaskExitWithoutStepObject(t *testing.T) {
	t.Run("oom", func(t *testing.T) {
		f := newRemoteFixture(t)
		c := f.command(t, 0)
		p, err := f.r.Start(context.Background(), c)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.rt.Finish(c.Remote.TaskName, rootdomain.ExitRecord{ExitCode: 137, OOMKilled: true}); err != nil {
			t.Fatal(err)
		}
		waitDone(t, p)
		rp := p.(*remoteProc)
		if p.ExitCode() != 137 || !rp.OOMKilled() || rp.Reason() != ReasonClaimExceeded {
			t.Fatalf("exit=%d oom=%v reason=%q", p.ExitCode(), rp.OOMKilled(), rp.Reason())
		}
		if st, ok := readStatus(c.StatusPath); !ok || st.Exit != 137 || !st.OOMKill || st.Reason != ReasonClaimExceeded {
			t.Fatalf("status file = %+v %v", st, ok)
		}
	})
	t.Run("exit 0 without report", func(t *testing.T) {
		f := newRemoteFixture(t)
		c := f.command(t, 0)
		p, err := f.r.Start(context.Background(), c)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.rt.Finish(c.Remote.TaskName, rootdomain.ExitRecord{ExitCode: 0}); err != nil {
			t.Fatal(err)
		}
		waitDone(t, p)
		if p.ExitCode() != 1 {
			t.Fatalf("exit = %d", p.ExitCode())
		}
	})
}

func TestRemoteAttachNeverSubmits(t *testing.T) {
	t.Run("missing task is lost", func(t *testing.T) {
		f := newRemoteFixture(t)
		f.r.AdoptWait = 20 * time.Millisecond
		task := CloudTaskName("cluster1", "job-1")
		h := domain.StepHandle{Unit: CloudUnit(testPool, task, 0), Status: filepath.Join(f.dir, "step.json")}
		p, state := f.r.Attach(context.Background(), h)
		if state != domain.StepRunning {
			t.Fatalf("state = %v", state)
		}
		waitDone(t, p)
		if p.ExitCode() != ExitCloudLost || p.(*remoteProc).Reason() != ReasonCloudLost {
			t.Fatalf("exit=%d reason=%q", p.ExitCode(), p.(*remoteProc).Reason())
		}
		if n := len(f.rt.Submissions()); n != 0 {
			t.Fatalf("submissions = %d", n)
		}
		if st, ok := readStatus(h.Status); !ok || st.Reason != ReasonCloudLost {
			t.Fatalf("status file = %+v %v", st, ok)
		}
	})
	t.Run("lagging task is adopted", func(t *testing.T) {
		f := newRemoteFixture(t)
		f.r.AdoptWait = time.Second
		task := CloudTaskName("cluster1", "job-1")
		f.rt.InjectTask(rootdomain.WorkloadSpec{ID: task, Runtime: rootdomain.CloudRuntimeKind(testPool), Image: "builder:1"})
		f.rt.HideUntil(task, f.clock.Now().Add(20*time.Millisecond))
		h := domain.StepHandle{Unit: CloudUnit(testPool, task, 0), Status: filepath.Join(f.dir, "step.json")}
		p, state := f.r.Attach(context.Background(), h)
		if state != domain.StepRunning {
			t.Fatalf("state = %v", state)
		}
		// Past the hiding but well inside the adopt wait, the step still runs.
		start := f.clock.Now()
		eventually(t, "clock past hiding", func() bool { return f.clock.Now().After(start.Add(50 * time.Millisecond)) })
		notDoneYet(t, p)
		if err := f.rt.Finish(task, rootdomain.ExitRecord{ExitCode: 2}); err != nil {
			t.Fatal(err)
		}
		waitDone(t, p)
		if p.ExitCode() != 2 {
			t.Fatalf("exit = %d", p.ExitCode())
		}
		if n := len(f.rt.Submissions()); n != 1 { // the injected one only
			t.Fatalf("submissions = %d", n)
		}
	})
	t.Run("finished status file", func(t *testing.T) {
		f := newRemoteFixture(t)
		status := filepath.Join(f.dir, "step.json")
		if err := writeStatusFile(status, Status{Exit: 4}); err != nil {
			t.Fatal(err)
		}
		h := domain.StepHandle{Unit: CloudUnit(testPool, "t", 0), Status: status}
		p, state := f.r.Attach(context.Background(), h)
		if state != domain.StepFinished {
			t.Fatalf("state = %v", state)
		}
		waitDone(t, p)
		if p.ExitCode() != 4 {
			t.Fatalf("exit = %d", p.ExitCode())
		}
		p.Stop(context.Background()) // no runner: must not panic
	})
	t.Run("bad unit", func(t *testing.T) {
		f := newRemoteFixture(t)
		if _, state := f.r.Attach(context.Background(), domain.StepHandle{Unit: "nexus.service"}); state != domain.StepGone {
			t.Fatalf("state = %v", state)
		}
	})
}

// stagedNonce is the marker nonce of the manifest staged for task.
func (f *remoteFixture) stagedNonce(t *testing.T, task string) string {
	t.Helper()
	mb, ok := f.store.Get(f.r.JobPrefix(task) + stageManifest)
	if !ok {
		t.Fatal("no manifest staged")
	}
	m, err := cloudstage.DecodeManifest(bytes.NewReader(mb))
	if err != nil {
		t.Fatal(err)
	}
	return m.Nonce
}

// The task's one log stream is split by the stager's markers: each step's log holds only
// its own lines, without the markers; lines outside every step and forged markers with
// another nonce are not taken for markers.
func TestRemoteLogPump(t *testing.T) {
	f := newRemoteFixture(t)
	c := f.command(t, 0)
	p, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	task := c.Remote.TaskName
	nonce := f.stagedNonce(t, task)
	forged := cloudstage.MarkerLine(strings.Repeat("0", 32), cloudstage.MarkerEnd, 0, 0)
	if err := f.rt.AppendLog(task, "nexus-stager: before",
		cloudstage.MarkerLine(nonce, cloudstage.MarkerStart, 0, 0), "hello", forged, "world"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "log lines", func() bool {
		b, _ := os.ReadFile(c.LogPath)
		return string(b) == "hello\n"+forged+"\nworld\n"
	})
	if err := f.rt.AppendLog(task, "bye", cloudstage.MarkerLine(nonce, cloudstage.MarkerEnd, 0, 1),
		cloudstage.MarkerLine(nonce, cloudstage.MarkerStart, 1, 0), "step one"); err != nil {
		t.Fatal(err)
	}
	if err := f.rt.Finish(task, rootdomain.ExitRecord{ExitCode: 1}); err != nil {
		t.Fatal(err)
	}
	waitDone(t, p)
	b, _ := os.ReadFile(c.LogPath)
	if string(b) != "hello\n"+forged+"\nworld\nbye\n" {
		t.Fatalf("log = %q", b)
	}
	if cur := p.(*remoteProc).LogCursor(); cur != "9" {
		t.Fatalf("cursor = %q", cur)
	}

	// Step 1, watched by a daemon that did not stage the task (an Attach after a
	// restart), reads the nonce back from the staged manifest.
	r2 := &RemoteRunner{Pool: f.r.Pool, Runtime: f.r.Runtime, Store: f.r.Store, Prefix: f.r.Prefix, ClusterID: f.r.ClusterID,
		Poll: f.r.Poll, AdoptWait: f.r.AdoptWait, Now: f.r.Now, Sleep: f.r.Sleep}
	// Attach keeps the log beside the status file: <name>.log for <name>.status.json.
	status1 := filepath.Join(f.dir, "status", "step1.status.json")
	p1, state := r2.Attach(context.Background(), domain.StepHandle{Unit: CloudUnit(testPool, task, 1), Status: status1})
	if state != domain.StepRunning {
		t.Fatalf("attach state = %v", state)
	}
	waitDone(t, p1)
	if b, _ := os.ReadFile(filepath.Join(f.dir, "status", "step1.log")); string(b) != "step one\n" {
		t.Fatalf("step 1 log = %q", b)
	}
}

// A task whose manifest is gone has no nonce: its whole log stream is kept.
func TestRemoteLogPumpWithoutManifestKeepsEverything(t *testing.T) {
	f := newRemoteFixture(t)
	task := CloudTaskName("cluster1", "job-1")
	f.rt.InjectTask(rootdomain.WorkloadSpec{ID: task, Runtime: f.r.kind()})
	if err := f.rt.AppendLog(task, "a", "b"); err != nil {
		t.Fatal(err)
	}
	if err := f.rt.Finish(task, rootdomain.ExitRecord{ExitCode: 2, Error: "boom"}); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(f.dir, "s.log")
	p := f.r.watch(domain.StepHandle{Unit: CloudUnit(testPool, task, 0)}, task, 0, logPath, time.Time{}, false)
	waitDone(t, p)
	if b, _ := os.ReadFile(logPath); string(b) != "a\nb\n" {
		t.Fatalf("log = %q", b)
	}
}

func TestDecodeStepStatus(t *testing.T) {
	for name, tc := range map[string]struct {
		in   cloudstage.StepStatus
		want Status
	}{
		"ok":                 {cloudstage.StepStatus{ExitCode: 0}, Status{}},
		"failed":             {cloudstage.StepStatus{ExitCode: 2, Error: "exit status 2"}, Status{Exit: 2, Error: "exit status 2"}},
		"timeout":            {cloudstage.StepStatus{ExitCode: 124, TimedOut: true, Error: "step timed out after 1m0s"}, Status{Exit: 124, Timeout: true, Reason: rootdomain.ExitReasonTimeLimit, Error: "step timed out after 1m0s"}},
		"oom":                {cloudstage.StepStatus{ExitCode: 137, OOMHint: true, Error: "signal: killed"}, Status{Exit: 137, OOMKill: true, Reason: ReasonClaimExceeded, Error: "signal: killed"}},
		"interrupted":        {cloudstage.StepStatus{ExitCode: 143, Interrupted: true, Signal: "SIGTERM", Error: "x"}, Status{Exit: 143, Reason: ReasonCloudInterrupted, Error: "x"}},
		"interrupted killed": {cloudstage.StepStatus{ExitCode: 137, Interrupted: true, OOMHint: true}, Status{Exit: 137, Reason: ReasonCloudInterrupted}},
		"interrupted exit 0": {cloudstage.StepStatus{ExitCode: 0, Interrupted: true}, Status{Exit: 143, Reason: ReasonCloudInterrupted}},
	} {
		b, _ := json.Marshal(tc.in)
		got, ok := decodeStepStatus(b)
		if !ok || got != tc.want {
			t.Errorf("%s: got %+v %v, want %+v", name, got, ok, tc.want)
		}
	}
	if _, ok := decodeStepStatus([]byte("not json")); ok {
		t.Error("garbage decoded")
	}
}

// A task that ends without a step object carries the provider's error into the step.
// An interrupted step ends failed with cloud_interrupted, not as out of memory, and a
// daemon that attaches later reads the same from the status file.
func TestRemoteInterruptedStep(t *testing.T) {
	f := newRemoteFixture(t)
	c := f.command(t, 0)
	p, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(cloudstage.StepStatus{ExitCode: 137, Interrupted: true, Signal: "SIGTERM", Error: "the task was interrupted by SIGTERM"})
	f.store.Put(f.r.JobPrefix(c.Remote.TaskName)+stepKey(0), b)
	waitDone(t, p)
	again, state := f.r.Attach(context.Background(), p.Handle())
	if state != domain.StepFinished {
		t.Fatalf("attach state = %v", state)
	}
	for _, p := range []domain.StepProcess{p, again} {
		rp := p.(*remoteProc)
		if rp.ExitCode() != 137 || rp.Reason() != ReasonCloudInterrupted || rp.OOMKilled() || rp.Detail() != "the task was interrupted by SIGTERM" {
			t.Fatalf("exit %d reason %q oom %v detail %q", rp.ExitCode(), rp.Reason(), rp.OOMKilled(), rp.Detail())
		}
	}
}

func TestRemoteTaskExitErrorReachesStep(t *testing.T) {
	f := newRemoteFixture(t)
	c := f.command(t, 0)
	p, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.rt.Finish(c.Remote.TaskName, rootdomain.ExitRecord{ExitCode: 1, Error: "Task failed to start: stager init exited 70"}); err != nil {
		t.Fatal(err)
	}
	waitDone(t, p)
	rp := p.(*remoteProc)
	if p.ExitCode() != 1 || rp.Detail() != "Task failed to start: stager init exited 70" {
		t.Fatalf("exit = %d detail = %q", p.ExitCode(), rp.Detail())
	}
	if st, ok := readStatus(c.StatusPath); !ok || st.Error != rp.Detail() {
		t.Fatalf("status file = %+v", st)
	}
	// An attach to the finished step keeps the detail.
	p2, state := f.r.Attach(context.Background(), p.Handle())
	if state != domain.StepFinished || p2.(*remoteProc).Detail() != rp.Detail() {
		t.Fatalf("attach = %v %q", state, p2.(*remoteProc).Detail())
	}
}

func TestRemoteStopTerminatesTask(t *testing.T) {
	f := newRemoteFixture(t)
	c := f.command(t, 0)
	p, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.rt.Start(c.Remote.TaskName); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p.Stop(ctx)
	waitDone(t, p)
	tasks := f.rt.Tasks()
	if len(tasks) != 1 || !tasks[0].Stopped {
		t.Fatalf("tasks = %+v", tasks)
	}
	if p.ExitCode() != cloudfake.StopExitCode {
		t.Fatalf("exit = %d", p.ExitCode())
	}
}

func TestRemoteCancelQueuedAndCleanup(t *testing.T) {
	f := newRemoteFixture(t)
	ctx := context.Background()
	queued := CloudTaskName("cluster1", "job-q")
	running := CloudTaskName("cluster1", "job-r")
	kind := rootdomain.CloudRuntimeKind(testPool)
	f.rt.InjectTask(rootdomain.WorkloadSpec{ID: queued, Runtime: kind, Image: "i"})
	f.rt.InjectTask(rootdomain.WorkloadSpec{ID: running, Runtime: kind, Image: "i"})
	if err := f.rt.Start(running); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.r.CancelQueued(ctx, queued); err != nil || !ok {
		t.Fatalf("cancel queued = %v %v", ok, err)
	}
	if ok, err := f.r.CancelQueued(ctx, running); err != nil || ok {
		t.Fatalf("cancel running = %v %v", ok, err)
	}
	if ok, err := f.r.CancelQueued(ctx, "missing"); err != nil || ok {
		t.Fatalf("cancel missing = %v %v", ok, err)
	}
	for _, tk := range f.rt.Tasks() {
		if tk.Name == queued && !tk.Stopped {
			t.Error("queued task not stopped")
		}
		if tk.Name == running && tk.Stopped {
			t.Error("running task stopped")
		}
	}

	f.store.Put(f.r.JobPrefix(queued)+"manifest.json", []byte("{}"))
	f.store.Put(f.r.JobPrefix(queued)+"steps/0.json", []byte("{}"))
	f.store.Put(f.r.JobPrefix(running)+"manifest.json", []byte("{}"))
	if err := f.r.Cleanup(ctx, queued); err != nil {
		t.Fatal(err)
	}
	keys := f.store.Keys()
	if len(keys) != 1 || !strings.HasPrefix(keys[0], f.r.JobPrefix(running)) {
		t.Fatalf("keys after cleanup = %v", keys)
	}
}

// stubRunner is a base StepRunner that records what reached it.
type stubRunner struct {
	started  []domain.StepCommand
	attached []domain.StepHandle
	detached bool
}

type stubProc struct{ done chan struct{} }

func (s *stubProc) PID() int                  { return 1 }
func (s *stubProc) Handle() domain.StepHandle { return domain.StepHandle{} }
func (s *stubProc) Done() <-chan struct{}     { return s.done }
func (s *stubProc) ExitCode() int             { return 0 }
func (s *stubProc) Stop(context.Context)      {}

func (s *stubRunner) Start(_ context.Context, c domain.StepCommand) (domain.StepProcess, error) {
	s.started = append(s.started, c)
	return &stubProc{done: make(chan struct{})}, nil
}

func (s *stubRunner) Attach(_ context.Context, h domain.StepHandle) (domain.StepProcess, domain.AttachState) {
	s.attached = append(s.attached, h)
	return &stubProc{done: make(chan struct{})}, domain.StepRunning
}

func (s *stubRunner) Detached() bool                               { return s.detached }
func (s *stubRunner) KillOrphan(context.Context, int, string) bool { return true }

func TestMuxRoutes(t *testing.T) {
	f := newRemoteFixture(t)
	base := &stubRunner{detached: false}
	m := &Mux{Base: base, Remote: map[string]*RemoteRunner{testPool: f.r}}
	ctx := context.Background()

	if _, err := m.Start(ctx, domain.StepCommand{Argv: []string{"true"}, Runtime: "podman"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(ctx, domain.StepCommand{Argv: []string{"true"}}); err != nil {
		t.Fatal(err)
	}
	if len(base.started) != 2 {
		t.Fatalf("base started = %d", len(base.started))
	}

	c := f.command(t, 0)
	p, err := m.Start(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Stop(ctx)
	if len(base.started) != 2 || len(f.rt.Submissions()) != 1 {
		t.Fatalf("cloud step routed wrong: base=%d subs=%d", len(base.started), len(f.rt.Submissions()))
	}
	if m.RemoteFor(c.Runtime) != f.r || m.RemoteFor("podman") != nil {
		t.Fatal("RemoteFor routed wrong")
	}

	unknown := c
	unknown.Runtime = string(rootdomain.CloudRuntimeKind("nope"))
	if _, err := m.Start(ctx, unknown); domain.ReasonOf(err) != domain.CodeCloudPoolNotBrokered {
		t.Fatalf("unknown pool: %v", err)
	}

	// Attach: cloud units go to the pool's runner, others to base.
	status := filepath.Join(f.dir, "done.json")
	if err := writeStatusFile(status, Status{Exit: 7}); err != nil {
		t.Fatal(err)
	}
	ap, state := m.Attach(ctx, domain.StepHandle{Unit: CloudUnit(testPool, c.Remote.TaskName, 0), Status: status})
	if state != domain.StepFinished || ap.ExitCode() != 7 || len(base.attached) != 0 {
		t.Fatalf("cloud attach: state=%v base=%d", state, len(base.attached))
	}
	if _, state := m.Attach(ctx, domain.StepHandle{Unit: CloudUnit("nope", "t", 0)}); state != domain.StepGone {
		t.Fatalf("unknown pool attach state = %v", state)
	}
	if _, state := m.Attach(ctx, domain.StepHandle{Unit: "cloud:broken"}); state != domain.StepGone {
		t.Fatalf("bad cloud unit attach state = %v", state)
	}
	if _, state := m.Attach(ctx, domain.StepHandle{Unit: "nexus-step.service"}); state != domain.StepRunning || len(base.attached) != 1 {
		t.Fatalf("local attach: state=%v base=%d", state, len(base.attached))
	}

	if m.Detached() {
		t.Fatal("Detached not base's")
	}
	base.detached = true
	if !m.Detached() {
		t.Fatal("Detached not base's")
	}
	base.detached = false
	if !domain.DetachedFor(m, c) {
		t.Fatal("cloud step not detached")
	}
	if domain.DetachedFor(m, domain.StepCommand{Runtime: "podman"}) {
		t.Fatal("local step detached with a non-detached base")
	}
	if m.KillOrphan(ctx, 0, "x") || !m.KillOrphan(ctx, 5, "x") {
		t.Fatal("KillOrphan routing wrong")
	}
}

// zstdTar builds a zstd tar from entries, for malicious-archive tests.
func zstdTar(t *testing.T, entries ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for _, h := range entries {
		h := h
		body := []byte(nil)
		if h.Typeflag == tar.TypeReg {
			body = bytes.Repeat([]byte("x"), int(h.Size))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestArchivePackUnpackRoundTrip(t *testing.T) {
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "a", "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"top.txt": "top", "a/b/deep.txt": "deep", "a/mid.txt": "mid"}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(src, filepath.FromSlash(name)), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	sum, err := PackDir(src, &buf, 1<<20)
	if err != nil || len(sum) != 64 {
		t.Fatalf("pack = %q %v", sum, err)
	}
	dst := t.TempDir()
	if err := UnpackArchive(bytes.NewReader(buf.Bytes()), dst, 1<<20); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		b, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(name)))
		if err != nil || string(b) != body {
			t.Errorf("%s = %q %v", name, b, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(dst, "link")); !os.IsNotExist(err) {
		t.Errorf("symlink was packed: %v", err)
	}
	// The pack cap is enforced.
	if _, err := PackDir(src, &bytes.Buffer{}, 8); !errors.Is(err, ErrArchiveTooLarge) {
		t.Errorf("pack over cap: %v", err)
	}
}

func TestArchiveUnpackRefusesMalicious(t *testing.T) {
	cases := map[string][]tar.Header{
		"dotdot":    {{Name: "../x", Typeflag: tar.TypeReg, Size: 1, Mode: 0o600}},
		"dotdotmid": {{Name: "a/../../x", Typeflag: tar.TypeReg, Size: 1, Mode: 0o600}},
		"absolute":  {{Name: "/tmp/x", Typeflag: tar.TypeReg, Size: 1, Mode: 0o600}},
		"symlink":   {{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "/etc", Mode: 0o777}},
		"hardlink":  {{Name: "h", Typeflag: tar.TypeLink, Linkname: "/etc/passwd", Mode: 0o600}},
		"over cap":  {{Name: "a", Typeflag: tar.TypeReg, Size: 60, Mode: 0o600}, {Name: "b", Typeflag: tar.TypeReg, Size: 60, Mode: 0o600}},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dst := filepath.Join(parent, "out")
			if err := os.Mkdir(dst, 0o700); err != nil {
				t.Fatal(err)
			}
			err := UnpackArchive(bytes.NewReader(zstdTar(t, entries...)), dst, 100)
			if err == nil {
				t.Fatal("unpack succeeded")
			}
			if name == "over cap" && !errors.Is(err, ErrArchiveTooLarge) {
				t.Fatalf("err = %v", err)
			}
			if _, err := os.Lstat(filepath.Join(parent, "x")); !os.IsNotExist(err) {
				t.Fatal("file written outside the directory")
			}
		})
	}
	// Exactly at the cap is fine.
	dst := t.TempDir()
	if err := UnpackArchive(bytes.NewReader(zstdTar(t, tar.Header{Name: "a", Typeflag: tar.TypeReg, Size: 100, Mode: 0o600})), dst, 100); err != nil {
		t.Fatalf("at cap: %v", err)
	}
}

func TestRemoteCollectOutputs(t *testing.T) {
	f := newRemoteFixture(t)
	ctx := context.Background()
	task := CloudTaskName("cluster1", "job-1")

	// No outputs is not an error.
	if err := f.r.CollectOutputs(ctx, task, filepath.Join(f.dir, "none")); err != nil {
		t.Fatal(err)
	}

	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "result.bin"), bytes.Repeat([]byte("r"), 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := PackDir(src, &buf, 1<<20); err != nil {
		t.Fatal(err)
	}
	f.store.Put(f.r.JobPrefix(task)+stageOutputs, buf.Bytes())
	out := filepath.Join(f.dir, "out")
	if err := f.r.CollectOutputs(ctx, task, out); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(out, "result.bin")); err != nil || len(b) != 4096 {
		t.Fatalf("output = %d bytes %v", len(b), err)
	}

	// Over the cap (compressed archive bigger than MaxOutputBytes) fails.
	f.r.MaxOutputBytes = 16
	if err := f.r.CollectOutputs(ctx, task, filepath.Join(f.dir, "out2")); err == nil || !strings.Contains(err.Error(), ReasonCloudStaging) {
		t.Fatalf("over cap download: %v", err)
	}
	// Archive fits but its content exceeds the cap: the unpacker stops.
	f.r.MaxOutputBytes = int64(buf.Len()) + 1
	if err := f.r.CollectOutputs(ctx, task, filepath.Join(f.dir, "out3")); !errors.Is(err, ErrArchiveTooLarge) {
		t.Fatalf("over cap content: %v", err)
	}
}

// spoolStore records whether archives are streamed to and from files.
type spoolStore struct {
	rootdomain.StagingStore
	mu    sync.Mutex
	files map[string]string // object name to the spool file's path
}

func (s *spoolStore) record(key string, v any) {
	if f, ok := v.(*os.File); ok {
		s.mu.Lock()
		s.files[filepath.Base(key)] = f.Name()
		s.mu.Unlock()
	}
}

func (s *spoolStore) Upload(ctx context.Context, key string, r io.Reader, size int64) error {
	s.record(key, r)
	return s.StagingStore.Upload(ctx, key, r, size)
}

func (s *spoolStore) Download(ctx context.Context, key string, w io.Writer, maxBytes int64) (int64, error) {
	s.record(key, w)
	return s.StagingStore.Download(ctx, key, w, maxBytes)
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("%s holds %v %v", dir, entries, err)
	}
}

func TestRemoteArchivesAreSpooledAndRemoved(t *testing.T) {
	f := newRemoteFixture(t)
	ss := &spoolStore{StagingStore: f.store, files: map[string]string{}}
	f.r.Store = ss
	f.r.SpoolDir = filepath.Join(f.dir, "spool")
	c := f.command(t, 0)
	c.Remote.StageDir = filepath.Join(f.dir, "stage")
	p, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Stop(context.Background())
	if got := ss.files[stageSource]; filepath.Dir(got) != c.Remote.StageDir {
		t.Fatalf("source spooled at %q", got)
	}
	assertEmptyDir(t, c.Remote.StageDir)

	// A stage directory inside the source is not used.
	c.Remote.StageDir = filepath.Join(c.Remote.SourceDir, "stage")
	if got := f.r.sourceSpoolDir(c.Remote); got != f.r.SpoolDir {
		t.Fatalf("spool dir = %q", got)
	}

	task := c.Remote.TaskName
	f.store.Put(f.r.JobPrefix(task)+stageOutputs, zstdTar(t, tar.Header{Name: "a", Typeflag: tar.TypeReg, Size: 3, Mode: 0o600}))
	if err := f.rt.Finish(task, rootdomain.ExitRecord{}); err != nil {
		t.Fatal(err)
	}
	if err := f.r.CollectOutputs(context.Background(), task, filepath.Join(f.dir, "out")); err != nil {
		t.Fatal(err)
	}
	if got := ss.files[stageOutputs]; filepath.Dir(got) != f.r.SpoolDir {
		t.Fatalf("outputs spooled at %q", got)
	}
	assertEmptyDir(t, f.r.SpoolDir)
}

func TestRemoteStopReturnsWhenTaskCannotBeStopped(t *testing.T) {
	f := newRemoteFixture(t)
	f.r.Runtime = stopFails{f.rt}
	p, err := f.r.Start(context.Background(), f.command(t, 0))
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	go func() {
		p.Stop(context.Background())
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop blocked")
	}
	waitDone(t, p)
	if p.ExitCode() != ExitCloudLost {
		t.Fatalf("exit = %d", p.ExitCode())
	}
}

type stopFails struct{ *cloudfake.Runtime }

func (stopFails) Stop(context.Context, string, time.Duration) error {
	return errors.New("provider unavailable")
}

func TestRemoteCloseCancelsWatches(t *testing.T) {
	f := newRemoteFixture(t)
	c := f.command(t, 0)
	p, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	f.r.Close()
	waitDone(t, p)
	if _, ok := readStatus(c.StatusPath); ok {
		t.Fatal("Close wrote a status file")
	}
	if tasks := f.rt.Tasks(); len(tasks) != 1 || tasks[0].Stopped {
		t.Fatalf("tasks = %+v", tasks)
	}
}

func TestRemoteStartResubmitsAtALaterStep(t *testing.T) {
	f := newRemoteFixture(t)
	c := f.command(t, 1)
	c.Remote.TaskName += "-r1"
	c.Remote.Resubmit = true
	p, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Stop(context.Background())
	if subs := f.rt.Submissions(); len(subs) != 1 || subs[0].ID != c.Remote.TaskName {
		t.Fatalf("submissions = %+v", subs)
	}
}

func TestMuxTerminateCloudStopsTasksInAnyState(t *testing.T) {
	f := newRemoteFixture(t)
	ctx := context.Background()
	kind := rootdomain.CloudRuntimeKind(testPool)
	base := CloudTaskName("cluster1", "job-t")
	resumed := base + "-r1"
	f.rt.InjectTask(rootdomain.WorkloadSpec{ID: base, Runtime: kind, Image: "i"})    // queued
	f.rt.InjectTask(rootdomain.WorkloadSpec{ID: resumed, Runtime: kind, Image: "i"}) // running
	if err := f.rt.Start(resumed); err != nil {
		t.Fatal(err)
	}
	m := &Mux{Base: &stubRunner{}, Remote: map[string]*RemoteRunner{testPool: f.r}}
	units := []string{CloudUnit(testPool, resumed, 1), resumed, "not-a-unit-task-missing"}
	if err := m.TerminateCloud(ctx, string(kind), "job-t", units); err != nil {
		t.Fatal(err)
	}
	for _, tk := range f.rt.Tasks() {
		if !tk.Stopped {
			t.Errorf("task %s not stopped", tk.Name)
		}
	}
}

// The stager's own lines right after a step's end marker (a failed upload of
// that step's status) stay in that step's log; other steps' lines do not.
func TestStepLogFilterKeepsTrailingStagerLines(t *testing.T) {
	const nonce = "0123456789abcdef"
	mk := func(kind string, i, exit int) string { return cloudstage.MarkerLine(nonce, kind, i, exit) + "\n" }
	stream := mk(cloudstage.MarkerStart, 0, 0) + "step0 out\n" + mk(cloudstage.MarkerEnd, 0, 0) +
		"nexus-stager: upload status of step 0: POST: HTTP 411\n" + "other noise\n" +
		mk(cloudstage.MarkerStart, 1, 0) + "step1 out\n" + "nexus-stager: not step 0's\n" + mk(cloudstage.MarkerEnd, 1, 0)
	f := stepLogFilter{nonce: nonce, known: true, step: 0}
	got := string(f.filter([]byte(stream)))
	if want := "step0 out\nnexus-stager: upload status of step 0: POST: HTTP 411\n"; got != want {
		t.Fatalf("step 0 log = %q, want %q", got, want)
	}
	if !f.ended {
		t.Fatal("end marker not seen")
	}
}

// A quick step's task can end, with its status object uploaded, before the
// provider's log service shows its lines. The step's log still gets them: the
// runner keeps reading until the end marker, not until the task has ended.
func TestRemoteLogDrainOutlivesTheTask(t *testing.T) {
	f := newRemoteFixture(t)
	f.r.LogGrace = time.Hour // fake time; the end marker ends the wait
	c := f.command(t, 0)
	p, err := f.r.Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	task := c.Remote.TaskName
	nonce := f.stagedNonce(t, task)
	st, _ := json.Marshal(cloudstage.StepStatus{Index: 0, ExitCode: 0})
	f.store.Put(f.r.JobPrefix(task)+stepKey(0), st)
	if err := f.rt.Finish(task, rootdomain.ExitRecord{ExitCode: 0}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // the lines show up after the task has ended
	if err := f.rt.AppendLog(task, cloudstage.MarkerLine(nonce, cloudstage.MarkerStart, 0, 0), "x86_64",
		cloudstage.MarkerLine(nonce, cloudstage.MarkerEnd, 0, 0)); err != nil {
		t.Fatal(err)
	}
	waitDone(t, p)
	if p.ExitCode() != 0 {
		t.Fatalf("exit = %d", p.ExitCode())
	}
	if b, _ := os.ReadFile(c.LogPath); string(b) != "x86_64\n" {
		t.Fatalf("log = %q", b)
	}
}

func TestMuxNoLocalRefusesLocalSteps(t *testing.T) {
	f := newRemoteFixture(t)
	base := &stubRunner{}
	m := &Mux{Base: base, Remote: map[string]*RemoteRunner{testPool: f.r}, NoLocal: true}
	ctx := context.Background()
	for _, rt := range []string{"", "podman", "containerd"} {
		if _, err := m.Start(ctx, domain.StepCommand{Argv: []string{"true"}, Runtime: rt}); !errors.Is(err, rootdomain.ErrLocalWorkloadsDisabled) {
			t.Fatalf("local step (%q) on a node without local workloads: %v", rt, err)
		}
	}
	if len(base.started) != 0 {
		t.Fatalf("base started = %d", len(base.started))
	}
	p, err := m.Start(ctx, f.command(t, 0))
	if err != nil {
		t.Fatalf("cloud step: %v", err)
	}
	defer p.Stop(ctx)
	if len(f.rt.Submissions()) != 1 {
		t.Fatalf("cloud submissions = %d", len(f.rt.Submissions()))
	}
}
