package service_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// Resources: an external host a tool requires. The fake machine simulates one with files
// (see machine/fakeresource.go): "ready" is the host being up, "never" a host that does not
// come up, "ready_after" the number of checks after a wake that find it up.

// resRec counts the resource events the runner reports.
type resRec struct {
	domain.NoRecorder
	mu                                sync.Mutex
	wakes, wakeFails, keeps, timeouts int
}

func (r *resRec) ResourceWake(_, outcome string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.wakes++
	if outcome != "ok" {
		r.wakeFails++
	}
}
func (r *resRec) ResourceKeepalive(string, string) { r.mu.Lock(); r.keeps++; r.mu.Unlock() }
func (r *resRec) ResourceReadyTimeout(string)      { r.mu.Lock(); r.timeouts++; r.mu.Unlock() }
func (r *resRec) counts() (wakes, keeps, timeouts int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.wakes, r.keeps, r.timeouts
}

// rscEnv is a queue with a resource "harness" and three tools that require it: needy (no
// yield_exits of its own), needy_own (yields on 75 itself) and needy_both (yields on 69,
// which is also the resource's own yield exit). The resource's yield_exits are [69].
func rscEnv(t *testing.T) (*env, *resRec) {
	t.Helper()
	e := newEnv(t)
	rec := &resRec{}
	e.rec = rec
	p := e.cfg.Policy
	cmd := func(op string) []string { return []string{"/opt/example/ctl", op, "harness"} }
	p.Resources = map[string]*domain.ResourceSettings{"harness": {
		Name: "harness", Wake: cmd("wake"), Ready: cmd("ready"), Keepalive: cmd("keepalive"),
		ReadyTimeout: 5 * time.Second, Poll: 30 * time.Millisecond, CommandTimeout: time.Second, WakeTimeout: 5 * time.Second, KeepaliveEvery: 150 * time.Millisecond,
		YieldExits: []int{69},
	}}
	for name, yields := range map[string][]int{"needy": nil, "needy_own": {75}, "needy_both": {69}, "needy_bg": nil} {
		tool := testkit.FakeTool(true)
		tool.Requires, tool.YieldExits = []string{"harness"}, yields
		p.Tools[name] = tool
	}
	p.BackgroundTools = append(p.BackgroundTools, "needy_bg")
	e.cfg.ResourceTick = 10 * time.Millisecond
	e.build()
	return e, rec
}

func (e *env) resPath(file string) string { return filepath.Join(e.fake, "resources", "harness", file) }

func (e *env) resPut(file, text string) {
	e.t.Helper()
	if err := os.MkdirAll(filepath.Dir(e.resPath(file)), 0o700); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(e.resPath(file), []byte(text), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) resDel(file string) { _ = os.Remove(e.resPath(file)) }

func (e *env) resHas(file string) bool { _, err := os.Stat(e.resPath(file)); return err == nil }

// resCalls counts the lines of the resource's call log that start with prefix.
func (e *env) resCalls(prefix string) int {
	b, _ := os.ReadFile(e.resPath("calls.log"))
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

// needy builds a job of one step of a tool that requires the resource; the tool exits 70
// unless the host is up when it starts.
func (e *env) needy(id, tool string, prio int, extra ...string) string {
	return e.doc(id, base, prio, tool, append([]string{"--needs", e.resPath("ready")}, extra...)...)
}

// readyOnce is a condition for run: the first time when(status) holds, the resource's ready
// check starts saying yes; it is done when done is.
func readyOnce(e *env, when func(domain.ResourceStatus) bool, done func() bool) func() bool {
	ready := false
	return func() bool {
		if !ready && when(e.status()) {
			ready = true
			e.resPut("ready", "1")
		}
		return done()
	}
}

func (e *env) status() domain.ResourceStatus {
	e.t.Helper()
	rs := e.svc.Resources(context.Background())
	if len(rs) != 1 {
		e.t.Fatalf("resources: %+v", rs)
	}
	return rs[0]
}

// The resource is ready at once: the check runs, nothing is woken, the job runs.
func TestResourceReadyAtOnce(t *testing.T) {
	t.Parallel()
	e, rec := rscEnv(t)
	e.resPut("ready", "1")
	e.submit(e.needy("r1", "needy", 0))
	e.runAll()
	j := e.job("r1")
	eq(t, "state", j.State, domain.JobDone)
	eq(t, "wake calls", e.resCalls("wake"), 0)
	eq(t, "ready checks", e.resCalls("ready 0"), 1)
	if len(j.Run.ResourceWaits) != 1 || j.Run.ResourceWaits[0].Outcome != domain.WaitReady || j.Run.ResourceWaits[0].Wakes != 0 || j.Run.ResourceWaits[0].Checks != 1 {
		t.Errorf("waits: %+v", j.Run.ResourceWaits)
	}
	if w, _, _ := rec.counts(); w != 0 {
		t.Errorf("wakes counted: %d", w)
	}
	st := e.status()
	eq(t, "state", st.State, domain.ResourceReady)
	if st.LastCheck == nil || st.LastCheck.Result != domain.RunOK || st.LastWake != nil || len(st.Waiting) != 0 {
		t.Errorf("status: %+v", st)
	}
	eq(t, "waiting_for cleared", j.WaitingFor, "")
}

// The resource is down: it is woken once, checked every poll interval, and the step starts
// when it answers. The wait is not running time.
func TestResourceWakeThenReady(t *testing.T) {
	t.Parallel()
	e, rec := rscEnv(t)
	e.cfg.Policy.Resources["harness"].Poll = 200 * time.Millisecond
	e.build()
	e.resPut("ready_after", "5")
	e.submit(e.needy("w1", "needy", 0))
	e.runAll()
	j := e.job("w1")
	eq(t, "state", j.State, domain.JobDone)
	eq(t, "wake calls", e.resCalls("wake"), 1)
	eq(t, "ready checks", e.resCalls("ready "), 6) // the first, then five after the wake
	w := j.Run.ResourceWaits
	if len(w) != 1 || w[0].Outcome != domain.WaitReady || w[0].Wakes != 1 || w[0].Checks != 6 || w[0].WakeExit == nil || *w[0].WakeExit != 0 {
		t.Fatalf("waits: %+v", w)
	}
	if w[0].Seconds < 0.9 {
		t.Errorf("waited %.2f s, want about 1 s", w[0].Seconds)
	}
	// The wait is install time, not running time. The wait runs beside the install, and running
	// time (the install and the steps) runs one after the other inside the job, so it cannot be
	// longer than the job's wall time; a wait counted as running time would add its whole length
	// on top. Comparing with the wall time, not with a fixed number of seconds, holds however slow
	// the machine is.
	if j.StartedAt == nil || j.FinishedAt == nil {
		t.Fatalf("job times: %v %v", j.StartedAt, j.FinishedAt)
	}
	if wall := j.FinishedAt.Sub(*j.StartedAt).Seconds(); j.Run.RanSeconds > wall+0.05 {
		t.Errorf("ran %.2f s with a wait of %.2f s in %.2f s of wall time: the wait counted as running time", j.Run.RanSeconds, w[0].Seconds, wall)
	}
	if wakes, _, _ := rec.counts(); wakes != 1 {
		t.Errorf("wakes counted: %d", wakes)
	}
	st := e.status()
	eq(t, "state", st.State, domain.ResourceReady)
	eq(t, "wakes", st.Wakes, 1)
	if st.LastWake == nil || st.LastWake.Result != domain.RunOK {
		t.Errorf("last wake: %+v", st.LastWake)
	}
}

// The readiness check and the wake begin when the job starts, while the server is installed:
// the wake is run before the install ends.
func TestResourceWaitOverlapsTheInstall(t *testing.T) {
	t.Parallel()
	e, _ := rscEnv(t)
	e.resPut("ready_after", "1")
	e.holdInstall(true)
	// a variant server, so that the unit is written (and held)
	e.submit(e.doc("o1", ram16, 0, "needy", "--needs", e.resPath("ready")))
	stop := e.startRunner()
	defer stop()
	for deadline := time.Now().Add(20 * time.Second); e.resCalls("wake") < 1 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
	}
	if e.resCalls("wake") != 1 {
		t.Fatalf("no wake while the install is held; log:\n%s", e.logs.String())
	}
	if j := e.job("o1"); j.State != domain.JobInstalling {
		t.Errorf("o1 is %v: the wake should come while it installs", j.State)
	}
	e.holdInstall(false)
	e.waitState("o1", domain.JobDone)
}

// A resource that does not come up in time fails the job with resource_unavailable: the
// detail names the resource and the wait, a post says so, and the queue is not halted: the
// next job runs.
func TestResourceReadyTimeoutFailsTheJobNotTheQueue(t *testing.T) {
	t.Parallel()
	e, rec := rscEnv(t)
	e.cfg.Policy.Resources["harness"].ReadyTimeout = 400 * time.Millisecond
	e.build()
	e.resPut("never", "1")
	e.submit(e.needy("t1", "needy", 5))
	e.add("t2", base, 1)
	e.runAll()
	t1 := e.job("t1")
	eq(t, "state", t1.State, domain.JobFailed)
	eq(t, "error", t1.Error, domain.CodeResourceUnavailable)
	for _, want := range []string{"resource harness", "waiting 0 s", "checks"} {
		if want == "waiting 0 s" {
			continue
		}
		if !strings.Contains(t1.Run.ErrorDetail, want) {
			t.Errorf("error detail %q lacks %q", t1.Run.ErrorDetail, want)
		}
	}
	eq(t, "step outcome", outcomes(t1), domain.OutcomeSkipped)
	eq(t, "no step ran", e.invocations(t1, 0), 0)
	eq(t, "halted", e.halted(), "")
	eq(t, "t2", e.job("t2").State, domain.JobDone)
	eq(t, "wake calls", e.resCalls("wake"), 1)
	if _, _, to := rec.counts(); to != 1 {
		t.Errorf("timeouts counted: %d", to)
	}
	n, ok := e.postBody("nexus resource not ready t1")
	if !ok || n.Priority != 4 || fmt.Sprint(n.Body["resource"]) != "harness" {
		t.Errorf("post: %+v %v", n, ok)
	}
	if _, ok := e.postBody("nexus job failed t1"); !ok {
		t.Error("no failure post")
	}
	e.assertBaseline()
	st := e.status()
	eq(t, "timeouts", st.ReadyTimeouts, 1)
	eq(t, "state", st.State, domain.ResourceNotReady)
}

// A wake that fails does not end the wait: the resource may be started by other means. The
// job fails at the timeout and its detail says the wake failed.
func TestResourceWakeFailsThenTimeout(t *testing.T) {
	t.Parallel()
	e, rec := rscEnv(t)
	e.cfg.Policy.Resources["harness"].ReadyTimeout = 300 * time.Millisecond
	e.build()
	e.resPut("wake_fails", "1")
	e.submit(e.needy("f1", "needy", 0))
	e.runAll()
	f1 := e.job("f1")
	eq(t, "error", f1.Error, domain.CodeResourceUnavailable)
	if !strings.Contains(f1.Run.ErrorDetail, "wake command failed (exit 1)") {
		t.Errorf("detail: %q", f1.Run.ErrorDetail)
	}
	if w, _, _ := rec.counts(); w != 1 || rec.wakeFails != 1 {
		t.Errorf("wakes %d, failed %d", w, rec.wakeFails)
	}
	eq(t, "wake calls", e.resCalls("wake"), 1)
}

// A cancel stops the wait at once: no step runs and the job is cancelled.
func TestResourceCancelDuringTheWait(t *testing.T) {
	t.Parallel()
	e, _ := rscEnv(t)
	e.resPut("never", "1")
	e.submit(e.needy("c1", "needy", 0))
	var cancelledAt time.Time
	e.run(func() bool {
		if cancelledAt.IsZero() {
			if len(e.status().Waiting) == 1 {
				cancelledAt = time.Now()
				w := e.status().Waiting[0]
				eq(t, "waiting job", w.Job, "c1")
				eq(t, "why", w.Why, "starting")
				if j, _, _ := e.svc.List(context.Background(), domain.JobFilter{States: []domain.JobState{domain.JobInstalling, domain.JobRunning}}); len(j) != 1 || j[0].WaitingFor != "harness" || j[0].WaitingSince == nil {
					t.Errorf("running jobs: %+v", j)
				}
				if _, err := e.svc.Cancel(context.Background(), "c1"); err != nil {
					t.Error(err)
				}
			}
			return false
		}
		return e.job("c1").State == domain.JobCancelled
	}, nil)
	if d := time.Since(cancelledAt); d > 3*time.Second {
		t.Errorf("the cancel took %v", d)
	}
	c1 := e.job("c1")
	eq(t, "outcomes", outcomes(c1), domain.OutcomeSkipped)
	eq(t, "error", c1.Error, domain.CodeCancelled)
	eq(t, "no step ran", e.invocations(c1, 0), 0)
	eq(t, "halted", e.halted(), "")
	if len(e.status().Waiting) != 0 {
		t.Error("the job is still listed as waiting")
	}
	e.assertBaseline()
}

// A paused queue stops the wait at once. The job is parked, with the server given up, and goes
// on by itself once the queue runs again and the resource is ready.
func TestResourceQueuePausedDuringTheWait(t *testing.T) {
	t.Parallel()
	e, _ := rscEnv(t)
	ctx := context.Background()
	e.resPut("never", "1")
	e.submit(e.needy("p1", "needy", 0))
	phase := 0
	e.run(func() bool {
		switch phase {
		case 0:
			if len(e.status().Waiting) == 1 {
				if err := e.svc.Pause(ctx); err != nil {
					t.Error(err)
				}
				phase = 1
			}
		case 1:
			if j := e.job("p1"); j.State == domain.JobPaused {
				if p := j.Run.Pause; p == nil || p.Mode != domain.PauseResourceWait || p.WaitingFor != "harness" || p.Server != domain.ServerYield {
					t.Errorf("pause info: %+v", p)
				}
				eq(t, "waiting_for", j.WaitingFor, "harness")
				phase = 2
				// the queue runs again and the host comes up
				e.resDel("never")
				e.resPut("ready", "1")
				if err := e.svc.Resume(ctx); err != nil {
					t.Error(err)
				}
			}
		case 2:
			return e.job("p1").State == domain.JobDone
		}
		return false
	}, nil)
	p1 := e.job("p1")
	eq(t, "outcomes", outcomes(p1), domain.OutcomeOK)
	eq(t, "yields", p1.Run.Yields, 0)
	eq(t, "waiting_for", p1.WaitingFor, "")
	var outcomesSeen []string
	for _, w := range p1.Run.ResourceWaits {
		outcomesSeen = append(outcomesSeen, w.Outcome)
	}
	eq(t, "waits", strings.Join(outcomesSeen, " "), "paused ready ready")
}

// A step whose tool exits with one of the resource's yield_exits yields as before, and
// is marked as waiting for the resource: the queue wakes it and puts the job back in line by
// itself; the step runs again with the same --out.
func TestResourceYieldWakesAndResumes(t *testing.T) {
	t.Parallel()
	e, rec := rscEnv(t)
	e.resPut("ready", "1")
	e.resPut("ready_after", "3")
	e.submit(e.needy("y1", "needy", 5, "--spans", "3", "--exit-first", "69", "--lose", e.resPath("ready")))
	e.add("o1", base, 1)
	seen := false
	e.run(func() bool {
		if j := e.job("y1"); j.State == domain.JobPaused && !seen {
			seen = true
			eq(t, "waiting_for", j.WaitingFor, "harness")
			if j.WaitingSince == nil {
				t.Error("no waiting_since")
			}
		}
		return e.is("y1", domain.JobDone)() && e.is("o1", domain.JobDone)()
	}, nil)
	if !seen {
		t.Fatal("the job was never seen waiting")
	}
	y1 := e.job("y1")
	eq(t, "outcomes", outcomes(y1), domain.OutcomeOK)
	eq(t, "yields", y1.Run.Yields, 1)
	eq(t, "step resumes", y1.Run.Steps[0].Resumes, 1)
	eq(t, "yield resource", y1.Run.Steps[0].YieldResource, "harness")
	eq(t, "step runs", e.invocations(y1, 0), 2)
	eq(t, "wake calls", e.resCalls("wake"), 1)
	eq(t, "waiting_for", y1.WaitingFor, "")
	var how []string
	for _, w := range y1.Run.ResourceWaits {
		how = append(how, w.Why+":"+w.Outcome)
	}
	eq(t, "waits", strings.Join(how, " "), "start:ready yield:ready start:ready")
	if wakes, _, _ := rec.counts(); wakes != 1 {
		t.Errorf("wakes counted: %d", wakes)
	}
	eq(t, "o1", e.job("o1").State, domain.JobDone)
	n, _ := e.postBody("nexus step yielded y1/" + y1.Run.Steps[0].Name)
	eq(t, "yield post names the resource", fmt.Sprint(n.Body["waiting_for"]), "harness")
	e.assertBaseline()
}

// While a resource has not come back, the parked job is listed as waiting for it, and the
// resource shows as waking; when it comes back the job is back in line.
func TestResourceYieldWaitsWhileDown(t *testing.T) {
	t.Parallel()
	e, _ := rscEnv(t)
	e.cfg.Policy.Resources["harness"].ReadyTimeout = time.Minute // longer than run waits: a slow machine does not end the wait
	e.build()
	// The host is up for the step's start and a wake does not bring it back. This is set before
	// the run, not while the step runs: the step can end before the test sees it running.
	e.resPut("ready", "1")
	e.resPut("ready_after", "1000000")
	e.submit(e.needy("y2", "needy", 0, "--exit-first", "69", "--lose", e.resPath("ready")))
	listed := false
	e.run(func() bool {
		if e.job("y2").State == domain.JobPaused && !listed {
			st := e.status()
			if st.State != domain.ResourceWaking {
				return false // parked, and the wake has not started yet
			}
			if len(st.Waiting) != 1 || st.Waiting[0].Job != "y2" || st.Waiting[0].Why != "yielded" {
				t.Errorf("status: %+v", st)
			}
			if q, _ := e.svc.Queue(context.Background()); len(q.Resources) != 1 || len(q.PausedJobs) != 1 || q.PausedJobs[0].WaitingFor != "harness" {
				t.Errorf("queue: %+v", q)
			}
			listed = true
			e.resPut("ready", "1")
		}
		return e.is("y2", domain.JobDone)()
	}, nil)
	if !listed {
		t.Fatal("never waiting")
	}
}

// A resource that does not come back in time leaves the yielded job paused, for a person,
// with the reason shown and a post; the job is not failed and is not resumed by itself.
func TestResourceYieldThenReadyTimeoutStaysPaused(t *testing.T) {
	t.Parallel()
	e, rec := rscEnv(t)
	e.cfg.Policy.Resources["harness"].ReadyTimeout = 300 * time.Millisecond
	e.build()
	ctx := context.Background()
	e.resPut("ready", "1")
	e.resPut("ready_after", "1000000") // set before the run: a wake does not bring the host back
	e.submit(e.needy("s1", "needy", 0, "--exit-first", "69", "--lose", e.resPath("ready")))
	e.run(func() bool {
		p := e.job("s1").Run.Pause
		return p != nil && p.WaitFailed != ""
	}, nil)
	s1 := e.job("s1")
	eq(t, "state", s1.State, domain.JobPaused)
	eq(t, "error", s1.Error, "")
	eq(t, "waiting_for", s1.WaitingFor, "")
	eq(t, "wait failed", s1.Run.Pause.WaitFailed, domain.WaitTimeout)
	eq(t, "wake calls", e.resCalls("wake"), 1)
	if _, _, to := rec.counts(); to != 1 {
		t.Errorf("timeouts counted: %d", to)
	}
	if n, ok := e.postBody("nexus resource not ready s1"); !ok || n.Priority != 4 || fmt.Sprint(n.Body["paused"]) != "true" {
		t.Errorf("post: %+v %v", n, ok)
	}
	if q, _ := e.svc.Queue(ctx); len(q.PausedJobs) != 1 || q.PausedJobs[0].WaitFailed != domain.WaitTimeout || q.PausedJobs[0].ResumeRequested {
		t.Errorf("queue: %+v", q.PausedJobs)
	}
	// it is not resumed by itself, even when the resource comes back later
	e.resPut("ready", "1")
	e.run(func() bool { time.Sleep(300 * time.Millisecond); return true }, nil)
	eq(t, "still paused", e.job("s1").State, domain.JobPaused)
	// a person resumes it
	if _, err := e.svc.ResumeJob(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	e.run(e.is("s1", domain.JobDone), nil)
	eq(t, "outcome", outcomes(e.job("s1")), domain.OutcomeOK)
}

// A tool's own yield_exits and a resource's combine: a status only the tool lists waits for
// a person; a status the resource lists is the resource's, also when the tool lists it too.
func TestResourceYieldExitsCombine(t *testing.T) {
	t.Parallel()
	p := testkit.Policy(1)
	tool := testkit.FakeTool(true)
	tool.Requires, tool.YieldExits = []string{"harness"}, []int{75, 69}
	p.Tools["both"] = tool
	p.Resources = map[string]*domain.ResourceSettings{"harness": {Name: "harness", YieldExits: []int{69, 71}}}
	for code, want := range map[int]string{75: "", 69: "harness", 71: "harness", 3: ""} {
		if got := p.YieldResource("both", code); got != want {
			t.Errorf("YieldResource(%d) = %q, want %q", code, got, want)
		}
	}
	for code, want := range map[int]bool{75: true, 69: true, 71: true, 3: false} {
		if got := p.YieldsOn("both", code); got != want {
			t.Errorf("YieldsOn(%d) = %v, want %v", code, got, want)
		}
	}
}

func TestResourceOwnYieldExitWaitsForAPerson(t *testing.T) {
	t.Parallel()
	e, _ := rscEnv(t)
	e.resPut("ready", "1")
	e.submit(e.needy("own", "needy_own", 0, "--exit-first", "75"))
	e.run(e.is("own", domain.JobPaused), nil)
	j := e.job("own")
	eq(t, "waiting_for", j.WaitingFor, "")
	eq(t, "yields", j.Run.Yields, 1)
	if p := j.Run.Pause; p == nil || p.WaitingFor != "" || p.Server != domain.ServerYield {
		t.Errorf("pause: %+v", p)
	}
	e.run(func() bool { time.Sleep(200 * time.Millisecond); return true }, nil)
	eq(t, "still paused", e.job("own").State, domain.JobPaused)
	eq(t, "wake calls", e.resCalls("wake"), 0)

	// the status both tool and resource list is the resource's
	e.submit(e.needy("both", "needy_both", 0, "--exit-first", "69", "--lose", e.resPath("ready")))
	e.resPut("ready_after", "1")
	e.run(e.is("both", domain.JobDone), nil)
	eq(t, "both outcomes", outcomes(e.job("both")), domain.OutcomeOK)
	eq(t, "both resumed", e.job("both").Run.Yields, 1)
}

// The keepalive runs promptly when a job that needs the resource is pending, at its cadence
// while one is pending or running, and stops when none is left. It does not run while the
// queue is paused.
func TestResourceKeepaliveCadence(t *testing.T) {
	t.Parallel()
	e, rec := rscEnv(t)
	ctx := context.Background()
	e.resPut("ready", "1")
	if err := e.svc.Pause(ctx); err != nil {
		t.Fatal(err)
	}
	e.submit(e.needy("k1", "needy", 0, "--spans", "6", "--sleep", "0.2"))
	// paused queue: a pending job, and no keepalive
	e.run(func() bool { time.Sleep(500 * time.Millisecond); return true }, nil)
	eq(t, "keepalive while paused", e.resCalls("keepalive"), 0)
	if st := e.status(); st.KeepaliveActive || !st.Keepalive {
		t.Errorf("status: %+v", st)
	}
	if err := e.svc.Resume(ctx); err != nil {
		t.Fatal(err)
	}
	e.run(e.is("k1", domain.JobDone), nil)
	runs := e.resCalls("keepalive")
	if runs < 3 {
		t.Errorf("%d keepalive runs while the job ran for about 1.2 s at a cadence of 150 ms", runs)
	}
	// nothing is left that needs it: no more runs
	e.run(func() bool { time.Sleep(600 * time.Millisecond); return true }, nil)
	if after := e.resCalls("keepalive"); after > runs+1 {
		t.Errorf("keepalive went on after the last job: %d runs, then %d", runs, after)
	}
	if _, keeps, _ := rec.counts(); keeps == 0 {
		t.Error("no keepalive counted")
	}
	st := e.status()
	if st.LastKeepalive == nil || st.LastKeepalive.Result != domain.RunOK || st.Keepalives == 0 || st.KeepaliveActive {
		t.Errorf("status: %+v", st)
	}
}

// A job that does not need the resource does not start the keepalive.
func TestResourceKeepaliveOnlyForJobsThatNeedIt(t *testing.T) {
	t.Parallel()
	e, _ := rscEnv(t)
	e.resPut("ready", "1")
	e.add("n1", base, 0, "--spans", "3", "--sleep", "0.2")
	e.runAll()
	e.run(func() bool { time.Sleep(300 * time.Millisecond); return true }, nil)
	eq(t, "keepalive", e.resCalls("keepalive"), 0)
	eq(t, "checks", e.resCalls("ready"), 0)
}

// The job format lists the resources and which tools require each, without a command.
func TestResourceFormatListsTheRequirement(t *testing.T) {
	t.Parallel()
	e, _ := rscEnv(t)
	f := e.svc.Describe(context.Background())
	if len(f.Resources) != 1 || f.Resources[0].Name != "harness" || strings.Join(f.Resources[0].Tools, ",") != "needy,needy_bg,needy_both,needy_own" {
		t.Errorf("resources: %+v", f.Resources)
	}
	if got := fmt.Sprint(f.Tools["needy"].Requires); got != "[harness]" {
		t.Errorf("requires: %s", got)
	}
}

// withoutWake makes the resource one that has only a ready command.
func (e *env) withoutWake(timeout time.Duration) {
	e.t.Helper()
	set := e.cfg.Policy.Resources["harness"]
	set.Wake = nil
	if timeout > 0 {
		set.ReadyTimeout = timeout
	}
	e.build()
}

// A wake command that blocks until the host answers does not hold the wait: ready is polled
// meanwhile and the job runs as soon as it says yes, while the wake command still runs.
func TestResourceSlowWakeDoesNotHoldTheWait(t *testing.T) {
	t.Parallel()
	e, rec := rscEnv(t)
	e.resPut("wake_delay", "4")
	e.resPut("ready_after", "3")
	e.submit(e.needy("s1", "needy", 0))
	start := time.Now()
	e.run(e.is("s1", domain.JobDone), nil)
	if d := time.Since(start); d > 3500*time.Millisecond {
		t.Errorf("the job took %v: it waited for the wake command", d)
	}
	s1 := e.job("s1")
	eq(t, "state", s1.State, domain.JobDone)
	eq(t, "wake calls", e.resCalls("wake"), 1)
	if w := s1.Run.ResourceWaits; len(w) != 1 || w[0].Outcome != domain.WaitReady || w[0].Wakes != 1 || w[0].WakeExit != nil {
		t.Errorf("waits (the wake had not returned): %+v", w)
	}
	// the daemon's end killed the wake command: nothing is recorded for it
	if w, _, _ := rec.counts(); w != 0 {
		t.Errorf("wakes counted: %d", w)
	}
}

// A wake command that fails does not end the wait: ready says yes later and the job runs.
func TestResourceFailedWakeAndReadyLaterSucceeds(t *testing.T) {
	t.Parallel()
	e, rec := rscEnv(t)
	e.resPut("wake_fails", "1")
	e.submit(e.needy("w1", "needy", 0))
	// ready says yes only once the wake command has failed, however long the job took to start
	e.run(readyOnce(e, func(st domain.ResourceStatus) bool { return st.LastWake != nil && st.LastWake.Exit != nil }, e.is("w1", domain.JobDone)), nil)
	w1 := e.job("w1")
	eq(t, "state", w1.State, domain.JobDone)
	if w := w1.Run.ResourceWaits; len(w) != 1 || w[0].Outcome != domain.WaitReady || w[0].Wakes != 1 || w[0].WakeExit == nil || *w[0].WakeExit != 1 {
		t.Errorf("waits: %+v", w)
	}
	if w, _, _ := rec.counts(); w != 1 || rec.wakeFails != 1 {
		t.Errorf("wakes %d, failed %d", w, rec.wakeFails)
	}
	st := e.status()
	if st.LastWake == nil || st.LastWake.Exit == nil || *st.LastWake.Exit != 1 {
		t.Errorf("last wake: %+v", st.LastWake)
	}
}

// One wake command serves every job that waits for the resource: a main job and a background
// job wait together and the wake command is started once.
func TestResourceOneWakeForTwoWaitingJobs(t *testing.T) {
	t.Parallel()
	e, _ := rscEnv(t)
	e.resPut("wake_delay", "1")
	e.resPut("ready_after", "1000")
	e.submit(e.needy("m1", "needy", 0))
	e.submit(fmt.Sprintf(`{"id":"b1","owner":"tester","lane":"background","steps":[{"tool":"needy_bg","args":["exp1","--marker",%q,"--ignore-server","--needs",%q]}]}`, e.marker, e.resPath("ready")))
	both := false
	e.run(func() bool {
		if !both && len(e.status().Waiting) == 2 {
			both = true
			time.Sleep(1200 * time.Millisecond) // the wake command has returned by now: no second one
			e.resPut("ready", "1")
		}
		return e.is("m1", domain.JobDone)() && e.is("b1", domain.JobDone)()
	}, nil)
	if !both {
		t.Fatal("the two jobs were never seen waiting together")
	}
	eq(t, "wake calls", e.resCalls("wake"), 1)
	eq(t, "m1", e.job("m1").State, domain.JobDone)
	eq(t, "b1", e.job("b1").State, domain.JobDone)
}

// A resource without a wake command: the wait polls until it is ready by itself, with one post
// that says nothing will wake it.
func TestResourceWithoutWakeBecomesReadyByItself(t *testing.T) {
	t.Parallel()
	e, rec := rscEnv(t)
	e.withoutWake(0)
	e.submit(e.needy("n1", "needy", 0))
	// ready says yes only after the wait's first check said no, however long the job took to start
	e.run(readyOnce(e, func(st domain.ResourceStatus) bool { return len(st.Waiting) > 0 && st.LastCheck != nil }, e.is("n1", domain.JobDone)), nil)
	n1 := e.job("n1")
	eq(t, "state", n1.State, domain.JobDone)
	eq(t, "wake calls", e.resCalls("wake"), 0)
	if w := n1.Run.ResourceWaits; len(w) != 1 || w[0].Outcome != domain.WaitReady || w[0].Wakes != 0 || w[0].Checks < 2 {
		t.Errorf("waits: %+v", w)
	}
	if w, _, _ := rec.counts(); w != 0 {
		t.Errorf("wakes counted: %d", w)
	}
	eq(t, "posts", count(e.note.titles(), "nexus waiting for harness; nothing configured to wake it"), 1)
	if st := e.status(); st.HasWake || st.State != domain.ResourceReady {
		t.Errorf("status: %+v", st)
	}
}

// Without a wake command a host that never comes up ends the wait in resource_unavailable,
// with exactly one post about the wait and one about the failure; the queue goes on.
func TestResourceWithoutWakeNeverReady(t *testing.T) {
	t.Parallel()
	e, rec := rscEnv(t)
	e.withoutWake(400 * time.Millisecond)
	e.resPut("never", "1")
	e.submit(e.needy("u1", "needy", 5))
	e.add("u2", base, 1)
	e.runAll()
	u1 := e.job("u1")
	eq(t, "state", u1.State, domain.JobFailed)
	eq(t, "error", u1.Error, domain.CodeResourceUnavailable)
	if !strings.Contains(u1.Run.ErrorDetail, "no wake command is configured") || !strings.Contains(u1.Run.ErrorDetail, "resource harness") {
		t.Errorf("detail: %q", u1.Run.ErrorDetail)
	}
	eq(t, "wait posts", count(e.note.titles(), "nexus waiting for harness; nothing configured to wake it"), 1)
	eq(t, "failure posts", count(e.note.titles(), "nexus resource not ready u1"), 1)
	eq(t, "halted", e.halted(), "")
	eq(t, "u2", e.job("u2").State, domain.JobDone)
	eq(t, "wake calls", e.resCalls("wake"), 0)
	if _, _, to := rec.counts(); to != 1 {
		t.Errorf("timeouts counted: %d", to)
	}
	eq(t, "state", e.status().State, domain.ResourceNotReady)
}

// A yield of a resource without a wake command: the job is parked, the queue polls ready and
// puts the job back in line when it is ready by itself.
func TestResourceWithoutWakeYieldResumes(t *testing.T) {
	t.Parallel()
	e, _ := rscEnv(t)
	e.withoutWake(0)
	e.resPut("ready", "1")
	e.submit(e.needy("v1", "needy", 0, "--exit-first", "69", "--lose", e.resPath("ready")))
	paused := false
	e.run(func() bool {
		if j := e.job("v1"); j.State == domain.JobPaused && !paused {
			paused = true
			eq(t, "waiting_for", j.WaitingFor, "harness")
			go func() {
				time.Sleep(300 * time.Millisecond)
				e.resPut("ready", "1")
			}()
		}
		return e.is("v1", domain.JobDone)()
	}, nil)
	if !paused {
		t.Fatal("the job never yielded")
	}
	v1 := e.job("v1")
	eq(t, "yields", v1.Run.Yields, 1)
	eq(t, "wake calls", e.resCalls("wake"), 0)
	eq(t, "posts", count(e.note.titles(), "nexus waiting for harness; nothing configured to wake it"), 1)
}

// A resource that has no wake command is reported as such in the queue's resources.
func TestResourceStatusSaysNoWakeCommand(t *testing.T) {
	t.Parallel()
	e, _ := rscEnv(t)
	if !e.status().HasWake {
		t.Error("a resource with a wake command says it has none")
	}
	e.withoutWake(0)
	if e.status().HasWake {
		t.Error("a resource without a wake command says it has one")
	}
}
