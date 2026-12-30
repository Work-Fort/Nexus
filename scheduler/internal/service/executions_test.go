// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/steprun"
)

func (e *env) executions(id string) []*domain.ExecutionAttempt {
	e.t.Helper()
	list, err := e.svc.ExecutionAttempts(context.Background(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return list
}

// oneExecution is the only execution of a job.
func (e *env) oneExecution(id string) *domain.ExecutionAttempt {
	e.t.Helper()
	list := e.executions(id)
	if len(list) != 1 {
		e.t.Fatalf("%s has %d executions, want 1: %s", id, len(list), showExecutions(list))
	}
	return list[0]
}

func showExecutions(list []*domain.ExecutionAttempt) string {
	var b strings.Builder
	for _, a := range list {
		fmt.Fprintf(&b, "\n%s %s %s %s %s %q", a.ID, a.JobID, a.Role, a.State, a.Evidence, a.Reason)
		for _, p := range a.Phases {
			ms := "unknown"
			if p.DurationMS != nil {
				ms = fmt.Sprint(*p.DurationMS)
			}
			fmt.Fprintf(&b, "\n  %s %s step=%q ms=%s %s %q open=%v", p.ID, p.Kind, p.StepName, ms, p.Evidence, p.Reason, p.Open)
		}
	}
	return b.String()
}

func phasesOf(a *domain.ExecutionAttempt, kind domain.ExecutionPhaseKind) []domain.ExecutionPhase {
	var out []domain.ExecutionPhase
	for _, p := range a.Phases {
		if p.Kind == kind {
			out = append(out, p)
		}
	}
	return out
}

func kindsOf(a *domain.ExecutionAttempt) string {
	var out []string
	for _, p := range a.Phases {
		out = append(out, string(p.Kind))
	}
	return strings.Join(out, " ")
}

// neverLaunched checks that nothing of the attempt ran as a command, and that this is a known
// zero.
func neverLaunched(t *testing.T, a *domain.ExecutionAttempt) {
	t.Helper()
	cmds := phasesOf(a, domain.PhaseCommand)
	if len(cmds) != 1 || len(phasesOf(a, domain.PhaseMixed)) != 0 {
		t.Fatalf("want one command phase, never launched: %s", showExecutions([]*domain.ExecutionAttempt{a}))
	}
	c := cmds[0]
	if c.DurationMS == nil || *c.DurationMS != 0 || c.Evidence != domain.EvidenceMeasured || c.Reason != domain.ReasonNotLaunched ||
		c.StartedAt != nil || c.FinishedAt != nil {
		t.Errorf("not a known zero: %+v", c)
	}
}

// heldFetcher is a fetch that lasts until its context ends.
type heldFetcher struct{ began chan struct{} }

func (f heldFetcher) Fetch(ctx context.Context, _ domain.FetchRequest) (string, error) {
	close(f.began)
	<-ctx.Done()
	return "", ctx.Err()
}

// cancelOnStart cancels the job at the store the moment its fetch step is recorded as begun,
// before the fetch looks for a cancel.
type cancelOnStart struct {
	domain.Store
	id string
}

func (s cancelOnStart) UpdateJob(ctx context.Context, j *domain.Job) error {
	if err := s.Store.UpdateJob(ctx, j); err != nil {
		return err
	}
	if j.ID == s.id && len(j.Run.Steps) > 0 && j.Run.Steps[0].Outcome == domain.OutcomeRunning {
		return s.RequestCancel(ctx, s.id)
	}
	return nil
}

func TestJobAttemptsCancelledBeforeLaunch(t *testing.T) {
	t.Parallel()
	t.Run("during the fetch", func(t *testing.T) {
		t.Parallel()
		be := newBuildEnv(t, 8)
		f := heldFetcher{began: make(chan struct{})}
		be.fetcher = f
		be.build()
		be.submit(be.buildDoc("b", "main"))
		stop := be.startDaemon()
		<-f.began
		time.Sleep(20 * time.Millisecond)
		if _, err := be.svc.Cancel(context.Background(), "b"); err != nil {
			t.Error(err)
		}
		be.await("the build to be cancelled", be.is("b", domain.JobCancelled), stop)
		stop()
		a := be.oneExecution("b")
		eq(t, "state", a.State, domain.ExecutionCancelled)
		fetch := phasesOf(a, domain.PhaseFetch)
		if len(fetch) != 1 || fetch[0].DurationMS == nil || *fetch[0].DurationMS < 10 || fetch[0].Evidence != domain.EvidenceMeasured {
			t.Errorf("the fetch is not measured: %s", showExecutions([]*domain.ExecutionAttempt{a}))
		}
		neverLaunched(t, a)
		eq(t, "the command is the fetch step's", phasesOf(a, domain.PhaseCommand)[0].StepID, fetch[0].StepID)
	})
	t.Run("before the fetch looked", func(t *testing.T) {
		t.Parallel()
		be := newBuildEnv(t, 8)
		real := be.store
		be.store = cancelOnStart{Store: real, id: "b"}
		be.build()
		be.submit(be.buildDoc("b", "main"))
		be.run(be.is("b", domain.JobCancelled), nil)
		a := be.oneExecution("b")
		eq(t, "state", a.State, domain.ExecutionCancelled)
		eq(t, "no fetch either", len(phasesOf(a, domain.PhaseFetch)), 0)
		neverLaunched(t, a)
	})
	t.Run("never started", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.add("p", ram16, 5, "--spans", "1")
		if _, err := e.svc.Cancel(context.Background(), "p"); err != nil {
			t.Fatal(err)
		}
		eq(t, "a job that never left the queue has no execution", len(e.executions("p")), 0)
	})
}

// endedProc is a step that ended while no daemon watched.
type endedProc struct {
	heldProc
	at time.Time
}

func (p endedProc) ExitedAt() (time.Time, bool) { return p.at, !p.at.IsZero() }

// foundRunner answers Attach with what the test says became of the step.
type foundRunner struct {
	steprun.Runner
	proc  domain.StepProcess
	state domain.AttachState
}

func (foundRunner) Detached() bool { return true }
func (r foundRunner) Attach(context.Context, domain.StepHandle) (domain.StepProcess, domain.AttachState) {
	return r.proc, r.state
}

// persistExecution stores the open execution an earlier daemon left of a held job: the
// command has been running for a minute.
func (e *env) persistExecution(id string) *domain.ExecutionAttempt {
	e.t.Helper()
	j := e.job(id)
	began, start := time.Now().UTC().Add(-90*time.Second), time.Now().UTC().Add(-time.Minute)
	a := &domain.ExecutionAttempt{ID: "exa_earlier", JobID: id, Attempt: 1, Role: domain.ExecutionWorker, NodeID: "box", State: domain.ExecutionRunning,
		StartedAt: &began, Evidence: domain.EvidenceUnknown, Reason: domain.ReasonStillRunning}
	a.EnterPhase(domain.PhaseInstall, "", "", began)
	a.EnterPhase(domain.PhaseCommand, "step-1", j.Run.Steps[0].Name, start)
	if err := e.store.SaveExecution(context.Background(), a); err != nil {
		e.t.Fatal(err)
	}
	return a
}

func closedChan() chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}

func TestJobAttemptsReattachPreservesIDVsRerun(t *testing.T) {
	t.Parallel()
	// takeover restarts the daemon over a step that is found as state says, and returns the
	// job's executions once it ended
	takeover := func(t *testing.T, e *env, proc domain.StepProcess, state domain.AttachState) {
		t.Helper()
		e.buildWithSteps(foundRunner{proc: proc, state: state})
		stop := e.startDaemon()
		e.await("the step to be taken over", func() bool { return e.job("held").Run.Steps[0].Attached == 1 }, stop)
		if h, ok := proc.(heldProc); ok {
			open := e.oneExecution("held")
			if p := open.OpenPhase(); open.State != domain.ExecutionRunning || p == nil || p.DurationMS != nil || p.Evidence != domain.EvidenceUnknown {
				t.Errorf("while it runs: %s", showExecutions([]*domain.ExecutionAttempt{open}))
			}
			close(h.done)
		}
		e.await("the job to finish", e.is("held", domain.JobDone), stop)
		stop()
	}
	same := func(t *testing.T, e *env, was *domain.ExecutionAttempt) domain.ExecutionPhase {
		t.Helper()
		a := e.oneExecution("held")
		cmds := phasesOf(a, domain.PhaseCommand)
		if a.ID != was.ID || a.State != domain.ExecutionDone || len(cmds) != 1 || cmds[0].ID != was.Phases[1].ID ||
			!cmds[0].StartedAt.Equal(*was.Phases[1].StartedAt) {
			t.Fatalf("not the same execution and phase: %s", showExecutions([]*domain.ExecutionAttempt{a}))
		}
		return cmds[0]
	}

	t.Run("still running", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.persistHeld("held", nil, nil)
		was := e.persistExecution("held")
		takeover(t, e, heldProc{done: make(chan struct{})}, domain.StepRunning)
		p := same(t, e, was)
		if p.Evidence != domain.EvidenceMeasured || p.DurationMS == nil || *p.DurationMS < 60_000 {
			t.Errorf("a command that ran throughout is measured: %+v", p)
		}
		// another start reconciles again and adds nothing
		before := showExecutions(e.executions("held"))
		e.build()
		until := time.Now().Add(200 * time.Millisecond)
		e.run(func() bool { return time.Now().After(until) }, nil)
		eq(t, "after another start", showExecutions(e.executions("held")), before)
	})
	t.Run("ended unwatched", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.persistHeld("held", nil, nil)
		was := e.persistExecution("held")
		takeover(t, e, endedProc{heldProc: heldProc{done: closedChan()}}, domain.StepFinished)
		p := same(t, e, was)
		if p.Evidence != domain.EvidenceUnknown || p.Reason != domain.ReasonEndedUnwatched || p.DurationMS != nil || p.FinishedAt != nil {
			t.Errorf("nobody knows when it ended: %+v", p)
		}
	})
	t.Run("ended unwatched with an exit record", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.persistHeld("held", nil, nil)
		was := e.persistExecution("held")
		takeover(t, e, endedProc{heldProc: heldProc{done: closedChan()}, at: was.Phases[1].StartedAt.Add(30 * time.Second)}, domain.StepFinished)
		p := same(t, e, was)
		if p.Evidence != domain.EvidenceApproximate || p.Reason != domain.ReasonExitRecord || p.DurationMS == nil || *p.DurationMS != 30_000 {
			t.Errorf("its end is the exit record's: %+v", p)
		}
	})
	t.Run("run again", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.persistHeld("held", nil, nil)
		was := e.persistExecution("held")
		e.build() // steps that cannot be attached to: it is gone and runs again
		e.run(e.is("held", domain.JobDone), nil)
		list := e.executions("held")
		if len(list) != 2 || list[0].ID != was.ID || list[1].ID == was.ID || list[0].State != domain.ExecutionInterrupted || list[1].State != domain.ExecutionDone {
			t.Fatalf("want the interrupted execution and a new one: %s", showExecutions(list))
		}
		if c := phasesOf(list[1], domain.PhaseCommand); len(c) != 1 || c[0].Evidence != domain.EvidenceMeasured {
			t.Errorf("the new one is measured: %s", showExecutions(list))
		}
	})
	t.Run("requeued", func(t *testing.T) {
		t.Parallel()
		be := newBuildEnv(t, 8)
		be.submit(be.buildDoc("b", "release/9.9"))
		be.run(be.is("b", domain.JobFailed), nil)
		re, err := be.svc.Requeue(context.Background(), "b")
		if err != nil {
			t.Fatal(err)
		}
		be.run(be.is(re.ID, domain.JobFailed), nil)
		old, a := be.oneExecution("b"), be.oneExecution(re.ID)
		if a.ID == old.ID || a.JobID != re.ID || a.RetryOf != "b" || a.Attempt != 2 || old.RetryOf != "" || old.Attempt != 1 {
			t.Errorf("a requeue is an execution of its own that names the first job: %s", showExecutions([]*domain.ExecutionAttempt{old, a}))
		}
		neverLaunched(t, a)
	})
	t.Run("paused and resumed", func(t *testing.T) {
		t.Parallel()
		be := newBuildEnv(t, 24)
		hold := filepath.Join(be.dir, "hold")
		be.write("../hold", "")
		be.prof.Steps[0].Argv = append(be.prof.Steps[0].Argv, "--hold-file", hold)
		be.submit(be.buildDoc("b", "main"))
		stop := be.startDaemon()
		be.await("the command to run", func() bool {
			l := be.executions("b")
			return len(l) == 1 && len(phasesOf(l[0], domain.PhaseCommand)) == 1
		}, stop)
		be.await("the pause to be taken", func() bool { // the runner lists the step a little later
			_, err := be.svc.PauseJob(context.Background(), "b", domain.PauseNow, "")
			return err == nil
		}, stop)
		be.await("the pause", be.is("b", domain.JobPaused), stop)
		held := be.oneExecution("b")
		if held.State != domain.ExecutionRunning || held.OpenPhase() != nil {
			t.Errorf("a pause is in no phase: %s", showExecutions([]*domain.ExecutionAttempt{held}))
		}
		_ = os.Remove(hold)
		if _, err := be.svc.ResumeJob(context.Background(), "b"); err != nil {
			t.Error(err)
		}
		be.await("the build to finish", be.is("b", domain.JobDone), stop)
		stop()
		a := be.oneExecution("b")
		eq(t, "the same execution", a.ID, held.ID)
		eq(t, "compile twice, check once", len(phasesOf(a, domain.PhaseCommand)), 3)
	})
}

func TestJobAttemptsInterruptedMissingEndEvidence(t *testing.T) {
	t.Parallel()
	recovered := func(t *testing.T, detached bool, heartbeat time.Duration) *domain.ExecutionAttempt {
		t.Helper()
		e := newEnv(t)
		ctx := context.Background()
		e.persistHeld("held", nil, nil)
		was := e.persistExecution("held")
		j := e.job("held")
		if !detached { // a child of the daemon: it has no status file and ends with it
			j.Run.Steps[0].StatusFile = ""
			if err := e.store.UpdateJob(ctx, j); err != nil {
				t.Fatal(err)
			}
		}
		if heartbeat > 0 {
			if err := e.store.UsageHeartbeat(ctx, was.Phases[1].StartedAt.Add(heartbeat).UnixMilli()); err != nil {
				t.Fatal(err)
			}
		}
		if err := e.store.RequestCancel(ctx, "held"); err != nil {
			t.Fatal(err)
		}
		e.build()
		e.run(e.is("held", domain.JobCancelled), nil)
		a := e.oneExecution("held")
		eq(t, "same execution", a.ID, was.ID)
		eq(t, "state", a.State, domain.ExecutionInterrupted)
		return a
	}
	unknown := func(t *testing.T, a *domain.ExecutionAttempt) {
		t.Helper()
		p := phasesOf(a, domain.PhaseCommand)[0]
		if a.FinishedAt != nil || a.Evidence != domain.EvidenceUnknown || a.Reason != domain.ReasonDaemonRestart ||
			p.FinishedAt != nil || p.DurationMS != nil || p.Evidence != domain.EvidenceUnknown || p.Reason != domain.ReasonDaemonRestart {
			t.Errorf("a missing end is unknown, never 0: %s", showExecutions([]*domain.ExecutionAttempt{a}))
		}
	}
	t.Run("no heartbeat", func(t *testing.T) {
		t.Parallel()
		unknown(t, recovered(t, false, 0))
	})
	t.Run("a step that outlives its daemon", func(t *testing.T) {
		t.Parallel()
		unknown(t, recovered(t, true, 20*time.Second)) // the heartbeat says nothing of its end
	})
	t.Run("last heartbeat", func(t *testing.T) {
		t.Parallel()
		a := recovered(t, false, 20*time.Second)
		p := phasesOf(a, domain.PhaseCommand)[0]
		if a.FinishedAt == nil || a.Evidence != domain.EvidenceApproximate || a.Reason != domain.ReasonLastHeartbeat ||
			p.DurationMS == nil || *p.DurationMS < 19_998 || *p.DurationMS > 20_000 || p.Evidence != domain.EvidenceApproximate || p.Reason != domain.ReasonLastHeartbeat {
			t.Errorf("the end is derived from the heartbeat: %s", showExecutions([]*domain.ExecutionAttempt{a}))
		}
	})
}

func TestJobAttemptsPhaseSeparationAndHeadMemberLineage(t *testing.T) {
	t.Parallel()
	t.Run("build", func(t *testing.T) {
		t.Parallel()
		be := newBuildEnv(t, 8)
		be.cfg.MachineName = "box"
		be.inv = fakeInventory{inv: rootdomain.HostInventory{Devices: map[rootdomain.DeviceClass][]rootdomain.HostDevice{
			rootdomain.DeviceClassGPU: {{Path: "/dev/kfd", Shared: true}},
		}}}
		be.build()
		doc := strings.Replace(be.buildDoc("b", "main"), `"build":`, `"device_classes":["gpu"],"build":`, 1)
		be.submit(doc)
		be.run(be.is("b", domain.JobDone), nil)
		a := be.oneExecution("b")
		eq(t, "phases", kindsOf(a), "setup setup fetch setup command setup command collect")
		eq(t, "node", a.NodeID, "box")
		if a.MemoryMiB == nil || *a.MemoryMiB != 8192 || a.VCPUs != nil || a.DeviceClasses == nil || !slices.Equal(*a.DeviceClasses, []string{"gpu"}) {
			t.Errorf("allocation: %v %v %v", a.MemoryMiB, a.VCPUs, a.DeviceClasses)
		}
		ids := map[string]bool{}
		var last time.Time
		for _, p := range a.Phases {
			if p.Evidence != domain.EvidenceMeasured || p.DurationMS == nil || p.StartedAt.Before(last) || ids[p.ID] {
				t.Errorf("phase %+v", p)
			}
			ids[p.ID], last = true, *p.FinishedAt
		}
		fetch, cmds := phasesOf(a, domain.PhaseFetch)[0], phasesOf(a, domain.PhaseCommand)
		if fetch.StepID != "step-1" || cmds[0].StepID != "step-2" || cmds[1].StepID != "step-3" || cmds[0].StepName == "" {
			t.Errorf("steps: %s", showExecutions([]*domain.ExecutionAttempt{a}))
		}
	})
	t.Run("none allocated", func(t *testing.T) {
		t.Parallel()
		be := newBuildEnv(t, 8)
		be.submit(be.buildDoc("b", "main"))
		be.run(be.is("b", domain.JobDone), nil)
		if a := be.oneExecution("b"); a.DeviceClasses == nil || len(*a.DeviceClasses) != 0 {
			t.Errorf("no device class is an observation, not an unknown: %v", a.DeviceClasses)
		}
	})
	t.Run("an image that may be pulled", func(t *testing.T) {
		t.Parallel()
		be := newBuildEnvSteps(t, 8, func(l *cmdLog) domain.StepRunner { return captureStepRunner{StepRunner: l} })
		be.prof.Wrapper, be.prof.Image, be.prof.Artifacts = nil, "registry.example.invalid/absent:1", nil
		be.submit(be.buildDoc("b", "main"))
		be.run(func() bool { return be.job("b").State.Terminal() }, nil)
		a := be.oneExecution("b")
		if m := phasesOf(a, domain.PhaseMixed); len(m) == 0 || m[0].Reason != domain.ReasonNotSeparated || len(phasesOf(a, domain.PhaseCommand)) != 0 {
			t.Errorf("a pull that cannot be told from the command is not command time: %s", showExecutions([]*domain.ExecutionAttempt{a}))
		}
	})
	t.Run("main lane", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.add("m", ram16, 5, "--spans", "1")
		e.run(e.is("m", domain.JobDone), nil)
		eq(t, "phases", kindsOf(e.oneExecution("m")), "fetch install setup command collect")
	})
	t.Run("a wait is in no phase", func(t *testing.T) {
		t.Parallel()
		e, _ := rscEnv(t)
		e.resPut("ready_after", "1000000")
		e.submit(e.doc("w", base, 5, "needy", "--spans", "1"))
		stop := e.startDaemon()
		var seen time.Time
		checks := 0
		e.await("the wait in no phase", func() bool {
			l := e.executions("w")
			if len(l) != 1 || kindsOf(l[0]) != "fetch install" || l[0].OpenPhase() != nil {
				return false
			}
			if checks == 0 {
				checks = e.resCalls("ready ")
			}
			if e.resCalls("ready ") < checks+3 { // it goes on waiting
				return false
			}
			seen = time.Now().UTC().Truncate(time.Millisecond)
			return true
		}, stop)
		e.resPut("ready_after", "0")
		e.await("the job to finish", e.is("w", domain.JobDone), stop)
		stop()
		a := e.oneExecution("w")
		eq(t, "phases", kindsOf(a), "fetch install setup command collect")
		if setup := phasesOf(a, domain.PhaseSetup)[0]; setup.StartedAt.Before(seen) {
			t.Errorf("the wait counts as setup: %s", showExecutions([]*domain.ExecutionAttempt{a}))
		}
	})
	t.Run("head and member", func(t *testing.T) {
		t.Parallel()
		e, f := newHead(t, "m1")
		e.submit(placedBuild)
		e.run(e.is("b", domain.JobRunning), nil)
		head := e.oneExecution("b") // the member has no record yet: the head's stands alone
		if head.Role != domain.ExecutionHead || head.MemberJobID != "b.p1" || head.State != domain.ExecutionRunning || head.NodeID != "head" ||
			len(head.Phases) != 0 || head.MemoryMiB != nil || head.DeviceClasses != nil {
			t.Fatalf("head: %s", showExecutions([]*domain.ExecutionAttempt{head}))
		}
		now := time.Now().UTC()
		ran := &domain.ExecutionAttempt{ID: "exa_m", JobID: "b.p1", Attempt: 1, Role: domain.ExecutionWorker, HeadJobID: "b", NodeID: "m1",
			State: domain.ExecutionDone, StartedAt: &now, FinishedAt: &now, Evidence: domain.EvidenceMeasured}
		f.set("m1", func(m *fakeMember) {
			m.executions = map[string][]*domain.ExecutionAttempt{"b.p1": {ran, {ID: "exa_x", JobID: "other", Role: domain.ExecutionWorker, HeadJobID: "b"}}}
		})
		f.jobState("m1", "b.p1", domain.JobDone, "")
		e.build() // the head restarts meanwhile: its record goes on
		e.run(e.is("b", domain.JobDone), nil)
		list := e.executions("b")
		if len(list) != 2 || list[0].ID != head.ID || list[0].State != domain.ExecutionDone || list[1].ID != "exa_m" || list[1].NodeID != "m1" {
			t.Fatalf("head and member: %s", showExecutions(list))
		}
		workers := 0
		for _, a := range list {
			if a.Role == domain.ExecutionWorker {
				workers++
			}
		}
		eq(t, "workers", workers, 1)
	})
	t.Run("member lost, placed again", func(t *testing.T) {
		t.Parallel()
		e, f := newHead(t)
		f.set("m2", func(m *fakeMember) { m.free = 10 })
		e.submit(placedBuild)
		e.run(e.is("b", domain.JobRunning), nil)
		f.jobState("m1", "b.p1", domain.JobFailed, domain.CodeNotResumable)
		e.run(func() bool {
			c := cluster(e, "b")
			return c.MemberJob == "b.p2" && e.job("b").State == domain.JobRunning
		}, nil)
		list := e.executions("b")
		if len(list) != 2 || list[0].MemberJobID != "b.p1" || list[0].State != domain.ExecutionFailed || list[1].MemberJobID != "b.p2" || list[0].ID == list[1].ID {
			t.Fatalf("one head record for each placement: %s", showExecutions(list))
		}
		f.set("m2", func(m *fakeMember) { m.down = true })
		e.run(func() bool { return cluster(e, "b").Unknown }, nil)
		if a := e.executions("b")[1]; a.State != domain.ExecutionLost || a.Reason != domain.ReasonMemberUnreachable || a.FinishedAt != nil {
			t.Errorf("unreachable: %s", showExecutions([]*domain.ExecutionAttempt{a}))
		}
	})
	t.Run("member records its head", func(t *testing.T) {
		t.Parallel()
		be := newBuildEnv(t, 8)
		spec, err := domain.ParseJob([]byte(be.buildDoc("b.p1", "main")), be.cfg.Policy)
		if err != nil {
			t.Fatal(err)
		}
		spec.PlacedBy = &domain.PlacedBy{Head: "head", Job: "b"}
		if err := be.store.CreateJob(context.Background(), &domain.Job{ID: "b.p1", Owner: "o", Attempt: 1, State: domain.JobPending, ServerKey: spec.Server.Key(), Spec: *spec}); err != nil {
			t.Fatal(err)
		}
		be.run(be.is("b.p1", domain.JobDone), nil)
		if a := be.oneExecution("b.p1"); a.Role != domain.ExecutionWorker || a.HeadJobID != "b" || a.MemberJobID != "" {
			t.Errorf("member: %s", showExecutions([]*domain.ExecutionAttempt{a}))
		}
	})
}
