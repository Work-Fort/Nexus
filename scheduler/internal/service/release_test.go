package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// A job paused with its server held can give the server up with pause-job --yield: the
// variant is replaced by the baseline, other jobs run, the job stays paused with server
// yield, and a resume brings its server back as that of a yield-paused job. A repeat is a
// no-op, and a state that is not paused with a held server is refused with what is allowed.
func TestPauseYieldReleasesAHeldServer(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.add("h1", ram16, 5, "--spans", "12", "--sleep", "0.25", "--progress", "yes")
	e.add("o1", ram8, 1)
	e.run(e.is("h1", domain.JobPaused), func() {
		e.stepWith("h1", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 2 })
		if _, err := e.svc.PauseJob(ctx, "h1", "", domain.ServerHold); err != nil {
			t.Error(err)
		}
	})
	eq(t, "server while held", e.job("h1").Run.Pause.Server, domain.ServerHold)
	eq(t, "unit while held", e.unitSHA(), e.variantSHA(ram16))

	// the other job waits while the server is held; the release lets it run
	r0, err := e.svc.PauseJob(ctx, "h1", "", domain.ServerYield)
	if err != nil || !r0.Release || r0.Already || r0.Server != domain.ServerYield {
		t.Fatalf("release: %+v %v", r0, err)
	}
	e.run(e.is("o1", domain.JobDone), nil)
	h1 := e.job("h1")
	eq(t, "state after the release", h1.State, domain.JobPaused)
	eq(t, "server after the release", h1.Run.Pause.Server, domain.ServerYield)
	eq(t, "the other job ran", e.job("o1").State, domain.JobDone)
	e.assertBaseline()
	q, err := e.svc.Queue(ctx)
	if err != nil || q.HeldBy != "" || len(q.PausedJobs) != 1 || q.PausedJobs[0].Server != domain.ServerYield || q.PausedJobs[0].ResumeRequested {
		t.Errorf("queue: held by %q, paused %+v, %v", q.HeldBy, q.PausedJobs, err)
	}
	eq(t, "release posts", count(e.note.titles(), "nexus job released its server h1"), 1)

	// a repeat changes nothing and says so
	r, err := e.svc.PauseJob(ctx, "h1", "", domain.ServerYield)
	if err != nil || !r.Already || r.Release || !strings.Contains(r.Message, "already paused with server yield") {
		t.Errorf("repeat: %+v %v", r, err)
	}
	eq(t, "release posts after a repeat", count(e.note.titles(), "nexus job released its server h1"), 1)
	// hold on a paused job keeps today's error, which says what is allowed
	if _, err := e.svc.PauseJob(ctx, "h1", "", ""); !errors.Is(err, domain.ErrNotRunning) || !strings.Contains(err.Error(), "--yield") {
		t.Errorf("hold on a paused job: %v", err)
	}

	// resume: the job waits for its turn, its server is installed again and it finishes
	rr, err := e.svc.ResumeJob(ctx, "h1")
	if err != nil || !rr.InTurn {
		t.Fatalf("resume: %+v %v", rr, err)
	}
	e.run(e.is("h1", domain.JobDone), nil)
	h1 = e.job("h1")
	eq(t, "outcomes", outcomes(h1), domain.OutcomeOK)
	eq(t, "step resumes", h1.Run.Steps[0].Resumes, 1)
	eq(t, "spans", len(spanFiles(h1, 0)), 12)
	if got := e.restarts(); len(got) < 4 || got[len(got)-2] != e.variantSHA(ram16) {
		t.Errorf("restarts %v: the variant has to be installed again on resume", got)
	}
	e.assertBaseline()
}

// pause-job --yield is refused for a job that is neither running nor paused holding a server.
func TestPauseYieldRefusedInOtherStates(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.add("p1", ram16, 0)
	if _, err := e.svc.PauseJob(ctx, "p1", "", domain.ServerYield); !errors.Is(err, domain.ErrNotRunning) || !strings.Contains(err.Error(), "released") {
		t.Errorf("pending job: %v", err)
	}
	e.run(e.is("p1", domain.JobDone), nil)
	if _, err := e.svc.PauseJob(ctx, "p1", "", domain.ServerYield); !errors.Is(err, domain.ErrAlreadyFinished) {
		t.Errorf("finished job: %v", err)
	}
}

// A paused job that is asked to resume runs next: its server is not taken away.
func TestPauseYieldRefusedOnAJobThatResumes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.add("g1", ram16, 5, "--spans", "12", "--sleep", "0.25", "--progress", "yes")
	e.run(e.is("g1", domain.JobPaused), func() {
		e.stepWith("g1", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 2 })
		if _, err := e.svc.PauseJob(ctx, "g1", "", ""); err != nil {
			t.Error(err)
		}
	})
	if _, err := e.svc.ResumeJob(ctx, "g1"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.PauseJob(ctx, "g1", "", domain.ServerYield); err == nil {
		t.Error("a job that resumes had its server released")
	}
	e.run(e.is("g1", domain.JobDone), nil)
}
