package service_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// timedJob submits a job with a time budget of budget minutes for the whole job and step
// minutes for each step. The submit check takes whole minutes only, so the budgets are the
// policy's defaults here, which a job without guards gets as they are. lane is "" (the main
// lane, with its server) or the background lane. args follow the tool's own flags (the marker
// is added here, and --ignore-server for the background lane).
func (e *env) timedJob(id, lane, tool string, budget, step float64, args ...string) {
	e.t.Helper()
	e.cfg.Policy.DefaultGuards.JobTimeoutMin, e.cfg.Policy.DefaultGuards.StepTimeoutMin = budget, step
	e.build()
	base := []string{"exp1", "--marker", e.marker}
	laneField, server := "", ""
	if lane == domain.LaneBackground {
		laneField = `"lane":"background",`
		base = append(base, "--ignore-server")
	} else {
		server = `"server":` + ram16 + ","
	}
	doc := fmt.Sprintf(`{"id":%q,"owner":"tester","priority":5,%s%s"steps":[{"tool":%q,"args":%s}]}`,
		id, laneField, server, tool, jsonList(append(base, args...)))
	e.submit(doc)
}

func (e *env) timedClock() (*stallClock, string) {
	e.t.Helper()
	clk := &stallClock{t: time.Now()}
	e.cfg.Now = clk.Now
	e.cfg.GuardPoll = 20 * time.Millisecond
	e.build()
	hold := filepath.Join(e.dir, "hold")
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = os.Remove(hold) })
	return clk, hold
}

// timeLanes are the two lanes a time limit is tested in, with the tool each lane runs.
var timeLanes = []struct{ name, lane, tool string }{
	{"main", "", "fake"},
	{"background", domain.LaneBackground, "fetch"},
}

// A job's time limit counts only the time it runs. Paused for longer than the whole budget,
// it is not timed out when it resumes, and the time it ran before the pause still counts. The
// running time is kept across a daemon restart.
func TestJobTimeLimitCountsOnlyRunningTime(t *testing.T) {
	t.Parallel()
	for _, tc := range timeLanes {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			clk, hold := e.timedClock()
			ctx := context.Background()
			// budget 0.1 min (6 s); held until paused and again until resumed
			e.timedJob("tl", tc.lane, tc.tool, 0.1, 180, "--spans", "3", "--sleep", "0.01", "--hold", hold)
			e.run(e.is("tl", domain.JobPaused), func() {
				clk.Add(2 * time.Second)
				if _, err := e.svc.PauseJob(ctx, "tl", domain.PauseNow, ""); err != nil {
					t.Errorf("pause: %v", err)
				}
			})
			ran := e.job("tl").Run.RanSeconds
			if ran < 1 || ran > 5 {
				t.Errorf("running time before the pause %.2f s, want about 2 s", ran)
			}
			e.build() // a daemon restart while the job is paused
			if got := e.job("tl").Run.RanSeconds; got != ran {
				t.Errorf("running time after a restart %v, want %v", got, ran)
			}
			clk.Add(10 * time.Second) // paused for longer than the whole budget
			if _, err := e.svc.ResumeJob(ctx, "tl"); err != nil {
				t.Fatal(err)
			}
			e.run(func() bool {
				st := e.job("tl").State
				return st == domain.JobDone || st == domain.JobFailed
			}, func() {
				clk.Add(1 * time.Second)
				_ = os.Remove(hold)
			})
			j := e.job("tl")
			eq(t, "state after the resume", j.State, domain.JobDone)
			eq(t, "error", j.Error, "")
			eq(t, "error detail", j.Run.ErrorDetail, "")
			if j.Run.RanSeconds <= ran {
				t.Errorf("running time %.2f s after the resume: the rest of the job did not count", j.Run.RanSeconds)
			}
		})
	}
}

// A job that really runs past its budget is stopped, and the error says how long it ran and how
// much time was not counted.
func TestJobPastItsBudgetIsStopped(t *testing.T) {
	t.Parallel()
	for _, tc := range timeLanes {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			clk, hold := e.timedClock()
			e.timedJob("tp", tc.lane, tc.tool, 0.1, 180, "--spans", "3", "--sleep", "0.01", "--hold", hold)
			e.run(e.is("tp", domain.JobFailed), func() {
				clk.Add(7 * time.Second)
			})
			j := e.job("tp")
			eq(t, "state", j.State, domain.JobFailed)
			eq(t, "error", j.Error, domain.OutcomeTimeout)
			eq(t, "error detail", j.Run.ErrorDetail, "job time limit 0.1 min reached (0 min running, not counting 0 min paused or waiting)")
			eq(t, "step outcome", j.Run.Steps[0].Outcome, domain.OutcomeTimeout)
		})
	}
}

// After a pause the budget left is the budget minus the running time before it: a job that ran
// 2 s of its 6 s budget has about 4 s left after its resume, and no more.
func TestRemainingBudgetAfterAPause(t *testing.T) {
	t.Parallel()
	for _, tc := range timeLanes {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			clk, hold := e.timedClock()
			ctx := context.Background()
			e.timedJob("tr", tc.lane, tc.tool, 0.1, 180, "--spans", "3", "--sleep", "0.01", "--hold", hold)
			e.run(e.is("tr", domain.JobPaused), func() {
				clk.Add(2 * time.Second)
				if _, err := e.svc.PauseJob(ctx, "tr", domain.PauseNow, ""); err != nil {
					t.Errorf("pause: %v", err)
				}
			})
			if _, err := e.svc.ResumeJob(ctx, "tr"); err != nil {
				t.Fatal(err)
			}
			e.run(e.is("tr", domain.JobFailed), func() {
				clk.Add(3 * time.Second)
				time.Sleep(60 * time.Millisecond)
				if st := e.job("tr").State; st != domain.JobRunning {
					t.Errorf("the resumed job had state %v after 3 s, want running (about 4 s left)", st)
				}
				clk.Add(2 * time.Second)
			})
			j := e.job("tr")
			eq(t, "error", j.Error, domain.OutcomeTimeout)
			if !strings.HasPrefix(j.Run.ErrorDetail, "job time limit 0.1 min reached (0 min running") {
				t.Errorf("error detail %q", j.Run.ErrorDetail)
			}
		})
	}
}

// A step that yields runs again with its own step time limit: the time before the yield and the
// wait for the resume do not use it up. The step limit is 3 s and the wait is 5 s.
func TestRerunAfterYieldGetsAFreshStepTimeout(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	clk, _ := e.timedClock()
	ctx := context.Background()
	e.timedJob("ry", "", "yielder", 720, 0.05, "--spans", "3", "--sleep", "0.01", "--exit-first", "75")
	e.run(e.is("ry", domain.JobPaused), nil)
	if j := e.job("ry"); j.Run.Pause == nil || j.Run.Pause.Server != domain.ServerYield {
		t.Fatalf("the job did not yield: %+v", j.Run.Pause)
	}
	clk.Add(5 * time.Second) // longer than the step's own limit
	if _, err := e.svc.ResumeJob(ctx, "ry"); err != nil {
		t.Fatal(err)
	}
	e.run(e.is("ry", domain.JobDone), nil)
	j := e.job("ry")
	eq(t, "state", j.State, domain.JobDone)
	eq(t, "outcomes", outcomes(j), domain.OutcomeOK)
	eq(t, "step resumes", j.Run.Steps[0].Resumes, 1)
}
