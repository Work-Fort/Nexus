package service_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// A tool whose exit status is in its yield_exits ("temporary failure, run me again") yields
// instead of failing. These tests use the stand-in tool "yielder" (yield_exits: [75]).

// ydoc is a job document with the given steps, each {tool, args...}; top is raw JSON members.
func (e *env) ydoc(id, server string, prio int, top string, steps ...[]string) string {
	var parts []string
	for _, s := range steps {
		args, _ := json.Marshal(append([]string{"exp1", "--marker", e.marker}, s[1:]...))
		step := fmt.Sprintf(`{"tool":%q,"args":%s`, s[0], args)
		parts = append(parts, step+"}")
	}
	if top != "" {
		top = "," + top
	}
	return fmt.Sprintf(`{"id":%q,"owner":"tester","priority":%d,"server":%s%s,"steps":[%s]}`, id, prio, server, top, strings.Join(parts, ","))
}

func (e *env) invocations(j *domain.Job, step int) int {
	b, _ := os.ReadFile(filepath.Join(j.Run.Steps[step].Out, "invocations"))
	return strings.Count(string(b), "\n") // one line per run of the tool
}

// postBody returns the body of the first post with this title.
func (e *env) postBody(title string) (domain.Notification, bool) {
	for _, n := range e.note.all() {
		if n.Title == title {
			return n, true
		}
	}
	return domain.Notification{}, false
}

// A main-lane step that exits 75 with no pause asked yields: the step is "yielded" (not
// failed), the later steps do not run, the baseline and the GPU clocks are put back and
// the next job runs. resume-job puts the job back in line; its server is installed again
// and the same step runs again with the same --out, the finished step before it does not.
func TestYieldMainLaneAndResume(t *testing.T) {
	t.Parallel()
	e := gpuEnv(t)
	ctx := context.Background()
	e.submit(e.ydoc("y1", ram16, 5, `"gpu_clocks":`+pinned,
		[]string{"fake", "--spans", "2"},
		[]string{"yielder", "--spans", "3", "--sleep", "0.1", "--exit-first", "75"},
		[]string{"fake", "--spans", "1"}))
	e.add("o1", ram8, 1)
	e.run(func() bool { return e.is("y1", domain.JobPaused)() && e.is("o1", domain.JobDone)() }, nil)

	y1 := e.job("y1")
	eq(t, "outcomes", outcomes(y1), "ok yielded ")
	st := y1.Run.Steps[1]
	if st.Exit == nil || *st.Exit != 75 {
		t.Errorf("exit %v, want 75", st.Exit)
	}
	eq(t, "step error", st.Error, "")
	eq(t, "step yield reason", st.YieldReason, domain.YieldToolExit)
	eq(t, "step yield exit", st.YieldExit, 75)
	eq(t, "yields", y1.Run.Yields, 1)
	eq(t, "priority kept", y1.Priority, 5)
	p := y1.Run.Pause
	if p == nil || p.Server != domain.ServerYield || p.Mode != domain.PauseToolExit || p.Step != st.Name || p.YieldReason != domain.YieldToolExit || p.YieldExit != 75 {
		t.Fatalf("pause info: %+v", p)
	}
	eq(t, "the job's error", y1.Error, "")
	// the next pending job ran while y1 waits, with the baseline restored in between
	eq(t, "o1", e.job("o1").State, domain.JobDone)
	eq(t, "restarts", strings.Join(e.restarts(), " "), strings.Join([]string{e.variantSHA(ram16), e.baseSHA, e.variantSHA(ram8), e.baseSHA}, " "))
	e.assertBaseline()
	eq(t, "GPU level", e.gpuLevel(), "auto")
	eq(t, "GPU marked", e.gpuMarked(), false)
	q, _ := e.svc.Queue(ctx)
	if q.HeldBy != "" || len(q.PausedJobs) != 1 {
		t.Fatalf("queue: held by %q, paused %+v", q.HeldBy, q.PausedJobs)
	}
	if pj := q.PausedJobs[0]; pj.Server != domain.ServerYield || pj.YieldReason != domain.YieldToolExit || pj.YieldExit != 75 || pj.Yields != 1 || pj.Step != st.Name {
		t.Errorf("paused job: %+v", pj)
	}
	titles := strings.Join(e.note.titles(), "|")
	eq(t, "no failure posted", strings.Contains(titles, "failed"), false)
	eq(t, "no pause post", strings.Contains(titles, "job paused"), false)
	eq(t, "one yield post", count(e.note.titles(), "nexus step yielded y1/"+st.Name), 1)
	n, _ := e.postBody("nexus step yielded y1/" + st.Name)
	eq(t, "priority", n.Priority, 4)
	got := map[string]string{}
	for k, v := range n.Body {
		got[k] = fmt.Sprint(v)
	}
	eq(t, "body", fmt.Sprint(got), fmt.Sprint(map[string]string{"job": "y1", "step": st.Name, "exit": "75", "yields": "1", "lane": "main"}))

	// resume: it waits in the order, then installs its server again and reruns step 2 only
	out := st.Out
	res, err := e.svc.ResumeJob(ctx, "y1")
	if err != nil || !res.InTurn || res.Step != st.Name || res.RestartsStep {
		t.Fatalf("resume: %+v %v", res, err)
	}
	e.run(e.is("y1", domain.JobDone), nil)
	y1 = e.job("y1")
	eq(t, "outcomes after the resume", outcomes(y1), "ok ok ok")
	eq(t, "same --out", y1.Run.Steps[1].Out, out)
	eq(t, "step resumes", y1.Run.Steps[1].Resumes, 1)
	eq(t, "first step resumes", y1.Run.Steps[0].Resumes, 0)
	eq(t, "first step runs", e.invocations(y1, 0), 1)
	eq(t, "yielded step runs", e.invocations(y1, 1), 2)
	eq(t, "last step runs", e.invocations(y1, 2), 1)
	eq(t, "spans kept", len(spanFiles(y1, 1)), 3)
	if st := y1.Run.Steps[1]; st.Exit == nil || *st.Exit != 0 {
		t.Errorf("exit after the rerun: %v", st.Exit)
	}
	if got := e.restarts(); len(got) < 5 || got[4] != e.variantSHA(ram16) {
		t.Errorf("restarts %v: the server has to be installed again on resume", got)
	}
	eq(t, "job resumed post", count(e.note.titles(), "nexus job resumed y1"), 1)
	e.assertBaseline()
	eq(t, "GPU level at the end", e.gpuLevel(), "auto")
}

// Exit 75 is also "paused cleanly" for a tool that is paused by file. With a pause asked
// for the old path is taken, unchanged; without one the same exit is a yield.
func TestYieldExitWithAPauseAskedTakesThePausePath(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.submit(e.ydoc("p1", base, 0, "", []string{"yielder_file", "--spans", "30", "--sleep", "0.25", "--progress", "yes", "--honour-pause"}))
	e.run(e.is("p1", domain.JobPaused), func() {
		e.stepWith("p1", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 2 })
		if res, err := e.svc.PauseJob(ctx, "p1", "", ""); err != nil || res.Wait != "tasks" {
			t.Errorf("pause: %+v %v", res, err)
		}
	})
	p1 := e.job("p1")
	eq(t, "outcome", outcomes(p1), domain.OutcomePaused)
	eq(t, "yields", p1.Run.Yields, 0)
	eq(t, "step yield reason", p1.Run.Steps[0].YieldReason, "")
	if p := p1.Run.Pause; p == nil || p.Mode != domain.PauseGraceful || p.Server != domain.ServerHold || p.YieldReason != "" {
		t.Errorf("pause info: %+v", p)
	}
	titles := e.note.titles()
	eq(t, "job paused post", count(titles, "nexus job paused p1"), 1)
	eq(t, "no yield post", strings.Contains(strings.Join(titles, "|"), "yielded"), false)
	if q, _ := e.svc.Queue(ctx); q.HeldBy != "p1" {
		t.Errorf("the job holds the server: held by %q", q.HeldBy)
	}
	if _, err := e.svc.Cancel(ctx, "p1"); err != nil {
		t.Fatal(err)
	}

	// no pause asked for: the same status is a yield
	e.submit(e.ydoc("p2", base, 0, "", []string{"yielder_file", "--spans", "2", "--exit-first", "75"}))
	e.run(e.is("p2", domain.JobPaused), nil)
	p2 := e.job("p2")
	eq(t, "outcome", outcomes(p2), domain.OutcomeYielded)
	eq(t, "yields", p2.Run.Yields, 1)
	if p := p2.Run.Pause; p == nil || p.Server != domain.ServerYield {
		t.Errorf("pause info: %+v", p)
	}
}

// A status that is not in the tool's yield_exits fails the step as it always did, and so
// does 75 for a tool that has no yield_exits.
func TestExitOutsideYieldExitsFails(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.submit(e.ydoc("f1", base, 3, "", []string{"yielder", "--exit", "3"}, []string{"fake", "--spans", "1"}))
	e.submit(e.ydoc("f2", base, 2, "", []string{"fake", "--exit", "75"}))
	e.runAll()
	f1, f2 := e.job("f1"), e.job("f2")
	eq(t, "f1 state", f1.State, domain.JobFailed)
	eq(t, "f1 error", f1.Error, domain.CodeStepFailed)
	eq(t, "f1 outcomes", outcomes(f1), "failed ok") // a failed step does not stop the next one
	eq(t, "f1 yields", f1.Run.Yields, 0)
	eq(t, "f2 state", f2.State, domain.JobFailed)
	eq(t, "f2 outcomes", outcomes(f2), domain.OutcomeFailed)
	eq(t, "no yield post", strings.Contains(strings.Join(e.note.titles(), "|"), "yielded"), false)
}

// More than limits.max_tool_yields yields of one job fail the step with yield_limit.
func TestYieldLimit(t *testing.T) {
	t.Parallel()
	for _, limit := range []int{0, 1} { // 0: the default, 3
		want := limit
		if want == 0 {
			want = 3
		}
		t.Run(fmt.Sprint("limit", want), func(t *testing.T) {
			e := newEnv(t)
			e.cfg.MaxToolYields = limit
			e.build()
			ctx := context.Background()
			e.submit(e.ydoc("l1", base, 0, "", []string{"yielder", "--spans", "1", "--exit", "75"}, []string{"fake", "--spans", "1"}))
			for n := 1; n <= want; n++ {
				e.run(func() bool { j := e.job("l1"); return j.State == domain.JobPaused && j.Run.Yields == n }, nil)
				l1 := e.job("l1")
				eq(t, fmt.Sprint("yields after ", n), l1.Run.Yields, n)
				eq(t, fmt.Sprint("outcome after ", n), outcomes(l1), domain.OutcomeYielded+" ")
				if _, err := e.svc.ResumeJob(ctx, "l1"); err != nil {
					t.Fatal(err)
				}
			}
			e.run(e.is("l1", domain.JobFailed), nil)
			l1 := e.job("l1")
			eq(t, "yields", l1.Run.Yields, want)
			eq(t, "outcomes: the later step did not run", outcomes(l1), domain.OutcomeFailed+" "+domain.OutcomeSkipped)
			eq(t, "step error", l1.Run.Steps[0].Error, domain.CodeYieldLimit)
			eq(t, "job error", l1.Error, domain.CodeYieldLimit)
			eq(t, "the later step's directory", exists(filepath.Join(l1.Run.Results, l1.Run.Steps[1].Name)), false)
			if n, ok := e.postBody("nexus job failed l1"); !ok || fmt.Sprint(n.Body["error"]) != domain.CodeYieldLimit || n.Priority != 4 {
				t.Errorf("job failed post: %+v %v", n, ok)
			}
			e.assertBaseline()
			eq(t, "yield posts", count(e.note.titles(), "nexus step yielded l1/"+l1.Run.Steps[0].Name), want)
			eq(t, "step resumes", l1.Run.Steps[0].Resumes, want)
		})
	}
}

// A background step that yields frees its slot: the next background job runs, nothing is
// installed or restored, and resume-job reruns the same step.
func TestYieldBackgroundLane(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.cfg.Policy.BackgroundTools = []string{"fetch", "fetchy"}
	e.build()
	args := jsonList([]string{"exp1", "--marker", e.marker, "--ignore-server", "--spans", "2", "--exit-first", "75"})
	e.submit(fmt.Sprintf(`{"id":"b1","owner":"tester","priority":5,"lane":"background","steps":[{"tool":"fetchy","args":%s}]}`, args))
	e.submit(e.bg("b2", 0, "--spans", "1"))
	e.run(func() bool { return e.is("b1", domain.JobPaused)() && e.is("b2", domain.JobDone)() }, nil)
	b1 := e.job("b1")
	eq(t, "outcomes", outcomes(b1), domain.OutcomeYielded)
	eq(t, "yields", b1.Run.Yields, 1)
	if p := b1.Run.Pause; p == nil || p.YieldReason != domain.YieldToolExit || p.YieldExit != 75 {
		t.Errorf("pause info: %+v", p)
	}
	eq(t, "no restarts", len(e.restarts()), 0)
	n, ok := e.postBody("nexus step yielded b1/" + b1.Run.Steps[0].Name)
	if !ok || n.Priority != 4 || fmt.Sprint(n.Body["lane"]) != "background" || fmt.Sprint(n.Body["exit"]) != "75" || fmt.Sprint(n.Body["yields"]) != "1" {
		t.Errorf("post: %+v %v", n, ok)
	}
	if q, _ := e.svc.Queue(ctx); q.HeldBy != "" || len(q.PausedJobs) != 1 || q.PausedJobs[0].Lane != domain.LaneBackground || q.PausedJobs[0].YieldExit != 75 {
		t.Errorf("queue: %+v", q.PausedJobs)
	}
	res, err := e.svc.ResumeJob(ctx, "b1")
	if err != nil || res.InTurn || res.Step != b1.Run.Steps[0].Name {
		t.Fatalf("resume: %+v %v", res, err)
	}
	e.run(e.is("b1", domain.JobDone), nil)
	b1 = e.job("b1")
	eq(t, "outcomes after the resume", outcomes(b1), domain.OutcomeOK)
	eq(t, "step resumes", b1.Run.Steps[0].Resumes, 1)
	eq(t, "step runs", e.invocations(b1, 0), 2)
	eq(t, "spans", len(spanFiles(b1, 0)), 2)
	eq(t, "no restarts at the end", len(e.restarts()), 0)
}

// A yield is a pause: it survives a restart of the daemon, still yielded, and can be
// resumed afterwards.
func TestYieldSurvivesARestart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.submit(e.ydoc("r1", ram16, 0, "", []string{"yielder", "--spans", "2", "--exit-first", "75"}))
	e.run(e.is("r1", domain.JobPaused), nil)
	e.build() // the next daemon start
	end := time.Now().Add(600 * time.Millisecond)
	e.run(func() bool { return time.Now().After(end) }, nil)
	r1 := e.job("r1")
	eq(t, "state", r1.State, domain.JobPaused)
	eq(t, "outcome", outcomes(r1), domain.OutcomeYielded)
	if p := r1.Run.Pause; p == nil || p.Server != domain.ServerYield || p.YieldReason != domain.YieldToolExit || p.YieldExit != 75 {
		t.Errorf("pause info after the restart: %+v", p)
	}
	q, _ := e.svc.Queue(ctx)
	if q.HeldBy != "" || len(q.PausedJobs) != 1 || q.PausedJobs[0].YieldExit != 75 || q.PausedJobs[0].Yields != 1 {
		t.Errorf("queue after the restart: held by %q, %+v", q.HeldBy, q.PausedJobs)
	}
	eq(t, "unit", e.unitSHA(), e.baseSHA)
	if _, err := e.svc.ResumeJob(ctx, "r1"); err != nil {
		t.Fatal(err)
	}
	e.run(e.is("r1", domain.JobDone), nil)
	r1 = e.job("r1")
	eq(t, "outcome", outcomes(r1), domain.OutcomeOK)
	eq(t, "step runs", e.invocations(r1, 0), 2)
	eq(t, "yields", r1.Run.Yields, 1)
}

func bodyOf(n domain.Notification) string {
	keys := make([]string, 0, len(n.Body))
	for k, v := range n.Body {
		keys = append(keys, fmt.Sprintf("%s=%v", k, v))
	}
	sortStrings(keys)
	return strings.Join(keys, " ")
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// What a pause says: for a main job the server choice and, for a hold, that the main lane is
// held; for a background job nothing about a server, only that its slot is freed and the
// main lane continues. The reply and the ntfy body say the same.
func TestPauseWordsPerLane(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.add("h1", ram16, 0, "--spans", "12", "--sleep", "0.25", "--progress", "yes")
	var hold *struct{ msg, server, lane string }
	e.run(e.is("h1", domain.JobPaused), func() {
		e.stepWith("h1", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 1 })
		res, err := e.svc.PauseJob(ctx, "h1", "", "")
		if err != nil {
			t.Error(err)
			return
		}
		hold = &struct{ msg, server, lane string }{res.Message, res.Server, res.Lane}
	})
	if hold == nil {
		t.Fatal("no reply")
	}
	eq(t, "hold server", hold.server, domain.ServerHold)
	eq(t, "hold lane", hold.lane, domain.LaneMain)
	eq(t, "hold message", hold.msg, "the variant stays installed and no other job runs until resume-job or cancel; the main lane is held; use --yield (pause-job --yield) to let other jobs run")
	n, _ := e.postBody("nexus job paused h1")
	for _, want := range []string{"job=h1", "mode=graceful", "server=hold"} {
		if !strings.Contains(bodyOf(n), want) {
			t.Errorf("main hold body %q lacks %s", bodyOf(n), want)
		}
	}
	eq(t, "main hold body has no lane", strings.Contains(bodyOf(n), "lane="), false)
	if _, err := e.svc.Cancel(ctx, "h1"); err != nil {
		t.Fatal(err)
	}

	e.add("h2", ram16, 0, "--spans", "12", "--sleep", "0.25", "--progress", "yes")
	var yield string
	e.run(e.is("h2", domain.JobPaused), func() {
		e.stepWith("h2", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 1 })
		res, err := e.svc.PauseJob(ctx, "h2", "", domain.ServerYield)
		if err != nil {
			t.Error(err)
			return
		}
		yield = res.Message
	})
	eq(t, "yield message", yield, "the baseline is then restored and other jobs run; the variant is installed again on resume")

	e.submit(e.bg("b1", 0, "--spans", "12", "--sleep", "0.25", "--progress", "yes"))
	var bgMsg, bgServer, bgLane string
	e.run(e.is("b1", domain.JobPaused), func() {
		e.stepWith("b1", func(s domain.StepResult) bool { return s.Progress != nil && s.Progress.Done >= 1 })
		res, err := e.svc.PauseJob(ctx, "b1", "", domain.ServerHold)
		if err != nil {
			t.Error(err)
			return
		}
		bgMsg, bgServer, bgLane = res.Message, res.Server, res.Lane
	})
	eq(t, "background message", bgMsg, "this job's background slot is freed while it is paused (resume-job takes a slot again when one is free); the main lane continues")
	eq(t, "background server (as asked; it changes nothing)", bgServer, domain.ServerHold)
	eq(t, "background lane", bgLane, domain.LaneBackground)
	n, _ = e.postBody("nexus job paused b1")
	if strings.Contains(bodyOf(n), "server") || !strings.Contains(bodyOf(n), "lane=background") || !strings.Contains(bodyOf(n), "job=b1") {
		t.Errorf("background pause body: %s", bodyOf(n))
	}
	// resuming a background job says nothing of a turn in the main lane's order
	if res, err := e.svc.ResumeJob(ctx, "b1"); err != nil || res.InTurn {
		t.Errorf("resume of a background job: %+v %v", res, err)
	}
}
