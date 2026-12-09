package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The states of these tests are made here, by the tests: the program has none.
const (
	wide   = `{"description":"serving with eight slots","server":{"flags":{"--sessions":"8"}}}`
	narrow = `{"description":"serving with two slots","server":{"flags":{"--sessions":"2"}}}`
)

func (e *env) setState(name, doc string) {
	e.t.Helper()
	if _, err := e.svc.SetState(context.Background(), name, []byte(doc), "tester"); err != nil {
		e.t.Fatalf("set state %s: %v", name, err)
	}
}

func (e *env) slots() int {
	resp, err := http.Get(e.cfg.Policy.ServerBaseURL + "/props")
	if err != nil {
		return -1
	}
	defer func() { _ = resp.Body.Close() }()
	var p struct {
		TotalSlots int `json:"total_slots"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&p)
	return p.TotalSlots
}

// installed waits (as an until condition) for a state to be the installed one; "" is the baseline unit.
func (e *env) installed(state string) func() bool {
	return func() bool {
		q, err := e.svc.Queue(context.Background())
		if err != nil || q.CurrentJob != "" {
			return false
		}
		if state == "" {
			return q.Installed == "baseline"
		}
		return q.Installed == "state" && q.InstalledState == state
	}
}

func (e *env) stateSHA(name string) string {
	e.t.Helper()
	d, err := e.svc.GetState(context.Background(), name)
	if err != nil || d.SHA256 == "" {
		e.t.Fatalf("state %s: %v", name, err)
	}
	return d.SHA256
}

func (e *env) idleFor(d time.Duration) {
	end := time.Now().Add(d)
	e.run(func() bool { return time.Now().After(end) }, nil)
}

func kinds(changes []domain.StateChange) string {
	var out []string
	for i := len(changes) - 1; i >= 0; i-- { // oldest first
		c := changes[i]
		switch c.Kind {
		case domain.ChangeInstalled, domain.ChangeBaseline, domain.ChangeJob, domain.ChangeFailed:
			out = append(out, c.Kind+":"+c.From+">"+c.To)
		}
	}
	return strings.Join(out, " ")
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func TestWithoutStatesNothingIsDifferent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	list, err := e.svc.ListStates(ctx, 0, 0)
	if err != nil || list.Total != 0 || len(list.States) != 0 || list.Default != "" {
		t.Fatalf("a new database has states: %+v %v", list, err)
	}
	e.add("j1", ram16, 0)
	e.runAll()
	e.assertBaseline()
	q, _ := e.svc.Queue(ctx)
	if q.InstalledState != "" || q.DefaultState != "" {
		t.Errorf("queue state names a state: %+v", q)
	}
	if changes, _ := e.svc.StateChanges(ctx, 10); len(changes) != 0 {
		t.Errorf("state changes without states: %+v", changes)
	}
}

// When the queue's work ends the machine returns to the default state, and stays there.
func TestQueueReturnsToTheDefaultState(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.setState("wide", wide)
	if res, err := e.svc.SetDefaultState(ctx, "wide", "tester"); err != nil || res.Default != "wide" || !res.RestartsNow {
		t.Fatalf("set default: %+v %v", res, err)
	}
	e.run(e.installed("wide"), nil)
	wideSHA := e.stateSHA("wide")
	eq(t, "unit", e.unitSHA(), wideSHA)
	eq(t, "slots", e.slots(), 8)

	// a state has no end: nothing restarts or re-applies it while nothing is queued
	e.idleFor(700 * time.Millisecond)
	eq(t, "restarts while serving", strings.Join(e.restarts(), " "), wideSHA)
	q, _ := e.svc.Queue(ctx)
	if q.InstalledStateSince == nil || q.DefaultState != "wide" || q.Run != nil || q.Progress != nil {
		t.Fatalf("queue state while serving: %+v", q)
	}
	since := *q.InstalledStateSince

	// a job takes the machine; its configuration is built on the baseline unit, not on the state
	e.add("j1", ram16, 0)
	e.run(func() bool { return e.job("j1").State == domain.JobDone && e.installed("wide")() }, nil)
	j1 := e.job("j1")
	eq(t, "the job's unit", j1.Run.ServerSHA, e.variantSHA(ram16))
	if j1.Run.Props == nil || j1.Run.Props.TotalSlots != 4 {
		t.Errorf("the job ran with props %+v: its edits apply to the baseline unit (4 slots)", j1.Run.Props)
	}
	eq(t, "restarts", strings.Join(e.restarts(), " "), strings.Join([]string{wideSHA, e.variantSHA(ram16), wideSHA}, " "))
	eq(t, "slots after the queue", e.slots(), 8)
	if q, _ := e.svc.Queue(ctx); q.InstalledStateSince == nil || !q.InstalledStateSince.After(since) {
		t.Error("the time since the state is installed was not renewed")
	}

	// a cancelled job goes back to the default too
	e.add("c1", ram16, 0, "--spans", "50", "--sleep", "0.3")
	e.run(func() bool { return e.job("c1").State == domain.JobCancelled && e.installed("wide")() }, func() { _, _ = e.svc.Cancel(ctx, "c1") })
	eq(t, "unit after a cancel", e.unitSHA(), wideSHA)

	// a daemon restart leaves the state alone
	n := len(e.restarts())
	e.build()
	e.idleFor(500 * time.Millisecond)
	eq(t, "restarts across a daemon restart", len(e.restarts()), n)
	eq(t, "unit across a daemon restart", e.unitSHA(), wideSHA)

	changes, _ := e.svc.StateChanges(ctx, 50)
	eq(t, "log", kinds(changes), "installed:>wide job:wide> installed:>wide job:wide> installed:>wide")
	eq(t, "installed posts", count(e.note.titles(), "nexus state installed wide"), 3)
	for _, n := range e.note.all() {
		if strings.Contains(string(mustJSON(n.Body)), "eight slots") {
			t.Error("a state's description was posted")
		}
	}
	// no history entry for a state: only the two jobs are jobs
	if _, total, _ := e.svc.List(ctx, domain.JobFilter{}); total != 2 {
		t.Errorf("%d jobs listed", total)
	}

	// no default any more: the baseline unit comes back
	if res, err := e.svc.SetDefaultState(ctx, "", "tester"); err != nil || !res.RestartsNow {
		t.Fatalf("clear default: %+v %v", res, err)
	}
	e.run(e.installed(""), nil)
	e.assertBaseline()
}

func TestApplyAState(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.setState("wide", wide)
	e.setState("narrow", narrow)
	if _, err := e.svc.ApplyState(ctx, "nobody", false, ""); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("apply of an unknown state: %v", err)
	}
	res, err := e.svc.ApplyState(ctx, "wide", false, "tester")
	if err != nil || !res.Applying || !res.Restarts || res.WhenIdle || res.Default {
		t.Fatalf("apply: %+v %v", res, err)
	}
	e.run(e.installed("wide"), nil)
	eq(t, "slots", e.slots(), 8)
	if res, _ := e.svc.ApplyState(ctx, "wide", false, "tester"); res == nil || res.Restarts {
		t.Errorf("apply of the installed state: %+v", res)
	}

	// while the queue works: refused, or put off until it empties
	var refused *domain.RefusedError
	e.add("j1", ram16, 0, "--spans", "6", "--sleep", "0.2")
	e.run(func() bool { return e.job("j1").State == domain.JobDone && e.installed("narrow")() }, func() {
		if _, err := e.svc.ApplyState(ctx, "narrow", false, "tester"); !errors.As(err, &refused) || !strings.Contains(refused.Reason, "a job is running") {
			t.Errorf("apply while a job runs: %v", err)
		}
		if res, err := e.svc.ApplyState(ctx, "narrow", true, "tester"); err != nil || !res.WhenIdle || res.Applying {
			t.Errorf("apply when idle: %+v %v", res, err)
		}
		if q, _ := e.svc.Queue(ctx); q.StateWhenIdle != "narrow" {
			t.Errorf("queue state: when idle %q", q.StateWhenIdle)
		}
	})
	eq(t, "slots", e.slots(), 2)
	if q, _ := e.svc.Queue(ctx); q.StateWhenIdle != "" || q.StateWanted != "narrow" {
		t.Errorf("after the queue emptied: when idle %q, wanted %q", q.StateWhenIdle, q.StateWanted)
	}

	// what was applied by hand lasts until the next job; with no default the baseline comes back
	e.add("j2", ram16, 0)
	e.run(func() bool { return e.job("j2").State == domain.JobDone && e.installed("")() }, nil)
	e.assertBaseline()

	// queued jobs under a paused queue do not have the machine
	_ = e.svc.Pause(ctx)
	e.add("j3", ram16, 0)
	if res, err := e.svc.ApplyState(ctx, "wide", false, "tester"); err != nil || !res.Applying {
		t.Fatalf("apply under a paused queue: %+v %v", res, err)
	}
	e.run(e.installed("wide"), nil)
	// and the baseline unit can be applied by hand
	if res, err := e.svc.ApplyState(ctx, "", false, "tester"); err != nil || !res.Applying || !res.Restarts {
		t.Fatalf("apply the baseline unit: %+v %v", res, err)
	}
	e.run(e.installed(""), nil)
	_ = e.svc.Resume(ctx)
	e.run(func() bool { return e.job("j3").State == domain.JobDone && e.installed("")() }, nil)
	e.assertBaseline()
}

func TestChangedDefaultRemovalAndEdit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.setState("wide", wide)
	e.setState("narrow", narrow)
	_, _ = e.svc.SetDefaultState(ctx, "wide", "tester")
	if _, err := e.svc.SetDefaultState(ctx, "nobody", ""); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("unknown default: %v", err)
	}
	// the default is changed while a job runs: it takes effect when the queue's work ends
	e.add("j1", ram16, 0, "--spans", "5", "--sleep", "0.2")
	e.run(func() bool { return e.job("j1").State == domain.JobDone && e.installed("narrow")() }, func() {
		if res, err := e.svc.SetDefaultState(ctx, "narrow", "tester"); err != nil || res.RestartsNow {
			t.Errorf("default while a job runs: %+v %v", res, err)
		}
	})
	eq(t, "slots", e.slots(), 2)

	var refused *domain.RefusedError
	if err := e.svc.RemoveState(ctx, "narrow", ""); !errors.As(err, &refused) || !strings.Contains(refused.Reason, "default") {
		t.Errorf("removal of the default: %v", err)
	}
	_, _ = e.svc.SetDefaultState(ctx, "wide", "tester")
	if err := e.svc.RemoveState(ctx, "narrow", ""); !errors.As(err, &refused) || !strings.Contains(refused.Reason, "installed") {
		t.Errorf("removal of the installed state: %v", err)
	}
	e.run(e.installed("wide"), nil)
	if err := e.svc.RemoveState(ctx, "narrow", "tester"); err != nil {
		t.Errorf("removal: %v", err)
	}
	if err := e.svc.RemoveState(ctx, "narrow", ""); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("second removal: %v", err)
	}

	// the installed state is edited: the server restarts with the new unit
	n := len(e.restarts())
	res, err := e.svc.SetState(ctx, "wide", []byte(`{"description":"now six","server":{"flags":{"--sessions":"6"}}}`), "tester")
	if err != nil || res.Created || !res.RestartsNow || res.State.Slots != 6 {
		t.Fatalf("edit: %+v %v", res, err)
	}
	e.run(func() bool { return e.slots() == 6 && e.installed("wide")() }, nil)
	eq(t, "restarts for the edit", len(e.restarts()), n+1)
	eq(t, "unit", e.unitSHA(), e.stateSHA("wide"))
}

func TestStateThatCannotBeInstalled(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.setState("ghost", `{"description":"an image that is not there","server":{"image_tag":"9.9.9"}}`)
	_, _ = e.svc.SetDefaultState(ctx, "ghost", "tester")
	failed := func() bool { q, _ := e.svc.Queue(ctx); return q != nil && q.StateFailed == "ghost" }
	e.run(failed, nil)
	e.idleFor(600 * time.Millisecond) // it is not tried again and again
	q, _ := e.svc.Queue(ctx)
	eq(t, "failure code", q.StateFailedCode, domain.CodeImageMissing)
	eq(t, "halted", e.halted(), "")
	eq(t, "failed posts", count(e.note.titles(), "nexus state failed ghost"), 1)
	eq(t, "restarts", len(e.restarts()), 0) // nothing was written, so nothing is restarted
	eq(t, "unit", e.unitSHA(), e.baseSHA)
	if d, _ := e.svc.GetState(ctx, "ghost"); d == nil || d.FailedCode != domain.CodeImageMissing {
		t.Errorf("state detail: %+v", d)
	}
	// changed, it is tried again
	e.setState("ghost", wide)
	e.run(e.installed("ghost"), nil)
	eq(t, "slots", e.slots(), 8)
	if q, _ := e.svc.Queue(ctx); q.StateFailed != "" {
		t.Error("the failure was not forgotten")
	}
}

func TestStateValidationIsTheJobsValidation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	for what, doc := range map[string]string{
		"a protected flag":   `{"server":{"flags":{"--port":"1"}}}`,
		"a volume elsewhere": `{"server":{"volumes":{"/etc":"/x"}}}`,
		"a bad image tag":    `{"server":{"image_tag":"latest"}}`,
		"a whole unit":       `{"server":{"unit":"[Container]"}}`,
		"no server":          `{"description":"x"}`,
		"two lines":          `{"description":"a\nb","server":"baseline"}`,
		"an unknown field":   `{"server":"baseline","steps":[]}`,
		"a shell in a value": `{"server":{"flags":{"--sessions":"8; reboot"}}}`,
	} {
		if _, err := e.svc.SetState(ctx, "s1", []byte(doc), ""); !errors.Is(err, domain.ErrInvalidJob) {
			t.Errorf("%s was accepted: %v", what, err)
		}
	}
	if _, err := e.svc.SetState(ctx, "bad name!", []byte(wide), ""); !errors.Is(err, domain.ErrInvalidJob) {
		t.Errorf("a bad name was accepted: %v", err)
	}
	if _, err := e.svc.SetState(ctx, "s1", []byte(wide), "not a name"); !errors.Is(err, domain.ErrInvalidJob) {
		t.Errorf("a bad by was accepted: %v", err)
	}
	// a state without edits is the baseline unit under a name
	res, err := e.svc.SetState(ctx, "plain", []byte(`{"description":"as shipped","server":"baseline"}`), "")
	if err != nil || res.State.SHA256 != e.baseSHA || res.State.Slots != 4 {
		t.Fatalf("a state without edits: %+v %v", res, err)
	}
	d, err := e.svc.GetState(ctx, "plain")
	if err != nil || d.Diff != "" || d.Unit == "" {
		t.Errorf("detail: %+v %v", d, err)
	}
	// many states: paging works and nothing depends on names
	for i := 0; i < 130; i++ {
		e.setState("s"+strings.Repeat("x", i%7)+"-"+string(rune('a'+i%26))+strings.Repeat("0", i/26), narrow)
	}
	list, _ := e.svc.ListStates(ctx, 50, 0)
	rest, _ := e.svc.ListStates(ctx, 500, 50)
	if list.Total != 131 || len(list.States) != 50 || len(rest.States) != 81 {
		t.Errorf("paging: total %d, first page %d, rest %d", list.Total, len(list.States), len(rest.States))
	}
}

func TestSeedsOnlyAdd(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	seed := `{"states":[{"name":"wide","description":"eight","server":{"flags":{"--sessions":"8"}}},
	                    {"name":"narrow","description":"two","server":{"flags":{"--sessions":"2"}}}],"default":"wide"}`
	imp := func(doc string, replace bool) string {
		t.Helper()
		res, err := e.svc.ImportStates(ctx, []byte(doc), replace, "seed")
		if err != nil {
			t.Fatalf("import: %v", err)
		}
		var out []string
		for _, s := range res.States {
			out = append(out, strings.TrimSuffix(s.Name+"="+s.Outcome+":"+s.Why, ":"))
		}
		return strings.Join(out, " ") + " default=" + res.Default
	}
	eq(t, "first import", imp(seed, false), "wide=created narrow=created default=set")
	if d, _ := e.svc.GetState(ctx, "wide"); d == nil || !d.FromSeed || !d.Default {
		t.Errorf("seeded state: %+v", d)
	}
	eq(t, "second import", imp(seed, false), "wide=unchanged narrow=unchanged default=kept")

	// changed through the API: the seed no longer touches it, and it no longer counts as seeded
	e.setState("wide", `{"description":"mine now","server":{"flags":{"--sessions":"6"}}}`)
	// the default is changed by hand: a seed's default is taken once
	_, _ = e.svc.SetDefaultState(ctx, "", "tester")
	// removed through the API: the seed does not bring it back
	if err := e.svc.RemoveState(ctx, "narrow", ""); err != nil {
		t.Fatal(err)
	}
	eq(t, "import after API changes", imp(seed, false), "wide=skipped:changed narrow=skipped:removed default=kept")
	changed := strings.ReplaceAll(seed, `"two"`, `"two, edited seed"`)
	eq(t, "a changed seed after API changes", imp(changed, false), "wide=skipped:changed narrow=skipped:removed default=kept")
	if d, _ := e.svc.GetState(ctx, "wide"); d == nil || d.FromSeed || d.Slots != 6 {
		t.Errorf("the state changed by hand: %+v", d)
	}
	if _, err := e.svc.GetState(ctx, "narrow"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("the removed state is back: %v", err)
	}
	if q, _ := e.svc.Queue(ctx); q.DefaultState != "" {
		t.Errorf("the seed set the default again: %q", q.DefaultState)
	}

	// a state made through the API under a name a new seed uses
	e.setState("own", narrow)
	more := `{"states":[{"name":"own","server":"baseline"},{"name":"extra","server":{"flags":{"--sessions":"3"}}}]}`
	eq(t, "a seed meets an API state", imp(more, false), "own=skipped:exists extra=created default=")
	// an untouched seeded state follows its seed
	eq(t, "a changed seed", imp(strings.ReplaceAll(more, `"3"`, `"5"`), false), "own=skipped:exists extra=updated default=")
	if d, _ := e.svc.GetState(ctx, "extra"); d == nil || d.Slots != 5 || !d.FromSeed {
		t.Errorf("the seeded state after its seed changed: %+v", d)
	}

	// --replace: the seed wins
	eq(t, "replace", imp(seed, true), "wide=replaced narrow=created default=set")
	if d, _ := e.svc.GetState(ctx, "wide"); d == nil || !d.FromSeed || d.Slots != 8 || !d.Default {
		t.Errorf("after replace: %+v", d)
	}

	// a seed is checked like everything else, and a bad one creates nothing
	bad := `{"states":[{"name":"x","server":{"flags":{"--port":"1"}}},{"name":"y","server":"baseline"}]}`
	if _, err := e.svc.ImportStates(ctx, []byte(bad), false, ""); !errors.Is(err, domain.ErrInvalidJob) {
		t.Errorf("a bad seed was accepted: %v", err)
	}
	if _, err := e.svc.GetState(ctx, "y"); !errors.Is(err, domain.ErrNotFound) {
		t.Error("a bad seed created a state")
	}
}

// A switch that was put off until the queue empties happens right after the last job,
// also a cancelled one: the default is not installed first only to be replaced.
func TestWhenIdleAfterACancelledJobRestartsOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.setState("wide", wide)
	e.setState("narrow", narrow)
	_, _ = e.svc.SetDefaultState(ctx, "wide", "tester")
	e.run(e.installed("wide"), nil)
	e.add("c1", ram16, 0, "--spans", "50", "--sleep", "0.3")
	e.run(func() bool { return e.job("c1").State == domain.JobCancelled && e.installed("narrow")() }, func() {
		if _, err := e.svc.ApplyState(ctx, "narrow", true, "tester"); err != nil {
			t.Error(err)
		}
		_, _ = e.svc.Cancel(ctx, "c1")
	})
	eq(t, "restarts", strings.Join(e.restarts(), " "), strings.Join([]string{e.stateSHA("wide"), e.variantSHA(ram16), e.stateSHA("narrow")}, " "))
	// the next job ends the hand-applied state: afterwards the default returns
	e.add("j2", ram16, 0)
	e.run(func() bool { return e.job("j2").State == domain.JobDone && e.installed("wide")() }, nil)
}
