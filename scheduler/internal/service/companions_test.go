package service_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// other is a configuration of another model family: other slots and context, flags
// removed, a [Service] setting, and a companion unit that must not run beside it.
const other = `{"flags":{"--sessions":6,"--context":102400,"--temperature":null,"--top-p":null,"--top-k":null,"--cache-ram-bytes":null},
	"service":{"MemorySwapMax":"0"},"companions":{"side-lock.service":"stop"}}`

func (e *env) companionLog() string {
	return strings.Join(strings.Fields(e.read("companions.log")), " ")
}

func (e *env) companion(unit string) string {
	b, err := os.ReadFile(filepath.Join(e.fake, "companion-"+unit))
	if err != nil {
		return "active"
	}
	return strings.TrimSpace(string(b))
}

func TestCompanionStoppedForTheJobAndStartedAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.add("d1", other, 5, "--spans", "6", "--sleep", "0.2")
	e.add("d2", other, 4) // the same configuration: no restart, the companion stays stopped
	e.add("q1", ram16, 1) // another one, which keeps the companion: it is started again
	during := ""
	e.run(e.queueEmpty, func() {
		during = e.companion("side-lock.service")
		if q, _ := e.svc.Queue(ctx); len(q.StoppedCompanions) != 1 || q.StoppedCompanions[0] != "side-lock.service" {
			t.Errorf("queue state during the job: %v", q.StoppedCompanions)
		}
	})
	eq(t, "the companion during the job", during, "inactive")
	d1 := e.job("d1")
	eq(t, "state", d1.State, domain.JobDone)
	if d1.Run.Props == nil || d1.Run.Props.TotalSlots != 6 || d1.Run.Props.NCtx != 102400 {
		t.Errorf("the job ran with %+v: the check after the restart uses the variant's own 6 and 102400", d1.Run.Props)
	}
	eq(t, "recorded", strings.Join(d1.Run.StoppedCompanions, ","), "side-lock.service")
	eq(t, "recorded for a job that keeps it", len(e.job("q1").Run.StoppedCompanions), 0)
	unit := e.variantSHA(other)
	eq(t, "restarts", strings.Join(e.restarts(), " "), strings.Join([]string{unit, e.variantSHA(ram16), e.baseSHA}, " "))
	// stopped once for d1 and d2 together, started again when q1's configuration came
	eq(t, "companion commands", e.companionLog(), "stop side-lock.service start side-lock.service")
	eq(t, "the companion at the end", e.companion("side-lock.service"), "active")
	e.assertBaseline()
	if q, _ := e.svc.Queue(ctx); len(q.StoppedCompanions) != 0 {
		t.Errorf("queue state at the end: %v", q.StoppedCompanions)
	}

	// the queue's end starts it again too, and a runner that stops mid-job as well
	e.add("d3", other, 0)
	e.runAll()
	eq(t, "after a job at the end of the queue", e.companion("side-lock.service"), "active")
	e.add("d4", other, 0, "--spans", "40", "--sleep", "0.3")
	e.run(e.stepRunning, nil) // stopped mid-step: the baseline is restored
	eq(t, "after a stop of the runner", e.companion("side-lock.service"), "active")
	e.build()
	e.runAll()
	eq(t, "d4", e.job("d4").State, domain.JobDone)
	eq(t, "at the very end", e.companion("side-lock.service"), "active")
	e.assertBaseline()
}

func TestCompanionOnTheBaselineUnit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	only := `{"companions":{"side-lock.service":"stop"}}`
	e.add("b1", only, 0, "--spans", "3", "--sleep", "0.2")
	e.add("b2", only, 0)
	during := ""
	e.run(e.queueEmpty, func() { during = e.companion("side-lock.service") })
	eq(t, "during", during, "inactive")
	eq(t, "the job's unit", e.job("b1").Run.ServerSHA, e.baseSHA)
	for _, sha := range e.restarts() {
		eq(t, "a restart's unit", sha, e.baseSHA) // the unit never changed
	}
	eq(t, "companion commands", e.companionLog(), "stop side-lock.service start side-lock.service")
	e.assertBaseline()
}

func TestCompanionThatDoesNotFollow(t *testing.T) {
	t.Parallel()
	// it does not stop: the job fails, the baseline is restored, the queue goes on
	e := newEnv(t)
	e.write("fail_companion", "side-lock.service")
	e.add("f1", other, 5)
	e.add("ok1", ram16, 1)
	e.runAll()
	f1 := e.job("f1")
	eq(t, "state", f1.State, domain.JobFailed)
	eq(t, "error", f1.Error, domain.CodeCompanionStop)
	eq(t, "the job behind it", e.job("ok1").State, domain.JobDone)
	eq(t, "halted", e.halted(), "")
	e.assertBaseline()

	// it does not start again: that is a failed restore, and the runner halts
	e = newEnv(t)
	e.add("g1", other, 0, "--spans", "4", "--sleep", "0.2")
	e.add("g2", ram16, 0)
	e.run(func() bool { return e.halted() != "" }, func() { e.write("fail_companion", "side-lock.service") })
	eq(t, "halt code", e.halted(), domain.CodeCompanionRestore)
	eq(t, "g1", e.job("g1").State, domain.JobDone)
	if g2 := e.job("g2"); g2.State != domain.JobPending {
		t.Errorf("the job after the failed restore is %v: nothing may run on a machine that is not as it should be", g2.State)
	}
	titles := strings.Join(e.note.titles(), "|")
	if !strings.Contains(titles, "HALTED "+domain.CodeCompanionRestore) {
		t.Errorf("no halt was posted: %s", titles)
	}
}

// A state may stop a companion as well: what the machine serves outside the queue.
func TestStateWithServiceSettingAndCompanion(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	e.setState("alt", `{"description":"another model","server":`+other+`}`)
	if _, err := e.svc.ApplyState(ctx, "alt", false, "tester"); err != nil {
		t.Fatal(err)
	}
	e.run(e.installed("alt"), nil)
	eq(t, "slots", e.slots(), 6)
	eq(t, "the companion under the state", e.companion("side-lock.service"), "inactive")
	if !strings.Contains(e.read("gufo.container"), "\nMemorySwapMax=0\n") {
		t.Error("the state's [Service] setting is not in the unit")
	}
	d, err := e.svc.GetState(ctx, "alt")
	if err != nil || d.Slots != 6 || d.Context != 102400 || !strings.Contains(d.Diff, "MemorySwapMax=0") {
		t.Errorf("state detail: %+v %v", d, err)
	}
	if _, err := e.svc.ApplyState(ctx, "", false, "tester"); err != nil {
		t.Fatal(err)
	}
	e.run(e.installed(""), nil)
	eq(t, "the companion on the baseline unit", e.companion("side-lock.service"), "active")
	e.assertBaseline()
}
