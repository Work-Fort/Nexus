package service_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// withAfter adds a start_after to a job document.
func withAfter(doc string, ids ...string) string {
	list, _ := json.Marshal(ids)
	return strings.Replace(doc, `"owner"`, `"start_after":`+string(list)+`,"owner"`, 1)
}

func (e *env) detail(id string) *domain.Job {
	e.t.Helper()
	d, err := e.svc.Get(context.Background(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return d.Job
}

func (e *env) depRan() string {
	b, _ := os.ReadFile(e.marker)
	return strings.Join(strings.Fields(string(b)), " ")
}

func TestStartAfterWaitsThenRunsOnceTheDependencyIsDone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.add("fetch", ram16, 0)
	// b has the higher priority: only its dependency keeps it behind fetch
	e.submit(withAfter(e.doc("b", ram16, 9, "fake"), "fetch"))
	j := e.detail("b")
	eq(t, "b waits", j.State, domain.JobPending)
	eq(t, "the reason names the job", j.DependencyWait, "waiting for job fetch")
	if len(j.Dependencies) != 1 || j.Dependencies[0].ID != "fetch" || j.Dependencies[0].State != domain.JobPending {
		t.Errorf("dependencies: %+v", j.Dependencies)
	}
	entries, err := e.svc.Order(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range entries {
		if en.ID == "b" && en.DependencyWait != "waiting for job fetch" {
			t.Errorf("the pending list says %q", en.DependencyWait)
		}
	}
	e.runAll()
	eq(t, "order", e.depRan(), "fetch b")
	eq(t, "b state", e.job("b").State, domain.JobDone)
	if d := e.detail("b"); d.DependencyWait != "" || d.Dependencies[0].State != domain.JobDone {
		t.Errorf("after the run: %q %+v", d.DependencyWait, d.Dependencies)
	}
}

func TestStartAfterWaitingJobDoesNotBlockTheJobsBehindIt(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.add("slow", ram16, 0)
	e.submit(withAfter(e.doc("waiter", ram16, 9, "fake"), "slow"))
	e.add("other", ram16, 5)
	e.runAll()
	eq(t, "order", e.depRan(), "other slow waiter")
}

func TestStartAfterFailedDependencyCancelsTheJobWithDependencyFailed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.add("bad", ram16, 0, "--exit", "3")
	e.submit(withAfter(e.doc("b", ram16, 9, "fake"), "bad"))
	e.runAll()
	b := e.job("b")
	eq(t, "state", b.State, domain.JobCancelled)
	eq(t, "error", b.Error, domain.CodeDependencyFailed)
	eq(t, "detail", b.Run.ErrorDetail, "job bad ended failed")
	eq(t, "never ran", e.depRan(), "bad")
	if b.FinishedAt == nil {
		t.Error("no finish time")
	}
	found := false
	for _, title := range e.note.titles() {
		found = found || strings.Contains(title, "job cancelled b")
	}
	if !found {
		t.Errorf("no notice for b: %v", e.note.titles())
	}
	e.assertBaseline()
}

func TestStartAfterCancelledDependencyCancelsTheJobAndItCascades(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.add("a", ram16, 0)
	e.submit(withAfter(e.doc("b", ram16, 0, "fake"), "a"))
	e.submit(withAfter(e.doc("c", ram16, 0, "fake"), "b"))
	e.add("free", ram16, 0)
	if _, err := e.svc.Cancel(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	for id, detail := range map[string]string{"b": "job a ended cancelled", "c": "job b ended cancelled"} {
		j := e.job(id)
		eq(t, id+" state", j.State, domain.JobCancelled)
		eq(t, id+" error", j.Error, domain.CodeDependencyFailed)
		eq(t, id+" detail", j.Run.ErrorDetail, detail)
	}
	e.runAll()
	eq(t, "only the free job ran", e.depRan(), "free")
}

func TestStartAfterFailureCascadesThroughTheQueueRun(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.add("bad", ram16, 0, "--exit", "3")
	e.submit(withAfter(e.doc("b", ram16, 0, "fake"), "bad"))
	e.submit(withAfter(e.doc("c", ram16, 0, "fake"), "b"))
	e.submit(withAfter(e.doc("d", ram16, 0, "fake"), "c", "bad"))
	e.runAll()
	for _, id := range []string{"b", "c", "d"} {
		eq(t, id+" error", e.job(id).Error, domain.CodeDependencyFailed)
		eq(t, id+" state", e.job(id).State, domain.JobCancelled)
	}
}

func TestStartAfterRefusesAnUnknownId(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, err := e.svc.Submit(context.Background(), []byte(withAfter(e.doc("b", ram16, 0, "fake"), "nope")))
	if err == nil || !strings.Contains(err.Error(), "start_after: there is no job nope") {
		t.Errorf("an unknown id: %v", err)
	}
}

func TestStartAfterRefusesTheJobItself(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, err := e.svc.Submit(context.Background(), []byte(withAfter(e.doc("b", ram16, 0, "fake"), "b")))
	if err == nil || !strings.Contains(err.Error(), "cannot wait for itself (b)") {
		t.Errorf("itself: %v", err)
	}
}

func TestStartAfterRefusesACycleAndNamesTheIds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// x was stored waiting for y, which does not exist yet; a job y that waits for x closes the loop
	x, err := domain.ParseJob([]byte(withAfter(e.doc("x", ram16, 0, "fake"), "y")), e.cfg.Policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.CreateJob(context.Background(), &domain.Job{ID: "x", Owner: "tester", Attempt: 1, State: domain.JobPending, ServerKey: x.Server.Key(), Spec: *x}); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.Submit(context.Background(), []byte(withAfter(e.doc("y", ram16, 0, "fake"), "x")))
	if err == nil || !strings.Contains(err.Error(), "cycle: y -> x -> y") {
		t.Errorf("a cycle: %v", err)
	}
}

func TestStartAfterListIsChecked(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.add("a", ram16, 0)
	for _, ids := range [][]string{{}, {"a", "a"}, {"bad id"}} {
		if _, err := e.svc.Submit(context.Background(), []byte(withAfter(e.doc("z", ram16, 0, "fake"), ids...))); err == nil || !strings.Contains(err.Error(), "start_after") {
			t.Errorf("%v: %v", ids, err)
		}
	}
}

func TestStartAfterRequeuedDependencyMakesTheJobWaitAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ready := filepath.Join(e.dir, "ready")
	e.add("fetch", ram16, 0, "--needs", ready) // fails: the file is missing
	e.runAll()
	eq(t, "fetch failed", e.job("fetch").State, domain.JobFailed)
	// b is queued behind the failed job, which is then requeued before the queue looks again
	e.submit(withAfter(e.doc("b", ram16, 0, "fake"), "fetch"))
	if err := os.WriteFile(ready, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Requeue(context.Background(), "fetch"); err != nil {
		t.Fatal(err)
	}
	j := e.detail("b")
	eq(t, "b is still pending", j.State, domain.JobPending)
	eq(t, "it waits for the new attempt", j.DependencyWait, "waiting for job fetch (now fetch.r2)")
	e.runAll()
	eq(t, "fetch.r2", e.job("fetch.r2").State, domain.JobDone)
	eq(t, "b", e.job("b").State, domain.JobDone)
}

func TestStartAfterRequeuedDependencyThatFailsAgainCancelsTheJob(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.add("bad", ram16, 0, "--exit", "3")
	e.runAll()
	e.submit(withAfter(e.doc("b", ram16, 0, "fake"), "bad"))
	if _, err := e.svc.Requeue(context.Background(), "bad"); err != nil {
		t.Fatal(err)
	}
	eq(t, "b waits", e.job("b").State, domain.JobPending)
	e.runAll()
	b := e.job("b")
	eq(t, "b state", b.State, domain.JobCancelled)
	eq(t, "detail names the newest attempt", b.Run.ErrorDetail, "job bad.r2 ended failed")
}
