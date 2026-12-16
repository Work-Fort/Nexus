package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// scoped gives the env a policy that limits worker to the profile app; ops is not limited.
func (e *env) scoped(t *testing.T) (worker, ops context.Context) {
	t.Helper()
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["worker"], "capabilities": ["build:submit"], "job_scope": {"build_profiles": ["app"]}},
		{"principals": ["ops"], "capabilities": ["build:submit"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	e.policy = func() *auth.PolicyEngine { return pe }
	e.build()
	as := func(who string) context.Context {
		return auth.WithPrincipal(context.Background(), auth.Principal{Subject: who, AuthMethod: "apikey"})
	}
	return as("worker"), as("ops")
}

func isForbidden(err error) bool {
	var f *domain.ForbiddenError
	return errors.As(err, &f)
}

// On a head, a limited caller's build to place is checked like one that runs here, its owner is
// in the document the member gets, and the member's job has it.
func TestJobScopePlacedBuild(t *testing.T) {
	t.Parallel()
	e, _ := newHead(t)
	worker, ops := e.scoped(t)
	for name, doc := range map[string]string{
		"profile":          `{"place":{},"build":{"profile":"other","repo":"demo","ref":"main"}}`,
		"repeated profile": `{"place":{},"build":{"profile":"app","profile":"other","repo":"demo","ref":"main"}}`,
		"owner":            `{"owner":"ops","place":{},"build":{"profile":"app","repo":"demo","ref":"main"}}`,
		"priority":         `{"priority":1,"place":{},"build":{"profile":"app","repo":"demo","ref":"main"}}`,
		"main lane":        `{"place":{},"steps":[{"tool":"fake","args":["exp1"]}]}`,
		"whole cluster":    `{"place":{"cluster":true},"build":{"profile":"app","repo":"demo","ref":"main"}}`,
	} {
		if _, err := e.svc.Submit(worker, []byte(doc)); !isForbidden(err) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
	job, err := e.svc.Submit(worker, []byte(`{"id":"w","place":{},"build":{"profile":"app","repo":"demo","ref":"main"}}`))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "owner on the head", job.Owner, "worker")
	doc := job.Spec.Place.MemberDoc("w.p1")

	be := newBuildEnv(t, 8)
	be.member()
	if _, err := be.svc.AdmitPlacement(context.Background(), domain.AdmitRequest{Head: "head", HeadJob: "w", Job: json.RawMessage(doc)}); err != nil {
		t.Fatal(err)
	}
	eq(t, "owner on the member", be.job("w.p1").Owner, "worker")

	// control of placed jobs goes by the profile in the document
	e.submit(`{"id":"foreign","owner":"ops","place":{},"build":{"profile":"app","repo":"demo","ref":"main"}}`)
	e.submit(`{"id":"unlisted","owner":"worker","place":{},"build":{"profile":"other","repo":"demo","ref":"main"}}`)
	for _, id := range []string{"foreign", "unlisted"} {
		if _, err := e.svc.Cancel(worker, id); !isForbidden(err) {
			t.Errorf("cancel %s: %v", id, err)
		}
	}
	if _, err := e.svc.Cancel(worker, "w"); err != nil {
		t.Errorf("cancel of an own placed build: %v", err)
	}

	// a requeue is a new job: a priority someone else gave does not carry over
	if _, err := e.svc.Submit(ops, []byte(`{"id":"high","owner":"worker","priority":7,"place":{},"build":{"profile":"app","repo":"demo","ref":"main"}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Cancel(worker, "high"); err != nil {
		t.Fatal(err)
	}
	again, err := e.svc.Requeue(worker, "high")
	if err != nil {
		t.Fatal(err)
	}
	if again.Priority != 0 || again.Spec.Priority != 0 || !strings.Contains(string(again.Spec.Place.Doc), `"priority":0`) {
		t.Errorf("requeued with priority %d, %d, %s", again.Priority, again.Spec.Priority, again.Spec.Place.Doc)
	}
	if again, err = e.svc.Requeue(ops, "high"); err != nil || again.Priority != 7 || !strings.Contains(string(again.Spec.Place.Doc), `"priority":7`) {
		t.Errorf("requeue by an unlimited caller: %+v %v", again, err)
	}
}

// A limited caller can't act as a head, and what the daemon cancels itself is not its act.
func TestJobScopeClusterCallsAndOwnCancels(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 8)
	be.prof.Preemptible = true
	be.member()
	worker, _ := be.scoped(t)
	if _, err := be.svc.AdmitPlacement(worker, domain.AdmitRequest{Head: "head", HeadJob: "x", Job: json.RawMessage(be.buildDoc("x.p1", "main"))}); !isForbidden(err) {
		t.Errorf("placement: %v", err)
	}
	if _, err := be.svc.SubmitLease(worker, []byte(`{}`)); !isForbidden(err) {
		t.Errorf("lease: %v", err)
	}
	be.submit(be.buildDoc("theirs", "main"))
	j := be.job("theirs")
	if err := be.store.SetJobState(context.Background(), j.ID, domain.JobRunning); err != nil {
		t.Fatal(err)
	}
	if ids, err := be.svc.ReclaimPreemptibleJobs(worker); err != nil || len(ids) != 1 {
		t.Errorf("the daemon's own cancel: %v %v", ids, err)
	}
}
