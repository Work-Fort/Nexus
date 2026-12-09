package service_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/celexpr"
)

// gateEnv is a scratch queue whose policy and runner evaluate CEL gates.
func gateEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	x, err := celexpr.New(domain.ExprLimits{})
	if err != nil {
		t.Fatal(err)
	}
	e.cfg.Exprs, e.cfg.Policy.Exprs = x, x
	e.cfg.MachineName = "bench"
	e.build()
	return e
}

// gateDoc is a job of the given steps: each is the extra fields of a step of the fake tool
// (two spans: tokens 42 and 43, ttft_s 1.23456, case w1).
func gateDoc(e *env, id string, steps ...string) string {
	args, _ := json.Marshal([]string{"exp1", "--marker", e.marker})
	var list []string
	for _, extra := range steps {
		list = append(list, fmt.Sprintf(`{"tool":"fake","args":%s%s}`, args, extra))
	}
	return fmt.Sprintf(`{"id":%q,"owner":"tester","priority":0,"server":%s,"steps":[%s]}`, id, ram16, strings.Join(list, ","))
}

func TestPassWhenTrueKeepsTheStepOK(t *testing.T) {
	t.Parallel()
	e := gateEnv(t)
	e.submit(gateDoc(e, "g1", `,"pass_when":"result.spans == 2 && result.max.tokens == 43.0 && result.sum.tokens == 85.0 && result.last.case == 'w1' && step.exit_code == 0"`))
	e.runAll()
	j := e.job("g1")
	eq(t, "state", j.State, domain.JobDone)
	eq(t, "outcomes", outcomes(j), "ok")
	eq(t, "pass result", j.Run.Steps[0].PassResult, domain.GateTrue)
}

func TestPassWhenFalseFailsTheStepWithTheExpression(t *testing.T) {
	t.Parallel()
	e := gateEnv(t)
	e.submit(gateDoc(e, "g2", `,"pass_when":"result.max.tokens > 100.0"`, ``))
	e.runAll()
	j := e.job("g2")
	eq(t, "state", j.State, domain.JobFailed)
	eq(t, "job error", j.Error, domain.CodeStepFailed)
	eq(t, "outcomes", outcomes(j), "failed ok")
	eq(t, "step error", j.Run.Steps[0].Error, domain.CodePassWhenFalse)
	eq(t, "step exit", *j.Run.Steps[0].Exit, 0)
	eq(t, "pass result", j.Run.Steps[0].PassResult, domain.GateFalse)
	if !strings.Contains(j.Run.ErrorDetail, "result.max.tokens > 100.0") {
		t.Errorf("error detail %q", j.Run.ErrorDetail)
	}
}

func TestPassWhenEvaluationErrorFailsTheStep(t *testing.T) {
	t.Parallel()
	e := gateEnv(t)
	e.submit(gateDoc(e, "g3", `,"pass_when":"result.max.missing > 1.0"`))
	e.runAll()
	j := e.job("g3")
	eq(t, "outcomes", outcomes(j), "failed")
	eq(t, "step error", j.Run.Steps[0].Error, domain.CodePassWhenError)
	if !strings.HasPrefix(j.Run.Steps[0].PassResult, domain.GateErrorPrefix) {
		t.Errorf("pass result %q", j.Run.Steps[0].PassResult)
	}
}

func TestSkipWhenSkipsAStepThatCountsAsPassed(t *testing.T) {
	t.Parallel()
	e := gateEnv(t)
	e.submit(gateDoc(e, "g4", `,"skip_when":"machine.name == 'bench'"`, `,"skip_when":"steps['01-fake-exp1'].outcome != 'skipped'"`))
	e.runAll()
	j := e.job("g4")
	eq(t, "state", j.State, domain.JobDone)
	eq(t, "outcomes", outcomes(j), "skipped ok")
	eq(t, "skip result", j.Run.Steps[0].SkipResult, domain.GateTrue)
	eq(t, "skip result of the second", j.Run.Steps[1].SkipResult, domain.GateFalse)
}

func TestSkipWhenEvaluationErrorFailsTheJob(t *testing.T) {
	t.Parallel()
	e := gateEnv(t)
	e.submit(gateDoc(e, "g5", `,"skip_when":"job.missing > 1"`, ``))
	e.runAll()
	j := e.job("g5")
	eq(t, "state", j.State, domain.JobFailed)
	eq(t, "job error", j.Error, domain.CodeSkipWhenError)
	eq(t, "outcomes", outcomes(j), "failed skipped")
}

func TestSubmitRefusesAGateThatDoesNotCompile(t *testing.T) {
	t.Parallel()
	e := gateEnv(t)
	_, err := e.svc.Submit(context.Background(), []byte(gateDoc(e, "g6", `,"pass_when":"result.spans =="`)))
	if err == nil || !strings.Contains(err.Error(), "pass_when") {
		t.Fatalf("got %v", err)
	}
	_, err = e.svc.Submit(context.Background(), []byte(gateDoc(e, "g6", `,"skip_when":"peers.x.up"`)))
	if err == nil || !strings.Contains(err.Error(), "skip_when") {
		t.Fatalf("a variable of another environment: %v", err)
	}
}

func TestValidationRulesRefuseAtSubmit(t *testing.T) {
	t.Parallel()
	e := gateEnv(t)
	e.cfg.Policy.Rules = []domain.ValidationRule{
		{Expr: "job.priority <= 5 || job.owner == 'admin'", Message: "only admin may use priority above 5"},
		{Expr: "job.steps.all(s, size(s.args) <= 40)", Message: "too many arguments"},
	}
	e.build()
	_, err := e.svc.Submit(context.Background(), []byte(strings.Replace(gateDoc(e, "r1", ``), `"priority":0`, `"priority":9`, 1)))
	if err == nil || !strings.Contains(err.Error(), "only admin may use priority above 5") {
		t.Fatalf("got %v", err)
	}
	if _, err := e.svc.Submit(context.Background(), []byte(strings.Replace(gateDoc(e, "r2", ``), `"owner":"tester"`, `"owner":"admin"`, 1))); err != nil {
		t.Errorf("a job that passes: %v", err)
	}
	// a rule that cannot be evaluated refuses the job; it does not pass it
	e.cfg.Policy.Rules = []domain.ValidationRule{{Expr: "job.missing_field > 1", Message: "never shown"}}
	e.build()
	_, err = e.svc.Submit(context.Background(), []byte(gateDoc(e, "r3", ``)))
	if err == nil || !strings.Contains(err.Error(), "could not be evaluated") {
		t.Fatalf("got %v", err)
	}
}
