package celexpr

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func engine(t *testing.T, lim domain.ExprLimits) *Engine {
	t.Helper()
	e, err := New(lim)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func kind(err error) string {
	var xe *domain.ExprError
	if errors.As(err, &xe) {
		return xe.Kind
	}
	return "?"
}

func TestEvalBasics(t *testing.T) {
	e := engine(t, domain.ExprLimits{})
	vars := map[string]any{
		"result":  map[string]any{"done": int64(8), "total": int64(8), "sum": map[string]any{"loss": 0.25}},
		"step":    map[string]any{"name": "s1", "exit_code": int64(0), "duration_s": 12.5},
		"engine":  map[string]any{"health": "healthy", "name": "baseline"},
		"machine": map[string]any{"name": "head", "labels": map[string]any{"role": "head"}},
	}
	for src, want := range map[string]bool{
		"result.done == result.total":                                 true,
		"result.sum.loss < 0.5 && engine.health == 'healthy'":         true,
		"machine.labels['role'] == 'head'":                            true,
		"step.duration_s > 60.0":                                      false,
		"'loss' in result.sum":                                        true,
		"has(result.sum.accuracy)":                                    false,
		"step.name.startsWith('s') && step.name.upperAscii() == 'S1'": true,
		"[1, 2, 3].all(x, x > 0)":                                     true,
	} {
		got, err := e.Eval(context.Background(), domain.ExprPassWhen, src, vars)
		if err != nil || got != want {
			t.Errorf("%s: got %v, %v; want %v", src, got, err, want)
		}
	}
}

func TestCheckErrorsCarryPosition(t *testing.T) {
	e := engine(t, domain.ExprLimits{})
	err := e.Check(domain.ExprPassWhen, "result.done ==")
	var xe *domain.ExprError
	if !errors.As(err, &xe) || xe.Kind != domain.ExprCompile || xe.Line != 1 || xe.Column < 1 {
		t.Fatalf("got %#v", err)
	}
	err = e.Check(domain.ExprPassWhen, "result.done == 1 &&\n  undefined_name > 2")
	if !errors.As(err, &xe) || xe.Line != 2 || xe.Column != 3 || !strings.Contains(xe.Message, "undeclared reference") {
		t.Fatalf("got %#v (%v)", xe, err)
	}
	if got := err.Error(); !strings.HasPrefix(got, "2:3: ") || strings.Contains(got, "\n") {
		t.Errorf("text %q", got)
	}
}

func TestEnvironmentsAreSeparate(t *testing.T) {
	e := engine(t, domain.ExprLimits{})
	if err := e.Check(domain.ExprStartWhen, "peers['p'].up"); err != nil {
		t.Fatal(err)
	}
	if err := e.Check(domain.ExprPassWhen, "peers['p'].up"); kind(err) != domain.ExprCompile {
		t.Errorf("peers must not exist in pass_when: %v", err)
	}
	if err := e.Check(domain.ExprRule, "job.priority <= 5 || job.owner == 'kaz'"); err != nil {
		t.Error(err)
	}
}

func TestNotBoolean(t *testing.T) {
	e := engine(t, domain.ExprLimits{})
	if err := e.Check(domain.ExprRule, "job.priority + 1"); err != nil {
		t.Logf("a dynamic sum is left to the evaluation: %v", err)
	}
	if err := e.Check(domain.ExprRule, "'a' + 'b'"); kind(err) != domain.ExprNotBool {
		t.Errorf("a string: %v", err)
	}
	if _, err := e.Eval(context.Background(), domain.ExprRule, "job.owner", map[string]any{"job": map[string]any{"owner": "kaz"}}); kind(err) != domain.ExprNotBool {
		t.Errorf("a dynamic string: %v", err)
	}
}

func TestEvalErrors(t *testing.T) {
	e := engine(t, domain.ExprLimits{})
	_, err := e.Eval(context.Background(), domain.ExprPassWhen, "result.missing > 1", map[string]any{"result": map[string]any{}})
	if kind(err) != domain.ExprEval {
		t.Errorf("missing key: %v", err)
	}
	if _, err := e.Eval(context.Background(), domain.ExprPassWhen, "1 / result.n == 1", map[string]any{"result": map[string]any{"n": int64(0)}}); kind(err) != domain.ExprEval {
		t.Errorf("division: %v", err)
	}
}

func TestLengthLimit(t *testing.T) {
	e := engine(t, domain.ExprLimits{MaxLength: 20})
	if err := e.Check(domain.ExprRule, strings.Repeat("true && ", 10)+"true"); kind(err) != domain.ExprCompile {
		t.Errorf("long: %v", err)
	}
	if err := e.Check(domain.ExprRule, "  "); kind(err) != domain.ExprCompile {
		t.Errorf("empty: %v", err)
	}
}

const nested = "job.xs.all(x, job.xs.all(y, x + y >= 0))"

// The static estimate refuses an expression whose worst case is over the limit, before any
// evaluation: nothing is evaluated here.
func TestStaticCostRefusedAtCompile(t *testing.T) {
	e := engine(t, domain.ExprLimits{Cost: 50})
	err := e.Check(domain.ExprRule, nested)
	if kind(err) != domain.ExprCost {
		t.Fatalf("want the cost limit, got %v", err)
	}
	if err := e.Check(domain.ExprRule, "job.priority > 1"); err != nil {
		t.Errorf("a cheap expression: %v", err)
	}
	if err := engine(t, domain.ExprLimits{}).Check(domain.ExprRule, "job.xs.all(x, x >= 0)"); err != nil {
		t.Errorf("the default limit allows one loop: %v", err)
	}
}

// The evaluation limit stops a run that the estimate let through (it assumes one item per
// list here, the input has five): a tiny limit and five items.
func TestEvalCostLimit(t *testing.T) {
	e := engine(t, domain.ExprLimits{Cost: 12, Items: 1})
	xs := []any{int64(1), int64(2), int64(3), int64(4), int64(5)}
	_, err := e.Eval(context.Background(), domain.ExprRule, "job.xs.all(x, x >= 0)", map[string]any{"job": map[string]any{"xs": xs}})
	if kind(err) != domain.ExprCost {
		t.Fatalf("want the cost limit, got %v", err)
	}
	ok, err := e.Eval(context.Background(), domain.ExprRule, "job.xs.all(x, x >= 0)", map[string]any{"job": map[string]any{"xs": xs[:1]}})
	if err != nil || !ok {
		t.Errorf("one item fits: %v %v", ok, err)
	}
}

func TestProgramsAreCached(t *testing.T) {
	e := engine(t, domain.ExprLimits{})
	for i := 0; i < 3; i++ {
		if err := e.Check(domain.ExprRule, "job.priority > 1"); err != nil {
			t.Fatal(err)
		}
	}
	e.mu.Lock()
	n := len(e.cache)
	e.mu.Unlock()
	if n != 1 {
		t.Errorf("cache has %d programs", n)
	}
	// a failure is not cached
	_ = e.Check(domain.ExprRule, "job.priority >")
	e.mu.Lock()
	n = len(e.cache)
	e.mu.Unlock()
	if n != 1 {
		t.Errorf("cache has %d programs after an error", n)
	}
}

func TestNoUnlistedFunctions(t *testing.T) {
	e := engine(t, domain.ExprLimits{})
	for _, src := range []string{"math.greatest(1, 2) == 2", "sets.contains([1], [1])", "optional.of(1).hasValue()", "'a'.format([]) == 'a'"} {
		if err := e.Check(domain.ExprRule, src); src != "'a'.format([]) == 'a'" && err == nil {
			t.Errorf("%s compiled; only the standard language and strings are on", src)
		}
	}
}
