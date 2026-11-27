package domain

import (
	"context"
	"fmt"
)

// Expressions: gates and rules a job or the configuration may state as one CEL expression
// (the language Kubernetes uses for validation rules). The domain knows the port and the
// variables each kind of expression sees; the evaluator behind it is an adapter in infra.
//
// An expression is a pure function of the variables it is given: it cannot read a file, start
// a process or reach the network, and the evaluator bounds its cost: an expression whose worst case is over the limit is refused
// when it is compiled, and an evaluation that goes over it is stopped.

// ExprEnv names one environment: the variables an expression of one kind may use.
type ExprEnv string

const (
	// ExprPassWhen: steps[].pass_when, evaluated when the step's tool has exited 0.
	ExprPassWhen ExprEnv = "pass_when"
	// ExprSkipWhen: steps[].skip_when, evaluated before the step starts.
	ExprSkipWhen ExprEnv = "skip_when"
	// ExprStartWhen: start_when, evaluated for a pending job at the queue's cadence.
	ExprStartWhen ExprEnv = "start_when"
	// ExprRule: validation.rules[].expr, evaluated when a job is submitted.
	ExprRule ExprEnv = "rule"
)

// ExprEnvs lists the environments in a fixed order.
func ExprEnvs() []ExprEnv { return []ExprEnv{ExprPassWhen, ExprSkipWhen, ExprStartWhen, ExprRule} }

// ExprVar is one variable of an environment. Every variable is a map of string to dynamic
// values (a field that does not exist is an evaluation error; has(x.f) tests for one).
type ExprVar struct {
	Name string `json:"name"`
	Doc  string `json:"doc"`
}

var exprVars = map[ExprEnv][]ExprVar{
	ExprPassWhen: {
		{"result", "the step's final progress.json fields (progress: done, total, unit, current; has_progress) and the aggregates of its result spans: spans (the count) and sum, min, max, mean (each a map of numeric span field to number), and last (the last span's numbers, booleans and short ids)"},
		{"step", "name, tool, exit_code, duration_s"},
		{"engine", "health (healthy, unhealthy or stopped), name (baseline, or the engine's name), image_tag"},
		{"machine", "name, labels"},
		{"job", "id, owner, priority, kind, attempt"},
	},
	ExprSkipWhen: {
		{"step", "name, tool, index"},
		{"steps", "the steps before this one, by name: outcome, exit_code, duration_s"},
		{"engine", "health (healthy, unhealthy or stopped), name (baseline, or the engine's name), image_tag"},
		{"machine", "name, labels"},
		{"job", "id, owner, priority, kind, attempt"},
	},
	ExprStartWhen: {
		{"machine", "name, labels, memory_available_gib, gpu_clocks (the GPU clocks level in force, or empty), queue (running, idle, paused or halted)"},
		{"peers", "by peer name: up, labels (from the background-refreshed peer reads, never a live read)"},
		{"job", "id, owner, priority, kind"},
	},
	ExprRule: {
		{"job", "the parsed job: id, owner, priority, lane, kind, notes, steps[] (tool, args, name), server (baseline, stopped, any, engine, image_tag, flags), guards, notify, labels (the selectors of a worker), gpu_clocks"},
	},
}

// ExprVariables returns the variables of an environment, in order.
func ExprVariables(env ExprEnv) []ExprVar { return exprVars[env] }

// Limits on expressions. They are the defaults; the configuration may change them
// (the expressions block).
const (
	DefaultExprMaxLength = 1000
	DefaultExprCost      = 100_000
	// DefaultExprItems is the size the cost estimate assumes for any list, map or string
	// whose size the expression does not state.
	DefaultExprItems = 100
)

// ExprLimits bounds the text and the work of an expression.
type ExprLimits struct {
	MaxLength int    // characters of the text
	Cost      uint64 // cost units of one evaluation (about one per operation); also the bound of the static estimate
	Items     uint64 // the size assumed for a list, map or string of unknown size in the static estimate
}

// WithDefaults fills in the zero fields.
func (l ExprLimits) WithDefaults() ExprLimits {
	if l.MaxLength <= 0 {
		l.MaxLength = DefaultExprMaxLength
	}
	if l.Cost == 0 {
		l.Cost = DefaultExprCost
	}
	if l.Items == 0 {
		l.Items = DefaultExprItems
	}
	return l
}

// Kinds of expression failure.
const (
	ExprCompile = "compile" // the text does not parse or does not type-check
	ExprEval    = "eval"    // the evaluation failed (a missing field, a division by zero, a type error)
	ExprNotBool = "not_bool"
	ExprCost    = "cost_limit" // the worst-case estimate or the evaluation is over the cost limit
)

// ExprError says why an expression could not be compiled or evaluated. For a compile error
// Line and Column (1-based) point into the text.
type ExprError struct {
	Kind    string
	Message string
	Line    int
	Column  int
}

func (e *ExprError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("%d:%d: %s", e.Line, e.Column, e.Message)
	}
	return e.Message
}

// Expressions is the port to an expression evaluator.
type Expressions interface {
	// Check compiles src in the environment, which type-checks it and needs no values. The
	// error is an *ExprError.
	Check(env ExprEnv, src string) error
	// Eval runs src, which must give a boolean, with the variables of the environment (each
	// a map[string]any of plain values). The error is an *ExprError; of the cost limit,
	// with that Kind.
	Eval(ctx context.Context, env ExprEnv, src string, vars map[string]any) (bool, error)
}

// ValidationRule is one rule of the configuration: a job is refused with Message when Expr is false.
type ValidationRule struct {
	Expr    string `json:"expr"`
	Message string `json:"message"`
}
