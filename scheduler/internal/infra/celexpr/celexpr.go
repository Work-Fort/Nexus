// Package celexpr implements domain.Expressions with cel-go, the expression language
// Kubernetes uses for CRD validation rules and admission policies. It is non-Turing-complete,
// and every expression is checked against a cost limit when it is compiled (its worst-case
// estimate) and every evaluation runs under the same limit. Nothing but the standard
// language and the strings extension is enabled.
package celexpr

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/checker"
	"github.com/google/cel-go/ext"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// cacheMax bounds the compiled programs kept; a full cache is emptied (the texts in use are
// few: the gates of the jobs in the queue and the configured rules).
const cacheMax = 512

// Engine compiles, caches and evaluates expressions. It is safe for concurrent use.
type Engine struct {
	lim  domain.ExprLimits
	envs map[domain.ExprEnv]*cel.Env

	mu    sync.Mutex
	cache map[key]cel.Program
}

type key struct {
	env domain.ExprEnv
	src string
}

var _ domain.Expressions = (*Engine)(nil)

// New builds an engine with one declared environment per kind of expression.
func New(lim domain.ExprLimits) (*Engine, error) {
	lim = lim.WithDefaults()
	e := &Engine{lim: lim, envs: map[domain.ExprEnv]*cel.Env{}, cache: map[key]cel.Program{}}
	for _, name := range domain.ExprEnvs() {
		opts := []cel.EnvOption{
			cel.ParserRecursionLimit(32),
			cel.ParserExpressionSizeLimit(lim.MaxLength),
			ext.Strings(),
		}
		for _, v := range domain.ExprVariables(name) {
			opts = append(opts, cel.Variable(v.Name, cel.MapType(cel.StringType, cel.DynType)))
		}
		env, err := cel.NewEnv(opts...)
		if err != nil {
			return nil, fmt.Errorf("expression environment %s: %w", name, err)
		}
		e.envs[name] = env
	}
	return e, nil
}

// Limits returns the limits in force.
func (e *Engine) Limits() domain.ExprLimits { return e.lim }

func (e *Engine) compile(env domain.ExprEnv, src string) (cel.Program, error) {
	k := key{env, src}
	e.mu.Lock()
	prg, ok := e.cache[k]
	e.mu.Unlock()
	if ok {
		return prg, nil
	}
	ce, ok := e.envs[env]
	if !ok {
		return nil, &domain.ExprError{Kind: domain.ExprCompile, Message: "unknown expression environment " + string(env)}
	}
	if strings.TrimSpace(src) == "" {
		return nil, &domain.ExprError{Kind: domain.ExprCompile, Message: "the expression is empty", Line: 1, Column: 1}
	}
	if len([]rune(src)) > e.lim.MaxLength {
		return nil, &domain.ExprError{Kind: domain.ExprCompile, Message: fmt.Sprintf("the expression is longer than %d characters", e.lim.MaxLength)}
	}
	ast, iss := ce.Compile(src)
	if iss != nil && iss.Err() != nil {
		return nil, compileError(iss)
	}
	if t := ast.OutputType(); !t.IsAssignableType(cel.BoolType) && !t.IsAssignableType(cel.DynType) {
		return nil, &domain.ExprError{Kind: domain.ExprNotBool, Message: "the expression gives " + t.String() + ", not a boolean", Line: 1, Column: 1}
	}
	est, err := ce.EstimateCost(ast, sizeEstimator{items: e.lim.Items})
	if err != nil {
		return nil, &domain.ExprError{Kind: domain.ExprCompile, Message: err.Error()}
	}
	if est.Max > e.lim.Cost {
		return nil, &domain.ExprError{Kind: domain.ExprCost, Message: fmt.Sprintf("the worst-case cost of the expression is over the limit of %d (lists, maps and strings counted at %d items)", e.lim.Cost, e.lim.Items)}
	}
	prg, err = ce.Program(ast, cel.CostLimit(e.lim.Cost))
	if err != nil {
		return nil, &domain.ExprError{Kind: domain.ExprCompile, Message: err.Error()}
	}
	e.mu.Lock()
	if len(e.cache) >= cacheMax {
		e.cache = map[key]cel.Program{}
	}
	e.cache[k] = prg
	e.mu.Unlock()
	return prg, nil
}

// sizeEstimator gives every collection or string of unknown size the same assumed size; the
// functions keep cel-go's own cost.
type sizeEstimator struct{ items uint64 }

func (s sizeEstimator) EstimateSize(checker.AstNode) *checker.SizeEstimate {
	return &checker.SizeEstimate{Min: 0, Max: s.items}
}

func (sizeEstimator) EstimateCallCost(string, string, *checker.AstNode, []checker.AstNode) *checker.CallEstimate {
	return nil
}

// compileError keeps the first problem, with its position.
func compileError(iss *cel.Issues) error {
	errs := iss.Errors()
	if len(errs) == 0 {
		return &domain.ExprError{Kind: domain.ExprCompile, Message: iss.Err().Error()}
	}
	first := errs[0]
	msg := first.Message
	if i := strings.IndexByte(msg, '\n'); i >= 0 {
		msg = msg[:i] // the rest is the source line and a caret
	}
	return &domain.ExprError{Kind: domain.ExprCompile, Message: msg, Line: first.Location.Line(), Column: first.Location.Column() + 1}
}

// Check compiles src in the environment.
func (e *Engine) Check(env domain.ExprEnv, src string) error {
	_, err := e.compile(env, src)
	return err
}

// Eval evaluates src with the variables under the cost limit.
func (e *Engine) Eval(ctx context.Context, env domain.ExprEnv, src string, vars map[string]any) (bool, error) {
	prg, err := e.compile(env, src)
	if err != nil {
		return false, err
	}
	in := map[string]any{}
	for _, v := range domain.ExprVariables(env) {
		if val, ok := vars[v.Name]; ok {
			in[v.Name] = val
		} else {
			in[v.Name] = map[string]any{}
		}
	}
	out, _, err := prg.ContextEval(ctx, in)
	if err != nil {
		if strings.Contains(err.Error(), "cost limit") {
			return false, &domain.ExprError{Kind: domain.ExprCost, Message: fmt.Sprintf("the evaluation went over the cost limit of %d", e.lim.Cost)}
		}
		return false, &domain.ExprError{Kind: domain.ExprEval, Message: err.Error()}
	}
	b, ok := out.Value().(bool)
	if !ok {
		return false, &domain.ExprError{Kind: domain.ExprNotBool, Message: fmt.Sprintf("the expression gave %s, not a boolean", out.Type().TypeName())}
	}
	return b, nil
}
