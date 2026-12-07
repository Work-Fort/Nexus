package domain

import (
	"encoding/json"
	"time"
)

// Step gates: a step may state when it is skipped (skip_when, evaluated before it starts) and
// when its result counts as a pass (pass_when, evaluated after its tool exited 0). Both are
// one CEL expression (see expr.go).

// Codes of a step the gates stopped. Each is recorded as the step's error code, with the
// expression in the job's error detail.
const (
	// CodePassWhenFalse: the tool exited 0 and its pass_when expression was false.
	CodePassWhenFalse = "pass_when_false"
	// CodePassWhenError: the pass_when expression could not be evaluated.
	CodePassWhenError = "pass_when_error"
	// CodeSkipWhenError: the skip_when expression could not be evaluated.
	CodeSkipWhenError = "skip_when_error"
)

// Gate results as recorded on a step (StepResult.SkipResult and PassResult).
const (
	GateTrue  = "true"
	GateFalse = "false"
	// A result that begins with GateErrorPrefix is the text of an evaluation error.
	GateErrorPrefix = "error: "
)

// ProgressVars is the "result" fields a step's final progress file gives: done, total, unit,
// current and has_progress.
func ProgressVars(p *StepProgress) map[string]any {
	out := map[string]any{"has_progress": p != nil}
	if p != nil {
		out["done"], out["total"] = int64(p.Done), int64(p.Total)
		out["unit"], out["current"] = p.Unit, p.Current
	}
	return out
}

// ResultVars builds the "result" variable of a pass_when expression: the step's final
// progress fields, and the aggregates of its result spans. spans is the count; sum, min, max
// and mean each map a numeric span field to a number; last holds the last span's numbers,
// booleans and short ids. Only the cleaned span data is read, so nothing but numbers,
// booleans and short ids can reach an expression. The spans are taken in the order given.
func ResultVars(p *StepProgress, spans []Span) map[string]any {
	out := ProgressVars(p)
	sum, lo, hi, mean := map[string]any{}, map[string]any{}, map[string]any{}, map[string]any{}
	count := map[string]int{}
	last := map[string]any{}
	for _, sp := range spans {
		var data map[string]any
		if json.Unmarshal(sp.Data, &data) != nil {
			continue
		}
		last = map[string]any{}
		for k, v := range data {
			switch x := v.(type) {
			case float64:
				last[k] = x
				if count[k] == 0 {
					sum[k], lo[k], hi[k] = x, x, x
				} else {
					sum[k] = sum[k].(float64) + x
					lo[k] = min(lo[k].(float64), x)
					hi[k] = max(hi[k].(float64), x)
				}
				count[k]++
			case bool:
				last[k] = x
			case string:
				if ShortID(x) {
					last[k] = x
				}
			}
		}
	}
	for k, n := range count {
		mean[k] = sum[k].(float64) / float64(n)
	}
	out["spans"] = int64(len(spans))
	out["sum"], out["min"], out["max"], out["mean"], out["last"] = sum, lo, hi, mean, last
	return out
}

// ShortID reports whether s is a short id-like string: 1 to 64 letters, digits and ._:/-.
func ShortID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-', c == ':', c == '/':
		default:
			return false
		}
	}
	return true
}

// StartWait says why a pending job's start_when keeps it waiting: the expression was false
// (Error empty), or could not be evaluated (Error is the problem; it is a waiting reason, the
// queue goes on). Since is when the job began to wait for it.
type StartWait struct {
	Since time.Time `json:"since"`
	Error string    `json:"error,omitempty"`
}
