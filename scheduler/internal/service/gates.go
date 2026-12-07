package service

import (
	"context"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Step gates (see domain/gates.go): the variables a step's skip_when and pass_when see, and
// their evaluation. Only what the runner has is given, and only plain values.

func (r *Runner) engineVars(work context.Context, job *domain.Job) map[string]any {
	name := "baseline"
	if job.Run.Engine != "" {
		name = job.Run.Engine
	}
	health := "stopped"
	if !job.Spec.Server.Stopped {
		health = "unhealthy"
		if r.srv.Healthy(work) {
			health = "healthy"
		}
	}
	return map[string]any{"name": name, "health": health, "image_tag": job.Spec.Server.ImageTag}
}

func (r *Runner) machineVars() map[string]any {
	labels := map[string]any{}
	for k, v := range r.cfg.MachineLabels {
		labels[k] = v
	}
	return map[string]any{"name": r.cfg.MachineName, "labels": labels}
}

func gateJobVars(job *domain.Job) map[string]any {
	return map[string]any{"id": job.ID, "owner": job.Owner, "priority": int64(job.Priority),
		"kind": job.Spec.Kind, "attempt": int64(job.Attempt)}
}

func stepDuration(rec *domain.StepResult, now time.Time) float64 {
	if rec.StartedAt == nil {
		return 0
	}
	end := now
	if rec.FinishedAt != nil {
		end = *rec.FinishedAt
	}
	return end.Sub(*rec.StartedAt).Seconds()
}

// evalGate evaluates one gate and records its result on the step. A failure to evaluate is
// returned as the text the step records.
func (r *Runner) evalGate(work context.Context, env domain.ExprEnv, src string, vars map[string]any) (bool, string) {
	if r.cfg.Exprs == nil {
		return false, "no expression evaluator is configured"
	}
	ok, err := r.cfg.Exprs.Eval(work, env, src, vars)
	if err != nil {
		return false, err.Error()
	}
	return ok, ""
}

func gateText(ok bool, problem string) string {
	switch {
	case problem != "":
		return domain.GateErrorPrefix + problem
	case ok:
		return domain.GateTrue
	}
	return domain.GateFalse
}

// skipGate evaluates step i's skip_when before it starts. skip: the step is skipped and
// counts as passed. A gate that cannot be evaluated fails the step (rec.Error is its code,
// and failed is true). The result is recorded once: a step that runs again after a pause
// is not gated again.
func (r *Runner) skipGate(work context.Context, job *domain.Job, i int) (skip, failed bool) {
	step, rec := job.Spec.Steps[i], &job.Run.Steps[i]
	if step.SkipWhen == "" || rec.SkipResult != "" {
		return false, false
	}
	steps := map[string]any{}
	for k := 0; k < i; k++ {
		p := &job.Run.Steps[k]
		m := map[string]any{"outcome": p.Outcome, "duration_s": stepDuration(p, r.now())}
		if p.Exit != nil {
			m["exit_code"] = int64(*p.Exit)
		}
		steps[p.Name] = m
	}
	vars := map[string]any{
		"step":    map[string]any{"name": rec.Name, "tool": step.Tool, "index": int64(i)},
		"steps":   steps,
		"engine":  r.engineVars(work, job),
		"machine": r.machineVars(),
		"job":     gateJobVars(job),
	}
	ok, problem := r.evalGate(work, domain.ExprSkipWhen, step.SkipWhen, vars)
	rec.SkipResult = gateText(ok, problem)
	if problem != "" {
		rec.Outcome, rec.Error = domain.OutcomeFailed, domain.CodeSkipWhenError
		job.Run.ErrorDetail = "skip_when: " + step.SkipWhen + ": " + problem
		r.log.Warn("step gate failed", "job", job.ID, "step", rec.Name, "gate", "skip_when", "problem", problem)
		return false, true
	}
	if ok {
		rec.Outcome = domain.OutcomeSkipped
		r.log.Info("step skipped by its skip_when", "job", job.ID, "step", rec.Name)
	}
	return ok, false
}

// passGate evaluates step i's pass_when after its tool exited 0. It reports false, with the
// step's error code and the job's error detail set, when the step must fail.
func (r *Runner) passGate(work context.Context, job *domain.Job, i int) bool {
	step, rec := job.Spec.Steps[i], &job.Run.Steps[i]
	if step.PassWhen == "" {
		return true
	}
	var spans []domain.Span
	if all, err := r.store.ListSpans(work, job.ID); err == nil {
		for _, sp := range all {
			if sp.Step == rec.Name {
				spans = append(spans, sp)
			}
		}
	}
	exit := int64(0)
	if rec.Exit != nil {
		exit = int64(*rec.Exit)
	}
	vars := map[string]any{
		"result":  domain.ResultVars(rec.Progress, spans),
		"step":    map[string]any{"name": rec.Name, "tool": step.Tool, "exit_code": exit, "duration_s": stepDuration(rec, r.now())},
		"engine":  r.engineVars(work, job),
		"machine": r.machineVars(),
		"job":     gateJobVars(job),
	}
	ok, problem := r.evalGate(work, domain.ExprPassWhen, step.PassWhen, vars)
	rec.PassResult = gateText(ok, problem)
	switch {
	case problem != "":
		rec.Error = domain.CodePassWhenError
		job.Run.ErrorDetail = "pass_when: " + step.PassWhen + ": " + problem
	case !ok:
		rec.Error = domain.CodePassWhenFalse
		job.Run.ErrorDetail = "pass_when: " + step.PassWhen
	default:
		return true
	}
	r.log.Info("step failed its pass_when", "job", job.ID, "step", rec.Name, "code", rec.Error)
	return false
}
