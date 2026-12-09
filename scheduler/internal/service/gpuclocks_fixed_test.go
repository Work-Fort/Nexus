package service_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	gpufake "github.com/Work-Fort/Nexus/scheduler/internal/infra/gpu/fake"
)

// gpuEnvWith is gpuEnv with files in the fake device's directory from the start: "fixed" (clock
// names the device does not let nexus set) and "refuse" (clock names whose writes the driver
// refuses).
func gpuEnvWith(t *testing.T, files map[string]string) *env {
	t.Helper()
	e := newEnv(t)
	e.cfg.Policy.GPUClocks = true
	e.cfg.GPUSettle = 0
	e.cfg.GPUSample = 20 * time.Millisecond
	e.cfg.GPUPoll = 10 * time.Millisecond
	e.cfg.GPUVerify = 300 * time.Millisecond
	if err := gpufake.Set(e.gpuDir(), "auto", gpuLevels); err != nil {
		t.Fatal(err)
	}
	for name, text := range files {
		e.write("gpu/"+name, text)
	}
	e.gpu = gpufake.New(e.gpuDir())
	e.build()
	return e
}

// fclkPin pins the settable fclk only: sclk and mclk are fixed on the machines these tests use.
const fclkPin = `{"fclk":1600}`

// A restore that the driver refuses for a clock (the helper exits non-zero) but that leaves the
// device on its baseline is a restore that counted: the job finishes, nothing halts.
func TestGPURefusedRestoreThatShowsTheBaselineDoesNotHalt(t *testing.T) {
	t.Parallel()
	e := gpuEnvWith(t, map[string]string{"fixed": "sclk mclk", "refuse": "sclk mclk"})
	e.submit(e.gdoc("rr", "", gs{gpu: fclkPin}, gs{gpu: fclkPin}))
	e.runAll()
	j := e.job("rr")
	eq(t, "halted", e.halted(), "")
	eq(t, "state", j.State, domain.JobDone)
	eq(t, "outcomes", outcomes(j), "ok ok")
	// the step's clocks are set on fclk only; each restore is attempted and refused, the level is auto
	eqCalls(t, e.gpuCalls(), []string{"apply manual fclk=1600", restoreAuto, "apply manual fclk=1600", restoreAuto})
	eq(t, "level", e.gpuLevel(), "auto")
	if e.gpuMarked() {
		t.Error("the clocks were left marked as applied")
	}
}

// A write refused at apply time fails its step with gpu_clocks_apply; the baseline is put back
// (the restore is judged by the read-back) and the job goes on under the usual rules. No halt.
func TestGPUApplyRefusedFailsTheStepWithoutHalting(t *testing.T) {
	t.Parallel()
	e := gpuEnvWith(t, map[string]string{"refuse": "fclk"})
	e.submit(e.gdoc("ar", "", gs{gpu: fclkPin}, gs{}))
	e.runAll()
	j := e.job("ar")
	eq(t, "halted", e.halted(), "")
	eq(t, "state", j.State, domain.JobFailed)
	eq(t, "error", j.Error, domain.CodeStepFailed)
	eq(t, "outcomes", outcomes(j), "failed ok")
	eq(t, "step error", j.Run.Steps[0].Error, domain.CodeGPUApply)
	if _, err := os.Stat(filepath.Join(j.Run.Steps[1].Out, "invocations")); err != nil {
		t.Error("the next step did not run")
	}
	eqCalls(t, e.gpuCalls(), []string{"apply manual fclk=1600", restoreAuto})
	eq(t, "level", e.gpuLevel(), "auto")
	if e.gpuMarked() {
		t.Error("the clocks were left marked as applied")
	}
}

// A pin of a fixed clock is refused when the job is submitted, with every fixed clock it names in
// one message; a pin of the settable clock is accepted. The queue state lists the fixed clocks.
func TestGPUFixedClocksRefusedAtSubmit(t *testing.T) {
	t.Parallel()
	e := gpuEnvWith(t, map[string]string{"fixed": "sclk\nmclk\n"})
	ctx := context.Background()
	doc := e.gdoc("fx", "", gs{gpu: `{"sclk":600,"mclk":1000}`})
	_, err := e.svc.Submit(ctx, []byte(doc))
	want := "mclk, sclk: not settable on this machine (settable: fclk, socclk)"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("submit: %v, want a refusal with %q", err, want)
	}
	if _, err := e.svc.Validate(ctx, []byte(doc)); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("validate: %v", err)
	}
	if _, err := e.svc.Validate(ctx, []byte(e.gdoc("fx2", "", gs{gpu: fclkPin}))); err != nil {
		t.Errorf("a pin of fclk: %v", err)
	}
	q, err := e.svc.Queue(ctx)
	if err != nil || q.GPUClocks == nil {
		t.Fatalf("queue: %v", err)
	}
	if got := strings.Join(q.GPUClocks.Fixed, ","); got != "sclk,mclk" {
		t.Errorf("fixed %q", got)
	}
	if got := strings.Join(q.GPUClocks.Domains, ","); got != "sclk,mclk,fclk,socclk" {
		t.Errorf("domains %q: the fixed clocks are still listed", got)
	}
}
