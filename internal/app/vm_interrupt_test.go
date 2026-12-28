// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sync"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/protosample"
)

// Pause and Resume make stopRuntime (and the runtimes built on it) a
// domain.Pauser. A paused task stays alive.
func (r *stopRuntime) Pause(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.containers[id] {
		return errors.New("no running task")
	}
	r.opOrder = append(r.opOrder, "pause")
	return nil
}

func (r *stopRuntime) Resume(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.containers[id] {
		return errors.New("no task")
	}
	r.opOrder = append(r.opOrder, "resume")
	return nil
}

func (r *stopRuntime) ops() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.opOrder...)
}

func wantInvalidState(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("%s: err = %v, want ErrInvalidState", what, err)
	}
}

func TestPauseResume(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{})

	vm, err := e.svc.PauseVM(ctx, id)
	if err != nil {
		t.Fatalf("pause: %v", err)
	}
	if !vm.Paused || vm.State != domain.VMStateRunning || vm.Held {
		t.Fatalf("paused vm = %+v", vm)
	}
	if _, err := e.svc.PauseVM(ctx, id); err != nil {
		t.Fatalf("second pause: %v", err)
	}
	vm, err = e.svc.ResumeVM(ctx, id)
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if vm.Paused || e.get(id).Paused {
		t.Fatalf("resumed vm still paused: %+v", vm)
	}
	ops := e.rt.ops()
	if n := len(ops); n < 2 || ops[n-2] != "pause" || ops[n-1] != "resume" {
		t.Fatalf("runtime ops = %v, want one pause then resume", ops)
	}
}

func TestPause_NotRunning(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{})
	if err := e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	_, err := e.svc.PauseVM(ctx, id)
	wantInvalidState(t, "pause stopped vm", err)
}

func TestInterrupt_PausesAndHolds(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{RestartPolicy: domain.RestartPolicyAlways})

	vm, err := e.svc.InterruptVM(ctx, id, app.HoldOptions{})
	if err != nil {
		t.Fatalf("interrupt: %v", err)
	}
	if !vm.Paused || !vm.Held || vm.State != domain.VMStateRunning {
		t.Fatalf("interrupted vm = %+v", vm)
	}
	_, err = e.svc.ResumeVM(ctx, id)
	wantInvalidState(t, "resume held vm", err)
	wantInvalidState(t, "start held vm", e.svc.StartVM(ctx, id))
	if !e.get(id).Paused {
		t.Fatal("refused resume thawed the vm")
	}

	// Both survive a daemon restart while the frozen task lives on.
	e.restart()
	if vm := e.get(id); !vm.Paused || !vm.Held || vm.State != domain.VMStateRunning {
		t.Fatalf("after daemon restart vm = %+v", vm)
	}

	// Releasing an interrupt stops the frozen VM by default: never thawed.
	if _, err := e.svc.ReleaseVM(ctx, id, app.ReleaseOptions{Generation: vm.HoldGeneration}); err != nil {
		t.Fatalf("release: %v", err)
	}
	if vm := e.get(id); vm.Held || vm.Paused || vm.State != domain.VMStateStopped {
		t.Fatalf("released interrupt = %+v, want stopped, not held", vm)
	}
	for _, op := range e.rt.ops() {
		if op == "resume" {
			t.Fatalf("release thawed the interrupted vm: ops %v", e.rt.ops())
		}
	}
	// The next start is a fresh launch.
	if err := e.svc.StartVM(ctx, id); err != nil {
		t.Fatalf("start after release: %v", err)
	}
	if vm := e.get(id); vm.Paused || vm.State != domain.VMStateRunning {
		t.Fatalf("vm = %+v", vm)
	}
}

func TestRelease_ResumeThaws(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{})
	vm, err := e.svc.InterruptVM(ctx, id, app.HoldOptions{ID: "g7", Reason: "looking"})
	if err != nil {
		t.Fatal(err)
	}
	if vm.HoldID != "g7" || vm.HoldReason != "looking" || vm.HeldBy == "" || vm.HoldGeneration != 1 {
		t.Fatalf("hold identity = %+v", vm)
	}
	if _, err := e.svc.ReleaseVM(ctx, id, app.ReleaseOptions{Generation: 1, Resume: true}); err != nil {
		t.Fatalf("release --resume: %v", err)
	}
	vm = e.get(id)
	if vm.Held || vm.Paused || vm.State != domain.VMStateRunning {
		t.Fatalf("resumed vm = %+v, want running, not paused or held", vm)
	}
	if vm.HoldID != "" || vm.HoldReason != "" || vm.HeldBy != "" || vm.HoldGeneration != 1 {
		t.Fatalf("release must clear the hold identity but keep the generation: %+v", vm)
	}
	ops := e.rt.ops()
	if ops[len(ops)-1] != "resume" {
		t.Fatalf("ops = %v, want a resume last", ops)
	}
}

func TestRelease_Generation(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{})
	var last int64
	for i := 0; i < 3; i++ {
		vm, err := e.svc.HoldVM(ctx, id, app.HoldOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if vm.HoldGeneration <= last {
			t.Fatalf("generation %d after %d: not increasing", vm.HoldGeneration, last)
		}
		// Holding a held VM keeps its hold.
		if again, err := e.svc.HoldVM(ctx, id, app.HoldOptions{}); err != nil || again.HoldGeneration != vm.HoldGeneration {
			t.Fatalf("second hold = %+v, %v", again, err)
		}
		last = vm.HoldGeneration
		// Missing and stale generations are refused.
		for _, g := range []int64{0, last - 1, last + 1} {
			if g == last {
				continue
			}
			_, err := e.svc.ReleaseVM(ctx, id, app.ReleaseOptions{Generation: g})
			if !errors.Is(err, app.ErrHoldGeneration) || !errors.Is(err, domain.ErrInvalidState) {
				t.Fatalf("release generation %d of %d: err = %v, want ErrHoldGeneration", g, last, err)
			}
		}
		if !e.get(id).Held {
			t.Fatal("refused release ended the hold")
		}
		if i == 1 {
			// The generation survives a daemon restart.
			e.restart()
			if vm := e.get(id); !vm.Held || vm.HoldGeneration != last {
				t.Fatalf("after restart vm = %+v", vm)
			}
			if _, err := e.svc.ReleaseVM(ctx, id, app.ReleaseOptions{Generation: 99, Force: true}); err != nil {
				t.Fatalf("force release: %v", err)
			}
		} else if _, err := e.svc.ReleaseVM(ctx, id, app.ReleaseOptions{Generation: last}); err != nil {
			t.Fatalf("release: %v", err)
		}
		if vm := e.get(id); vm.Held || vm.HoldGeneration != last {
			t.Fatalf("released vm = %+v", vm)
		}
	}
}

type emitted struct {
	typ string
	ev  *nexusv1.VmEvent
}

func TestHoldEvents(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	var mu sync.Mutex
	var got []emitted
	id := e.run(domain.CreateVMParams{}) // before the emitter: only hold events count
	e.svc.SetWebhookEmitter(wireEmitter(func(_ context.Context, typ string, _ time.Time, _ map[string]string, p proto.Message) error {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, emitted{typ, p.(*nexusv1.VmEvent)})
		return nil
	}))
	if _, err := e.svc.InterruptVM(ctx, id, app.HoldOptions{ID: "h1", Reason: "harmful"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ReleaseVM(ctx, id, app.ReleaseOptions{Generation: 1, Resume: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.PauseVM(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.HoldVM(ctx, id, app.HoldOptions{ID: "h2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ReleaseVM(ctx, id, app.ReleaseOptions{Generation: 2}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	var types []string
	var holds []emitted
	for _, g := range got {
		types = append(types, g.typ)
		if g.typ != domain.EventVMStopped {
			holds = append(holds, g)
		}
	}
	// The release without resume stops the VM, which also sends vm.stopped.
	want := []string{"vm.held", "vm.paused", "vm.resumed", "vm.released", "vm.paused", "vm.held", "vm.stopped", "vm.released"}
	if fmt.Sprint(types) != fmt.Sprint(want) {
		t.Fatalf("events = %v, want %v", types, want)
	}
	got = holds
	held := got[0].ev
	md := held.GetMetadata().AsMap()
	if held.GetVmId() != id || held.GetReason() != "harmful" || md["hold_id"] != "h1" || md["hold_generation"] != float64(1) || md["principal"] == "" {
		t.Fatalf("vm.held = %v", held)
	}
	if o := got[3].ev.GetMetadata().AsMap()["outcome"]; o != app.ReleaseOutcomeResumed {
		t.Fatalf("first release outcome = %v", o)
	}
	last := got[6].ev
	if o := last.GetMetadata().AsMap()["outcome"]; o != app.ReleaseOutcomeStopped || last.GetState() != string(domain.VMStateStopped) {
		t.Fatalf("second release = %v, want outcome stopped and state stopped", last)
	}
	if last.GetMetadata().AsMap()["hold_generation"] != float64(2) {
		t.Fatalf("release generation = %v", last.GetMetadata().AsMap())
	}

	// The typed hold and release outcome (Proto nexus.v1.VmEvent).
	if h := held.GetHold(); !h.GetHeld() || h.GetGeneration() != 1 || h.GetHoldId() != "h1" || h.GetReason() != "harmful" || h.GetPrincipal() == "" || held.GetReleaseOutcome() != "" {
		t.Fatalf("vm.held hold = %v", h)
	}
	if h := got[1].ev.GetHold(); !h.GetHeld() || h.GetGeneration() != 1 || !got[1].ev.GetMetadata().AsMap()["paused"].(bool) {
		t.Fatalf("vm.paused hold = %v", h)
	}
	if r := got[3].ev; r.GetReleaseOutcome() != app.ReleaseOutcomeResumed || r.GetHold().GetHeld() || r.GetHold().GetGeneration() != 1 || r.GetHold().GetHoldId() != "h1" {
		t.Fatalf("first release = %v", r)
	}
	if last.GetReleaseOutcome() != app.ReleaseOutcomeStopped || last.GetHold().GetHeld() || last.GetHold().GetGeneration() != 2 || last.GetHold().GetPrincipal() == "" {
		t.Fatalf("second release = %v", last)
	}

	// Their wire shapes match Proto's samples.
	for _, c := range []struct {
		sample string
		ev     *nexusv1.VmEvent
		keys   []string
	}{
		{"nexus/v1/vm_event_held.json", held, []string{"hold"}},
		{"nexus/v1/vm_event_released_stopped.json", last, []string{"hold", "release_outcome"}},
	} {
		b, err := wire.Marshal(c.ev)
		if err != nil {
			t.Fatal(err)
		}
		var gotJSON map[string]any
		if err := json.Unmarshal(b, &gotJSON); err != nil {
			t.Fatal(err)
		}
		want := protosample.Load(t, c.sample)
		for _, k := range c.keys {
			protosample.SameShape(t, c.sample, map[string]any{k: want[k]}, gotJSON)
		}
	}
}

func TestHoldGeneration32(t *testing.T) {
	for in, want := range map[int64]uint32{-1: 0, 0: 0, 7: 7, math.MaxUint32: math.MaxUint32, math.MaxUint32 + 1: math.MaxUint32, math.MaxInt64: math.MaxUint32} {
		if got := app.HoldGeneration32(in); got != want {
			t.Errorf("HoldGeneration32(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestInterrupt_StopAfterLooking(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{RestartPolicy: domain.RestartPolicyAlways})
	if _, err := e.svc.InterruptVM(ctx, id, app.HoldOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Force: true}); err != nil {
		t.Fatalf("stop: %v", err)
	}
	vm := e.get(id)
	if vm.State != domain.VMStateStopped || vm.Paused || !vm.Held {
		t.Fatalf("stopped vm = %+v, want stopped, not paused, still held", vm)
	}
	// The host reboots: the restart policy must not bring it back.
	e.rt.setRunning(id, false)
	e.restart()
	if vm := e.get(id); vm.State != domain.VMStateStopped {
		t.Fatalf("held vm started at boot: %+v", vm)
	}
}

// Hold must keep every start path from starting the VM.

func TestHold_RefusesAPIStart(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{})
	if err := e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.HoldVM(ctx, id, app.HoldOptions{}); err != nil {
		t.Fatalf("hold: %v", err)
	}
	wantInvalidState(t, "start held vm", e.svc.StartVM(ctx, id))
	if vm := e.get(id); vm.State != domain.VMStateStopped {
		t.Fatalf("held vm started: %+v", vm)
	}
	if _, err := e.svc.ReleaseVM(ctx, id, app.ReleaseOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.StartVM(ctx, id); err != nil {
		t.Fatalf("start after release: %v", err)
	}
}

func TestHold_NoRestartAtBoot(t *testing.T) {
	ctx := context.Background()
	for _, policy := range []domain.RestartPolicy{domain.RestartPolicyOnBoot, domain.RestartPolicyAlways} {
		t.Run(string(policy), func(t *testing.T) {
			e := newStopEnv(t)
			id := e.run(domain.CreateVMParams{RestartPolicy: policy})
			if _, err := e.svc.HoldVM(ctx, id, app.HoldOptions{}); err != nil {
				t.Fatal(err)
			}
			e.rt.setRunning(id, false) // host reboot
			e.restart()
			if vm := e.get(id); vm.State != domain.VMStateStopped || !vm.Held {
				t.Fatalf("held vm = %+v, want stopped and held", vm)
			}
		})
	}
}

func TestHold_NoCrashRestart(t *testing.T) {
	ctx := context.Background()
	e := newCrashEnv(t)
	id := e.runAlways("web", domain.RestartStrategyImmediate)
	if _, err := e.svc.HoldVM(ctx, id, app.HoldOptions{}); err != nil {
		t.Fatal(err)
	}
	e.crash(id)
	e.wantNoRestart(id)
	if vm := e.get(id); vm.State != domain.VMStateStopped {
		t.Fatalf("vm = %+v", vm)
	}
}

func TestHold_CancelsPendingRestart(t *testing.T) {
	ctx := context.Background()
	e := newCrashEnv(t)
	id := e.runAlways("web", domain.RestartStrategyFixed)
	e.crash(id)
	if _, err := e.svc.HoldVM(ctx, id, app.HoldOptions{}); err != nil {
		t.Fatal(err)
	}
	e.wantNoRestart(id)
}

func TestHold_NoHealthRestart(t *testing.T) {
	ctx := context.Background()
	e := newHealthEnv(t)
	id := e.run(domain.CreateVMParams{HealthCheck: testCheck(), RestartPolicy: domain.RestartPolicyAlways})
	e.checks(healthy, healthy)
	if _, err := e.svc.HoldVM(ctx, id, app.HoldOptions{}); err != nil {
		t.Fatal(err)
	}
	e.hr.set(func() { e.hr.next = broken })
	for range 30 {
		e.clock.advance(10 * time.Second)
		eventually(t, "idle", e.svc.HealthIdle)
	}
	if vm := e.get(id); vm.State != domain.VMStateRunning || vm.Health.Restarts != 0 || vm.Draining() {
		t.Fatalf("held vm = %+v", vm)
	}
	e.wantCounts(0, 0)
}

func TestHold_NotReaped(t *testing.T) {
	ctx := context.Background()
	for _, interrupt := range []bool{false, true} {
		e := newStopEnv(t)
		id := e.run(domain.CreateVMParams{IdleTimeoutSec: 60, MaxDurationSec: 60})
		var err error
		if interrupt {
			_, err = e.svc.InterruptVM(ctx, id, app.HoldOptions{})
		} else {
			_, err = e.svc.HoldVM(ctx, id, app.HoldOptions{})
		}
		if err != nil {
			t.Fatal(err)
		}
		if n := e.svc.ReapExpiredVMs(ctx, time.Now().Add(24*time.Hour)); n != 0 {
			t.Fatalf("interrupt=%v: reaped %d held vms", interrupt, n)
		}
		if _, err := e.svc.GetVM(ctx, id); err != nil {
			t.Fatalf("interrupt=%v: held vm gone: %v", interrupt, err)
		}
	}
}
