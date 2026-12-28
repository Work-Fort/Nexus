// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

type lifecycleSent struct {
	typ    string
	labels map[string]string
	ev     *nexusv1.VmEvent
}

type lifecycleRecorder struct {
	mu  sync.Mutex
	got []lifecycleSent
}

func (r *lifecycleRecorder) emit(_ context.Context, typ string, _ time.Time, labels map[string]string, p proto.Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, lifecycleSent{typ, labels, p.(*nexusv1.VmEvent)})
	return nil
}

func (r *lifecycleRecorder) types() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, g := range r.got {
		out = append(out, g.typ)
	}
	return out
}

func (r *lifecycleRecorder) reset() {
	r.mu.Lock()
	r.got = nil
	r.mu.Unlock()
}

func TestLifecycleWebhooksEachOnceWithPayload(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	rec := &lifecycleRecorder{}
	e.svc.SetWebhookEmitter(wireEmitter(rec.emit))

	labels := map[string]string{"example.item": "wi_x"}
	id := e.run(domain.CreateVMParams{Name: "box", Labels: labels, Tags: []string{"agent"}})
	if err := e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Force: true}); err != nil { // already stopped: no second event
		t.Fatal(err)
	}
	if err := e.svc.DeleteVM(ctx, id); err != nil {
		t.Fatal(err)
	}

	want := []string{domain.EventVMCreated, domain.EventVMStarted, domain.EventVMStopped, domain.EventVMDeleted}
	if got := rec.types(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	states := map[string]string{
		domain.EventVMCreated: string(domain.VMStateCreated),
		domain.EventVMStarted: string(domain.VMStateRunning),
		domain.EventVMStopped: string(domain.VMStateStopped),
	}
	for _, g := range rec.got {
		ev := g.ev
		if "vm."+ev.GetType() != g.typ || ev.GetVmId() != id || ev.GetVmName() != "box" {
			t.Errorf("%s: type %q vm %q name %q", g.typ, ev.GetType(), ev.GetVmId(), ev.GetVmName())
		}
		if ev.GetMeta().GetSource() != "nexus" || ev.GetMeta().GetSubject() != id || ev.GetTimestamp() == nil {
			t.Errorf("%s: meta %v timestamp %v", g.typ, ev.GetMeta(), ev.GetTimestamp())
		}
		if g.labels["example.item"] != "wi_x" || ev.GetLabels()["example.item"] != "wi_x" {
			t.Errorf("%s: webhook labels %v, message labels %v", g.typ, g.labels, ev.GetLabels())
		}
		if fmt.Sprint(ev.GetTags()) != "[agent]" {
			t.Errorf("%s: tags %v", g.typ, ev.GetTags())
		}
		if want, ok := states[g.typ]; ok && ev.GetState() != want {
			t.Errorf("%s: state %q, want %q", g.typ, ev.GetState(), want)
		}
	}
}

func TestLifecycleWebhooksLabelFilter(t *testing.T) {
	e := newStopEnv(t)
	rec := &lifecycleRecorder{}
	e.svc.SetWebhookEmitter(wireEmitter(rec.emit))
	labelled := e.run(domain.CreateVMParams{Name: "labelled", Labels: map[string]string{"example.item": "wi_x"}})
	plain := e.run(domain.CreateVMParams{Name: "plain"})

	var filtered []string
	for _, g := range rec.got {
		if g.ev.GetVmId() == plain && len(g.labels) != 0 {
			t.Errorf("%s of the plain VM: labels %v", g.typ, g.labels)
		}
		if wants([]string{"example.item"}, g.labels) {
			filtered = append(filtered, g.typ+"/"+g.ev.GetVmId())
		}
	}
	want := []string{domain.EventVMCreated + "/" + labelled, domain.EventVMStarted + "/" + labelled}
	if fmt.Sprint(filtered) != fmt.Sprint(want) {
		t.Errorf("filtered subscription gets %v, want %v", filtered, want)
	}
	if len(rec.got) != 4 {
		t.Errorf("unfiltered subscription gets %v, want 4 events", rec.types())
	}
}

func TestLifecycleWebhooksNotSentOnFailure(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	rec := &lifecycleRecorder{}
	id := e.run(domain.CreateVMParams{Name: "box"})
	e.svc.SetWebhookEmitter(wireEmitter(rec.emit))

	if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "bad", Shell: "/bin/sh", Labels: map[string]string{"": "x"}}); err == nil {
		t.Error("creating a VM with an invalid label succeeded")
	}
	if err := e.svc.StartVM(ctx, "missing"); err == nil {
		t.Error("starting a missing VM succeeded")
	}
	if err := e.svc.StopVM(ctx, "missing"); err == nil {
		t.Error("stopping a missing VM succeeded")
	}
	if err := e.svc.DeleteVM(ctx, "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("deleting a missing VM: %v", err)
	}
	if err := e.svc.StartVM(ctx, id); !errors.Is(err, domain.ErrInvalidState) {
		t.Errorf("starting a running VM: %v", err)
	}
	if got := rec.types(); len(got) != 0 {
		t.Errorf("failed operations sent %v", got)
	}
}

func TestLifecycleWebhookEmitErrorDoesNotFailOperation(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	e.svc.SetWebhookEmitter(wireEmitter(func(context.Context, string, time.Time, map[string]string, proto.Message) error {
		return errors.New("queue down")
	}))
	id := e.run(domain.CreateVMParams{Name: "box"})
	if err := e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteVM(ctx, id); err != nil {
		t.Fatal(err)
	}
}

// A move sends vm.moved from the node that runs the VM afterwards, and no
// vm.deleted or vm.created for the move itself.
func TestLifecycleWebhookMovedFromDestination(t *testing.T) {
	ctx := context.Background()
	node := func(id string) *app.VMService {
		return app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{}, app.WithConfig(app.VMServiceConfig{
			NodeID: id, DefaultImage: "localhost/app:latest", DefaultRuntime: "io.containerd.runc.v2",
		}))
	}
	src, dst := node("node-a"), node("node-b")
	srv := httptest.NewServer(importHandler(dst))
	defer srv.Close()
	if _, err := src.CreateVM(ctx, domain.CreateVMParams{Name: "app", Labels: map[string]string{"example.item": "wi_x"}}); err != nil {
		t.Fatal(err)
	}
	srcRec, dstRec := &lifecycleRecorder{}, &lifecycleRecorder{}
	src.SetWebhookEmitter(wireEmitter(srcRec.emit))
	dst.SetWebhookEmitter(wireEmitter(dstRec.emit))

	if _, err := src.MigrateVM(ctx, "app", "node-b", srv.URL, false); err != nil {
		t.Fatal(err)
	}
	for _, typ := range srcRec.types() {
		if typ == domain.EventVMDeleted || typ == domain.EventVMMoved || typ == domain.EventVMCreated {
			t.Errorf("source sent %s", typ)
		}
	}
	if got := dstRec.types(); fmt.Sprint(got) != fmt.Sprint([]string{domain.EventVMMoved}) {
		t.Fatalf("destination sent %v, want [vm.moved]", got)
	}
	g := dstRec.got[0]
	if g.ev.GetNodeId() != "node-b" || g.ev.GetVmName() != "app" || g.labels["example.item"] != "wi_x" {
		t.Errorf("moved event: node %q name %q labels %v", g.ev.GetNodeId(), g.ev.GetVmName(), g.labels)
	}

	// A plain import is a new VM: vm.created.
	dstRec.reset()
	var archive bytes.Buffer
	if err := dst.ExportVM(ctx, "app", false, &archive); err != nil {
		t.Fatal(err)
	}
	other := node("node-c")
	otherRec := &lifecycleRecorder{}
	other.SetWebhookEmitter(wireEmitter(otherRec.emit))
	if _, err := other.ImportAndStartVM(ctx, &archive, false, false); err != nil {
		t.Fatal(err)
	}
	if got := otherRec.types(); fmt.Sprint(got) != fmt.Sprint([]string{domain.EventVMCreated}) {
		t.Errorf("import sent %v, want [vm.created]", got)
	}
}

// A VM with a project and endpoints sends them on every lifecycle and hold
// event.
func TestLifecycleWebhooksCarryProjectAndEndpoints(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	rec := &lifecycleRecorder{}
	e.svc.SetWebhookEmitter(wireEmitter(rec.emit))

	eps := []domain.VMEndpoint{
		{Name: "web", Port: 8080, Protocol: "http"},
		{Name: "metrics", Port: 9100, Protocol: "http", Roles: []string{domain.EndpointRoleMetrics}, Path: "/m"},
	}
	id := e.run(domain.CreateVMParams{Name: "box", ProjectID: "proj-1", Endpoints: eps})
	if _, err := e.svc.HoldVM(ctx, id, app.HoldOptions{Reason: "look"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ReleaseVM(ctx, id, app.ReleaseOptions{Generation: 1}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteVM(ctx, id); err != nil {
		t.Fatal(err)
	}

	seen := map[string]bool{}
	for _, g := range rec.got {
		seen[g.typ] = true
		ev := g.ev
		if ev.GetProjectId() != "proj-1" {
			t.Errorf("%s: project_id %q", g.typ, ev.GetProjectId())
		}
		got := ev.GetEndpoints()
		if len(got) != 2 || got[0].GetName() != "web" || got[0].GetPort() != 8080 || got[0].GetProtocol() != "http" ||
			got[1].GetName() != "metrics" || fmt.Sprint(got[1].GetRoles()) != "[metrics]" || got[1].GetPath() != "/m" {
			t.Errorf("%s: endpoints %v", g.typ, got)
		}
	}
	for _, typ := range []string{domain.EventVMCreated, domain.EventVMStarted, domain.EventVMHeld, domain.EventVMReleased, domain.EventVMStopped, domain.EventVMDeleted} {
		if !seen[typ] {
			t.Errorf("no %s sent; got %v", typ, rec.types())
		}
	}
}

func (r *lifecycleRecorder) count(typ string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, g := range r.got {
		if g.typ == typ {
			n++
		}
	}
	return n
}

// A VM whose main process exits on its own sends exactly one vm.stopped, with
// its exit code.
func TestLifecycleWebhookStoppedOnOwnExit(t *testing.T) {
	e := newCrashEnv(t)
	rec := &lifecycleRecorder{}
	e.svc.SetWebhookEmitter(wireEmitter(rec.emit))
	id := e.run(domain.CreateVMParams{Name: "box", Labels: map[string]string{"example.item": "wi_x"}})

	e.crash(id)
	if n := rec.count(domain.EventVMStopped); n != 1 {
		t.Fatalf("vm.stopped sent %d times, want 1: %v", n, rec.types())
	}
	for _, g := range rec.got {
		if g.typ != domain.EventVMStopped {
			continue
		}
		if g.ev.GetState() != string(domain.VMStateStopped) || g.labels["example.item"] != "wi_x" || g.ev.ExitCode == nil {
			t.Errorf("vm.stopped: state %q labels %v exit code %v", g.ev.GetState(), g.labels, g.ev.ExitCode)
		}
	}
	// The exit seen again (a late event) is not a second transition.
	e.deliver(id)
	eventually(t, "exit to be handled", e.svc.ExitsHandled)
	if n := rec.count(domain.EventVMStopped); n != 1 {
		t.Errorf("vm.stopped sent %d times after a repeated exit, want 1", n)
	}
}

// A stop Nexus started, whose exit the crash monitor also sees, sends one
// vm.stopped.
func TestLifecycleWebhookStoppedOnceForAPIStop(t *testing.T) {
	ctx := context.Background()
	e := newCrashEnv(t)
	rec := &lifecycleRecorder{}
	e.svc.SetWebhookEmitter(wireEmitter(rec.emit))
	id := e.run(domain.CreateVMParams{Name: "box"})

	if err := e.svc.StopVMWithOptions(ctx, id, app.StopVMOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	e.deliver(id)
	eventually(t, "exit to be handled", e.svc.ExitsHandled)
	if n := rec.count(domain.EventVMStopped); n != 1 {
		t.Errorf("vm.stopped sent %d times, want 1: %v", n, rec.types())
	}
}

// Deleting a running VM (as the reaper does) sends vm.stopped, then
// vm.deleted.
func TestLifecycleWebhookDeleteRunningSendsStopped(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	id := e.run(domain.CreateVMParams{Name: "box"})
	rec := &lifecycleRecorder{}
	e.svc.SetWebhookEmitter(wireEmitter(rec.emit))
	if err := e.svc.DeleteVM(ctx, id); err != nil {
		t.Fatal(err)
	}
	want := []string{domain.EventVMStopped, domain.EventVMDeleted}
	if got := rec.types(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("events = %v, want %v", got, want)
	}
}

// A VM its restart policy brings back after an exit sends vm.stopped, then
// vm.started.
func TestLifecycleWebhookRestartAfterExit(t *testing.T) {
	e := newCrashEnv(t)
	rec := &lifecycleRecorder{}
	id := e.runAlways("box", domain.RestartStrategyImmediate)
	e.svc.SetWebhookEmitter(wireEmitter(rec.emit))
	e.crash(id)
	eventually(t, "restart", func() bool { return e.get(id).State == domain.VMStateRunning && e.starts(id) >= 2 })
	want := []string{domain.EventVMStopped, domain.EventVMStarted}
	eventually(t, "events", func() bool { return fmt.Sprint(rec.types()) == fmt.Sprint(want) })
}
