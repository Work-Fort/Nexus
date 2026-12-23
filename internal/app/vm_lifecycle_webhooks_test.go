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
	e.svc.SetWebhookEmitter(rec.emit)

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

	want := []string{app.WebhookVMCreated, app.WebhookVMStarted, app.WebhookVMStopped, app.WebhookVMDeleted}
	if got := rec.types(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	states := map[string]string{
		app.WebhookVMCreated: string(domain.VMStateCreated),
		app.WebhookVMStarted: string(domain.VMStateRunning),
		app.WebhookVMStopped: string(domain.VMStateStopped),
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
	e.svc.SetWebhookEmitter(rec.emit)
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
	want := []string{app.WebhookVMCreated + "/" + labelled, app.WebhookVMStarted + "/" + labelled}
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
	e.svc.SetWebhookEmitter(rec.emit)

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
	e.svc.SetWebhookEmitter(func(context.Context, string, time.Time, map[string]string, proto.Message) error {
		return errors.New("queue down")
	})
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
	src.SetWebhookEmitter(srcRec.emit)
	dst.SetWebhookEmitter(dstRec.emit)

	if _, err := src.MigrateVM(ctx, "app", "node-b", srv.URL, false); err != nil {
		t.Fatal(err)
	}
	for _, typ := range srcRec.types() {
		if typ == app.WebhookVMDeleted || typ == app.WebhookVMMoved || typ == app.WebhookVMCreated {
			t.Errorf("source sent %s", typ)
		}
	}
	if got := dstRec.types(); fmt.Sprint(got) != fmt.Sprint([]string{app.WebhookVMMoved}) {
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
	other.SetWebhookEmitter(otherRec.emit)
	if _, err := other.ImportAndStartVM(ctx, &archive, false, false); err != nil {
		t.Fatal(err)
	}
	if got := otherRec.types(); fmt.Sprint(got) != fmt.Sprint([]string{app.WebhookVMCreated}) {
		t.Errorf("import sent %v, want [vm.created]", got)
	}
}
