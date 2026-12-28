// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestVMLabelsValidated(t *testing.T) {
	ctx := context.Background()
	e := newNestedEnv(t, kata)
	tooMany := map[string]string{}
	for i := 0; i <= domain.MaxLabels; i++ {
		tooMany[fmt.Sprintf("k%d", i)] = "v"
	}
	for name, labels := range map[string]map[string]string{
		"bad key":    {"bad key": "v"},
		"empty key":  {"": "v"},
		"long key":   {strings.Repeat("k", 64): "v"},
		"long value": {"k": strings.Repeat("v", domain.MaxLabelValueLen+1)},
		"too many":   tooMany,
	} {
		if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "bad", Labels: labels}); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("%s: err = %v, want ErrValidation", name, err)
		}
	}
	if _, err := e.svc.ImportVM(ctx, archive(t, app.ExportManifest{VM: app.ManifestVM{Name: "imp", Labels: map[string]string{"bad key": "v"}}}, 0), false); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("import with a bad label: err = %v, want ErrValidation", err)
	}
}

func TestVMLabelsSurvive(t *testing.T) {
	ctx := context.Background()
	labels := map[string]string{"example.org/item": "wi_x", "team": "build"}
	e := newNestedEnv(t, kata)
	check := func(what, ref string) {
		t.Helper()
		vm, err := e.store.Resolve(ctx, ref)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if !maps.Equal(vm.Labels, labels) {
			t.Errorf("%s: labels = %v, want %v", what, vm.Labels, labels)
		}
		listed, err := e.svc.ListVMs(ctx, domain.VMFilter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range listed {
			if l.Name == ref && !maps.Equal(l.Labels, labels) {
				t.Errorf("%s: listed labels = %v", what, l.Labels)
			}
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "box", Labels: labels})
	must(err)
	check("create", "box")
	_, err = e.svc.UpdateImage(ctx, vm.ID, "other")
	must(err)
	check("image update", "box")
	_, err = e.svc.CreateSnapshot(ctx, vm.ID, "s")
	must(err)
	_, err = e.svc.CloneSnapshot(ctx, vm.ID, "s", "copy")
	must(err)
	check("clone", "copy")

	var export bytes.Buffer
	must(e.svc.ExportVM(ctx, "box", false, &export))
	if m := manifestOf(t, export.Bytes()); !maps.Equal(m.VM.Labels, labels) {
		t.Errorf("manifest labels = %v", m.VM.Labels)
	}
	must(e.svc.DeleteVM(ctx, "box"))
	_, err = e.svc.ImportVM(ctx, &export, false)
	must(err)
	check("import", "box")
}

// wants is how a webhook subscription selects events by label: every key in
// filter is on the event.
func wants(filter []string, labels map[string]string) bool {
	for _, k := range filter {
		if _, ok := labels[k]; !ok {
			return false
		}
	}
	return true
}

func TestHoldEventsCarryVMLabels(t *testing.T) {
	ctx := context.Background()
	e := newStopEnv(t)
	type sent struct {
		typ    string
		vm     string
		labels map[string]string
		msg    map[string]string
	}
	var mu sync.Mutex
	var got []sent
	// Created before the emitter is set: only the hold events are counted.
	labelled := e.run(domain.CreateVMParams{Name: "labelled", Labels: map[string]string{"example.item": "wi_x"}})
	plain := e.run(domain.CreateVMParams{Name: "plain"})
	e.svc.SetWebhookEmitter(wireEmitter(func(_ context.Context, typ string, _ time.Time, labels map[string]string, p proto.Message) error {
		mu.Lock()
		defer mu.Unlock()
		ev := p.(*nexusv1.VmEvent)
		got = append(got, sent{typ, ev.GetVmId(), labels, ev.GetLabels()})
		return nil
	}))
	for _, id := range []string{labelled, plain} {
		if _, err := e.svc.HoldVM(ctx, id, app.HoldOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.ReleaseVM(ctx, id, app.ReleaseOptions{Generation: 1}); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	var filtered, all []string
	for _, g := range got {
		if g.vm == labelled && (g.labels["example.item"] != "wi_x" || g.msg["example.item"] != "wi_x") {
			t.Errorf("%s of the labelled VM: labels %v, message labels %v", g.typ, g.labels, g.msg)
		}
		if g.vm == plain && len(g.labels) != 0 {
			t.Errorf("%s of the plain VM: labels %v", g.typ, g.labels)
		}
		if wants([]string{"example.item"}, g.labels) {
			filtered = append(filtered, g.typ+"/"+g.vm)
		}
		if wants(nil, g.labels) {
			all = append(all, g.typ)
		}
	}
	if want := []string{"vm.held/" + labelled, "vm.released/" + labelled}; fmt.Sprint(filtered) != fmt.Sprint(want) {
		t.Errorf("filtered subscription gets %v, want %v", filtered, want)
	}
	if len(all) != 4 {
		t.Errorf("unfiltered subscription gets %v, want 4 events", all)
	}
}
