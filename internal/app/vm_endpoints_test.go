// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestVMEndpointsValidated(t *testing.T) {
	ctx := context.Background()
	e := newNestedEnv(t, kata)
	bad := domain.CreateVMParams{Name: "bad", Endpoints: []domain.VMEndpoint{{Name: "m", Port: 0, Protocol: "http"}}}
	if _, err := e.svc.CreateVM(ctx, bad); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("bad endpoint: err = %v, want ErrValidation", err)
	}
	if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "bad", ProjectID: "a b"}); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("bad project: err = %v, want ErrValidation", err)
	}
	m := app.ExportManifest{VM: app.ManifestVM{Name: "imp", Endpoints: []domain.VMEndpoint{{Name: "m", Port: 1, Protocol: "sctp"}}}}
	if _, err := e.svc.ImportVM(ctx, archive(t, m, 0), false); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("import with a bad endpoint: err = %v, want ErrValidation", err)
	}
}

func TestVMEndpointsSurvive(t *testing.T) {
	ctx := context.Background()
	eps := []domain.VMEndpoint{{Name: "metrics", Port: 9100, Protocol: "http", Roles: []string{"metrics"}, Path: "/m"}}
	e := newNestedEnv(t, kata)
	check := func(what, ref string) {
		t.Helper()
		vm, err := e.store.Resolve(ctx, ref)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if vm.ProjectID != "prj_1" || !reflect.DeepEqual(vm.Endpoints, eps) {
			t.Errorf("%s: project %q endpoints %+v", what, vm.ProjectID, vm.Endpoints)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "box", ProjectID: "prj_1", Endpoints: eps})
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
	if m := manifestOf(t, export.Bytes()); m.VM.ProjectID != "prj_1" || !reflect.DeepEqual(m.VM.Endpoints, eps) {
		t.Errorf("manifest project %q endpoints %+v", m.VM.ProjectID, m.VM.Endpoints)
	}
	must(e.svc.DeleteVM(ctx, "box"))
	_, err = e.svc.ImportVM(ctx, &export, false)
	must(err)
	check("import", "box")
}
