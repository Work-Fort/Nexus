// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestDriveReadOnlyAndLiveCloneEndpoints(t *testing.T) {
	ctx := context.Background()
	h, svc, _ := setupHandlerWithStorage(t)

	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "holder", Image: "alpine:latest"})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	for _, name := range []string{"ro", "rw"} {
		if _, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: name, Size: "10Mi", MountPath: "/" + name}); err != nil {
			t.Fatalf("CreateDrive: %v", err)
		}
	}
	for name, body := range map[string]map[string]any{
		"ro": {"vm_id": vm.ID, "read_only": true},
		"rw": {"vm_id": vm.ID},
	} {
		if rec := doRequest(h, "POST", "/v1/drives/"+name+"/attach", body); rec.Code != http.StatusOK {
			t.Fatalf("attach %s: status %d: %s", name, rec.Code, rec.Body.String())
		}
	}

	var got struct {
		ReadOnly bool `json:"read_only"`
	}
	decodeJSON(t, doRequest(h, "GET", "/v1/drives/ro", nil), &got)
	if !got.ReadOnly {
		t.Error("GET read-only drive: read_only = false")
	}

	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatalf("StartVM: %v", err)
	}

	clone := func(body map[string]any, want int) {
		t.Helper()
		if rec := doRequest(h, "POST", "/v1/drives/clone", body); rec.Code != want {
			t.Errorf("clone %v: status %d, want %d: %s", body, rec.Code, want, rec.Body.String())
		}
	}
	clone(map[string]any{"source_volume_ref": "ro", "name": "ro-copy"}, http.StatusCreated)
	clone(map[string]any{"source_volume_ref": "rw", "name": "rw-copy"}, http.StatusConflict)
	clone(map[string]any{"source_volume_ref": "rw", "name": "rw-copy", "allow_live": true}, http.StatusCreated)
}
