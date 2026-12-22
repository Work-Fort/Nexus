// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/ownership"
)

// Starting a VM this node does not hold is refused with 409, check "fenced" and the VM's ID.
func TestStartNotHeldReturnsFencedConflict(t *testing.T) {
	st, err := ownership.Open(":memory:")
	if err != nil {
		t.Fatalf("open ownership store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{},
		app.WithOwnershipStore(st), app.WithOutboxStore(st))
	h := httpapi.NewHandler(svc, app.NewHealthService())

	rec := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "web", "image": "img"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var vm struct{ ID string }
	decodeJSON(t, rec, &vm)
	if err := st.PutHold(context.Background(), domain.OwnershipHold{VMID: vm.ID, State: domain.OwnershipReleasing, Epoch: 1}); err != nil {
		t.Fatalf("put hold: %v", err)
	}

	rec = doRequest(h, "POST", "/v1/vms/web/start", nil)
	var problem struct {
		Status int    `json:"status"`
		Check  string `json:"check"`
		VMID   string `json:"vm_id"`
	}
	decodeJSON(t, rec, &problem)
	if rec.Code != http.StatusConflict || problem.Status != http.StatusConflict ||
		problem.Check != domain.CheckFenced || problem.VMID != vm.ID {
		t.Fatalf("start = %d %+v, want 409 check fenced vm_id %s (%s)", rec.Code, problem, vm.ID, rec.Body)
	}
}
