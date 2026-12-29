// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
)

func TestSetVMOwnerHTTP(t *testing.T) {
	health := app.NewHealthService()
	defer health.Stop()
	store := newMockStore()
	if err := store.Create(context.Background(), &domain.VM{
		ID: "web", Name: "web", Owner: "alice", State: domain.VMStateStopped, Image: "img",
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
	}); err != nil {
		t.Fatal(err)
	}
	h := httpapi.NewHandler(app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{}), health)
	put := func(body string) int {
		req := httptest.NewRequest(http.MethodPut, "/v1/vms/web/owner", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"owner":"bob"}`, http.StatusBadRequest},                        // expected_owner omitted
		{`{"owner":"bob","expected_owner":null}`, http.StatusBadRequest},  // null is omitted
		{`{"owner":"*","expected_owner":"alice"}`, http.StatusBadRequest}, // not a subject
		{`{"owner":"bob","expected_owner":""}`, http.StatusConflict},      // stale: VM has an owner
		{`{"owner":"bob","expected_owner":"carol"}`, http.StatusConflict}, // stale
		{`{"owner":"bob","expected_owner":"alice"}`, http.StatusOK},
		{`{"owner":"bob","expected_owner":"alice"}`, http.StatusOK}, // retry: already done
	} {
		if got := put(tc.body); got != tc.want {
			t.Errorf("%s: status %d, want %d", tc.body, got, tc.want)
		}
	}
	if vm, _ := store.Get(context.Background(), "web"); vm.Owner != "bob" {
		t.Fatalf("owner = %q, want bob", vm.Owner)
	}
}
