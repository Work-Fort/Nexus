// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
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
		{`{"owner":"bob","expected_owner":"alice"}`, http.StatusConflict}, // retry with the old owner: stale
		{`{"owner":"bob","expected_owner":"bob"}`, http.StatusOK},         // read again: nothing to change
	} {
		if got := put(tc.body); got != tc.want {
			t.Errorf("%s: status %d, want %d", tc.body, got, tc.want)
		}
	}
	if vm, _ := store.Get(context.Background(), "web"); vm.Owner != "bob" {
		t.Fatalf("owner = %q, want bob", vm.Owner)
	}
}

// TestSetVMOwnerContractVectors runs Work-Fort/Proto's nexus_set_vm_owner
// contract vectors against the handler: every request vector's status, and
// that a transfer changes only the owner.
func TestSetVMOwnerContractVectors(t *testing.T) {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/Work-Fort/Proto").Output()
	if err != nil {
		t.Fatalf("Proto module not found: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(out)), "contract-tests", "nexus_set_vm_owner.json"))
	if err != nil {
		t.Fatal(err)
	}
	type vmVector struct {
		ID     string            `json:"id"`
		Name   string            `json:"name"`
		Owner  string            `json:"owner"`
		Tags   []string          `json:"tags"`
		State  string            `json:"state"`
		Image  string            `json:"image"`
		Labels map[string]string `json:"labels"`
		Shares []string          `json:"shares"`
	}
	var file struct {
		Requests []struct {
			ID           string          `json:"id"`
			CurrentOwner string          `json:"current_owner"`
			State        string          `json:"state"`
			Status       int             `json:"status"`
			Body         json.RawMessage `json:"body"`
		} `json:"requests"`
		Transfers []struct {
			ID      string          `json:"id"`
			Before  vmVector        `json:"before"`
			Request json.RawMessage `json:"request"`
			After   vmVector        `json:"after"`
		} `json:"transfers"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Requests) == 0 || len(file.Transfers) == 0 {
		t.Fatal("no contract vectors")
	}
	newHandler := func(t *testing.T, vm *domain.VM) http.Handler {
		t.Helper()
		health := app.NewHealthService()
		t.Cleanup(health.Stop)
		store := newMockStore()
		vm.RestartPolicy, vm.RestartStrategy = domain.RestartPolicyNone, domain.RestartStrategyBackoff
		if err := store.Create(context.Background(), vm); err != nil {
			t.Fatal(err)
		}
		return httpapi.NewHandler(app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{}), health)
	}
	put := func(h http.Handler, id string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/v1/vms/"+id+"/owner", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for _, v := range file.Requests {
		t.Run(v.ID, func(t *testing.T) {
			h := newHandler(t, &domain.VM{ID: "vm_1", Name: "vm_1", Owner: v.CurrentOwner, State: domain.VMState(v.State), Image: "img"})
			if rec := put(h, "vm_1", v.Body); rec.Code != v.Status {
				t.Fatalf("%s: status %d, want %d (%s)", v.Body, rec.Code, v.Status, rec.Body)
			}
		})
	}
	for _, v := range file.Transfers {
		t.Run("transfer/"+v.ID, func(t *testing.T) {
			b := v.Before
			h := newHandler(t, &domain.VM{ID: b.ID, Name: b.Name, Owner: b.Owner, Tags: b.Tags, State: domain.VMState(b.State),
				Image: b.Image, Labels: b.Labels, Shares: b.Shares})
			rec := put(h, b.ID, v.Request)
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
			var got vmVector
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			a := v.After
			if got.ID != a.ID || got.Name != a.Name || got.Owner != a.Owner || got.State != a.State || got.Image != a.Image ||
				!reflect.DeepEqual(got.Tags, a.Tags) || !reflect.DeepEqual(got.Labels, a.Labels) || !reflect.DeepEqual(got.Shares, a.Shares) {
				t.Fatalf("answer %+v, want %+v", got, a)
			}
		})
	}
}
