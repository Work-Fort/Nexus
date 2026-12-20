// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/transport"
)

func importHandler(svc *app.VMService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/vms/import" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		res, err := svc.ImportVM(r.Context(), bytes.NewReader(body), false)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("start") == "true" {
			if err := svc.StartVM(r.Context(), res.VM.ID); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if fresh, gErr := svc.GetVM(r.Context(), res.VM.ID); gErr == nil {
				res.VM = fresh
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vm": map[string]any{
				"id":    res.VM.ID,
				"name":  res.VM.Name,
				"state": res.VM.State,
			},
		})
	}
}

func TestEvictWorkloadsAndUndockFailover(t *testing.T) {
	ctx := context.Background()

	permSvc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{}, app.WithConfig(app.VMServiceConfig{
		NodeID:         "perm-1",
		DefaultImage:   "localhost/app:latest",
		DefaultRuntime: "io.containerd.runc.v2",
	}))
	ephemSvc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{}, app.WithConfig(app.VMServiceConfig{
		NodeID:         "workstation-1",
		DefaultImage:   "localhost/app:latest",
		DefaultRuntime: "io.containerd.runc.v2",
	}))

	// Primary wired server and fallback VPN server for perm-1, plus server for workstation-1.
	var permPrimaryHits, permFallbackHits atomic.Int32
	permPrimarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		permPrimaryHits.Add(1)
		importHandler(permSvc)(w, r)
	}))
	defer permPrimarySrv.Close()

	permFallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		permFallbackHits.Add(1)
		importHandler(permSvc)(w, r)
	}))
	defer permFallbackSrv.Close()

	ephemSrv := httptest.NewServer(importHandler(ephemSvc))
	defer ephemSrv.Close()

	permPool := transport.NewEndpointPool(map[string][]string{
		"workstation-1": {ephemSrv.URL},
	})
	permSvc.SetPeerTransport(permPool, nil)

	ephemPool := transport.NewEndpointPool(map[string][]string{
		"perm-1": {permPrimarySrv.URL, permFallbackSrv.URL},
	})
	ephemSvc.SetPeerTransport(ephemPool, nil)

	// Create 3 running workloads on perm-1:
	// 1. overflow worker (evictable -> should shunt to workstation-1 on NoExecute taint)
	// 2. pinned daemon (pinned -> must stay on perm-1)
	// 3. inference engine (tolerates workload=inference:NoExecute -> must stay on perm-1)
	for _, spec := range []struct {
		name string
		tags []string
	}{
		{"worker-bg", []string{"evictable"}},
		{"core-svc", []string{"pinned"}},
		{"llm-srv", []string{"tolerate-workload"}},
	} {
		vm, err := permSvc.CreateVM(ctx, domain.CreateVMParams{Name: spec.name, Tags: spec.tags})
		if err != nil {
			t.Fatalf("CreateVM %s: %v", spec.name, err)
		}
		if err := permSvc.StartVM(ctx, vm.ID); err != nil {
			t.Fatalf("StartVM %s: %v", spec.name, err)
		}
	}

	// Phase 1: Permanent inference node receives NoExecute taint -> only worker-bg is shunted to workstation-1.
	migrated, err := permSvc.EvictWorkloads(ctx, domain.EvictionRequest{
		Reason:       "inference workload",
		SourceNode:   "perm-1",
		SourceTaints: []domain.EvictionTaint{{Key: "workload", Value: "inference", Effect: "NoExecute"}},
		Candidates: []domain.EvictionPeer{
			{Name: "workstation-1", Ephemeral: true},
		},
	})
	if err != nil {
		t.Fatalf("EvictWorkloads phase 1: %v", err)
	}
	if len(migrated) != 1 || migrated[0].Name != "worker-bg" || migrated[0].ToNode != "workstation-1" || migrated[0].Error != "" {
		t.Fatalf("unexpected phase 1 eviction results: %+v", migrated)
	}
	if _, err := permSvc.GetVM(ctx, "worker-bg"); err == nil {
		t.Fatal("expected worker-bg to be removed from perm-1 after migration")
	}
	movedVM, err := ephemSvc.GetVM(ctx, "worker-bg")
	if err != nil || movedVM.State != domain.VMStateRunning || movedVM.NodeID != "workstation-1" {
		t.Fatalf("expected worker-bg running on workstation-1, got %+v, err=%v", movedVM, err)
	}
	for _, stayed := range []string{"core-svc", "llm-srv"} {
		vm, err := permSvc.GetVM(ctx, stayed)
		if err != nil || vm.State != domain.VMStateRunning {
			t.Fatalf("expected %s to remain running on perm-1, got %+v, err=%v", stayed, vm, err)
		}
	}

	// Phase 2: Transient workstation undocks -> ForceFallback(true) switches routing to Wi-Fi/VPN fallback URL
	// and evacuates worker-bg back onto perm-1 with zero requests touching the dead wired primary URL.
	ephemPool.ForceFallback(true)
	evacRes, err := ephemSvc.EvictWorkloads(ctx, domain.EvictionRequest{
		Reason:          "primary link down",
		SourceNode:      "workstation-1",
		PreferPermanent: true,
		Candidates: []domain.EvictionPeer{
			{Name: "perm-1", Ephemeral: false},
		},
	})
	if err != nil {
		t.Fatalf("EvictWorkloads phase 2 (undock): %v", err)
	}
	if len(evacRes) != 1 || evacRes[0].Name != "worker-bg" || evacRes[0].ToNode != "perm-1" || evacRes[0].Error != "" {
		t.Fatalf("unexpected phase 2 undock evacuation results: %+v", evacRes)
	}
	if permPrimaryHits.Load() != 0 || permFallbackHits.Load() != 1 {
		t.Fatalf("primaryHits=%d fallbackHits=%d, want (0, 1) over VPN fallback", permPrimaryHits.Load(), permFallbackHits.Load())
	}
	returned, err := permSvc.GetVM(ctx, "worker-bg")
	if err != nil || returned.State != domain.VMStateRunning {
		t.Fatalf("expected worker-bg running back on perm-1, got %+v, err=%v", returned, err)
	}
}

func TestMigrateVM_RollbackOnDestinationFailure(t *testing.T) {
	ctx := context.Background()

	srcSvc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{}, app.WithConfig(app.VMServiceConfig{
		NodeID:         "node-src",
		DefaultImage:   "localhost/app:latest",
		DefaultRuntime: "io.containerd.runc.v2",
	}))
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "disk full", http.StatusInsufficientStorage)
	}))
	defer failSrv.Close()

	vm, err := srcSvc.CreateVM(ctx, domain.CreateVMParams{Name: "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := srcSvc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := srcSvc.MigrateVM(ctx, vm.ID, "", failSrv.URL, true); err == nil {
		t.Fatal("expected migration error when destination rejects archive")
	}
	after, err := srcSvc.GetVM(ctx, vm.ID)
	if err != nil || after.State != domain.VMStateRunning || after.StopHold {
		t.Fatalf("expected source VM restarted cleanly on rollback, got %+v, err=%v", after, err)
	}
}

// Migrating deletes the VM here, which is part of migrating: vm:launch for the
// VM is enough.
func TestMigrateVMWithinScope(t *testing.T) {
	ctx := context.Background()
	node := func() *app.VMService {
		return app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{}, app.WithConfig(app.VMServiceConfig{
			DefaultImage: "localhost/app:latest", DefaultRuntime: "io.containerd.runc.v2",
		}))
	}
	src, dst := node(), node()
	srv := httptest.NewServer(importHandler(dst))
	defer srv.Close()
	for name, tag := range map[string]string{"inside": "agent", "outside": "web"} {
		if _, err := src.CreateVM(ctx, domain.CreateVMParams{Name: name, Tags: []string{tag}}); err != nil {
			t.Fatal(err)
		}
	}
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [{"principals": ["bot"], "capabilities": ["vm:launch"], "vm_scope": {"tags": ["agent"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	src.SetPolicyProvider(func() *auth.PolicyEngine { return pe })
	bot := auth.WithPrincipal(ctx, auth.Principal{Subject: "bot", AuthMethod: "apikey"})

	if _, err := src.MigrateVM(bot, "outside", "", srv.URL, false); !errors.Is(err, domain.ErrForbidden) {
		t.Errorf("migrating a VM outside the scope: %v", err)
	}
	if _, err := src.GetVM(ctx, "outside"); err != nil {
		t.Errorf("the VM left its host: %v", err)
	}
	if err := src.DeleteVM(bot, "inside"); !errors.Is(err, domain.ErrForbidden) {
		t.Errorf("deleting without vm:delete: %v", err)
	}
	if _, err := src.MigrateVM(bot, "inside", "", srv.URL, false); err != nil {
		t.Errorf("migrating a VM in the scope: %v", err)
	}
	if _, err := dst.GetVM(ctx, "inside"); err != nil {
		t.Errorf("the VM did not arrive: %v", err)
	}
}
