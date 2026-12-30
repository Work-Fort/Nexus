// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

// POST /v1/drives/clone answers 503 on a cordoned or draining node, still
// clones on a tainted one, and snapshots and deletes keep working.
func TestDriveCloneRefusedOnCordonedNode(t *testing.T) {
	ctx := context.Background()
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(store, newHandlerFakeStorage()), app.WithDriveSnapshotStore(store))
	health := app.NewHealthService()
	health.Start(ctx)
	t.Cleanup(health.Stop)
	h := httpapi.NewHandler(svc, health)
	for _, name := range []string{"seed", "scratch"} {
		if _, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: name, Size: "10Mi", MountPath: "/" + name}); err != nil {
			t.Fatalf("CreateDrive %s: %v", name, err)
		}
	}
	var peer domain.EvictionPeer
	svc.SetNodeScheduleProvider(func() domain.EvictionPeer { return peer })

	for _, tc := range []struct {
		why  string
		peer domain.EvictionPeer
	}{
		{"cordoned", domain.EvictionPeer{Name: "n1", Cordoned: true}},
		{"draining", domain.EvictionPeer{Name: "n1", Draining: true}},
	} {
		peer = tc.peer
		rec := doRequest(h, "POST", "/v1/drives/clone", map[string]any{"source_volume_ref": "seed", "name": "copy"})
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), tc.why) {
			t.Fatalf("clone while %s: %d %s", tc.why, rec.Code, rec.Body)
		}
		if rec := doRequest(h, "GET", "/v1/drives/copy", nil); rec.Code != http.StatusNotFound {
			t.Fatalf("refused clone left a drive: %d", rec.Code)
		}
		if rec := doRequest(h, "POST", "/v1/drive-snapshots", map[string]any{"drive": "seed", "name": "snap-" + tc.why}); rec.Code != http.StatusCreated {
			t.Fatalf("snapshot while %s: %d %s", tc.why, rec.Code, rec.Body)
		}
	}
	if rec := doRequest(h, "DELETE", "/v1/drives/scratch", nil); rec.Code >= 300 {
		t.Fatalf("delete while draining: %d %s", rec.Code, rec.Body)
	}

	peer = domain.EvictionPeer{Name: "n1", Ephemeral: true,
		Taints: []domain.EvictionTaint{{Key: "inference", Value: "true", Effect: "NoSchedule"}}}
	if rec := doRequest(h, "POST", "/v1/drives/clone", map[string]any{"source_volume_ref": "seed", "name": "copy"}); rec.Code != http.StatusCreated {
		t.Fatalf("clone on tainted, uncordoned node: %d %s", rec.Code, rec.Body)
	}
}
