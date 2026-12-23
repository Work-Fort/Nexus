// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

func TestDriveSnapshotSpaceRoute(t *testing.T) {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(store, newHandlerFakeStorage()), app.WithDriveSnapshotStore(store))
	health := app.NewHealthService()
	health.Start(context.Background())
	h := httpapi.NewHandler(svc, health)

	type driveBody struct {
		SnapshotCount      int    `json:"snapshot_count"`
		SnapshotSpaceBytes uint64 `json:"snapshot_space_bytes"`
		SnapshotSpaceFull  bool   `json:"snapshot_space_full"`
	}
	decode := func(b []byte) driveBody {
		t.Helper()
		var d driveBody
		if err := json.Unmarshal(b, &d); err != nil {
			t.Fatal(err)
		}
		return d
	}

	rec := doRequest(h, "POST", "/v1/drives", map[string]any{"name": "state", "size": "1Mi", "mount_path": "/state"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create drive: %d %s", rec.Code, rec.Body)
	}
	// By default the snapshot space is the drive's size.
	if d := decode(rec.Body.Bytes()); d.SnapshotCount != 0 || d.SnapshotSpaceBytes != 1<<20 || d.SnapshotSpaceFull {
		t.Fatalf("new drive = %s", rec.Body)
	}
	if rec := doRequest(h, "POST", "/v1/drive-snapshots", map[string]any{"drive": "state"}); rec.Code != http.StatusCreated {
		t.Fatalf("create snapshot: %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(h, "PUT", "/v1/drives/state/snapshot-space", map[string]any{"bytes": 3 << 20})
	if rec.Code != http.StatusOK {
		t.Fatalf("set snapshot space: %d %s", rec.Code, rec.Body)
	}
	if d := decode(rec.Body.Bytes()); d.SnapshotCount != 1 || d.SnapshotSpaceBytes != 3<<20 {
		t.Fatalf("after set = %s", rec.Body)
	}
	rec = doRequest(h, "GET", "/v1/drives/state", nil)
	if d := decode(rec.Body.Bytes()); rec.Code != http.StatusOK || d.SnapshotCount != 1 || d.SnapshotSpaceBytes != 3<<20 {
		t.Fatalf("get = %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(h, "GET", "/v1/drives", nil)
	var list []driveBody
	if json.Unmarshal(rec.Body.Bytes(), &list) != nil || len(list) != 1 || list[0].SnapshotCount != 1 {
		t.Fatalf("list = %d %s", rec.Code, rec.Body)
	}
	if rec := doRequest(h, "PUT", "/v1/drives/nope/snapshot-space", map[string]any{"bytes": 1}); rec.Code != http.StatusNotFound {
		t.Fatalf("missing drive: %d %s", rec.Code, rec.Body)
	}
}
