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

func TestDriveSnapshotRoutes(t *testing.T) {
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

	if rec := doRequest(h, "POST", "/v1/drives", map[string]any{"name": "state", "size": "1Mi", "mount_path": "/state"}); rec.Code != http.StatusCreated {
		t.Fatalf("create drive: %d %s", rec.Code, rec.Body)
	}
	rec := doRequest(h, "POST", "/v1/drive-snapshots", map[string]any{"drive": "state", "name": "first", "expires_in": "72h"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create snapshot: %d %s", rec.Code, rec.Body)
	}
	var snap struct {
		ID        string  `json:"id"`
		Name      string  `json:"name"`
		Kind      string  `json:"kind"`
		ExpiresAt *string `json:"expires_at"`
		DeletedAt *string `json:"deleted_at"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Name != "first" || snap.Kind != "manual" || snap.ExpiresAt == nil {
		t.Fatalf("snapshot = %s", rec.Body)
	}
	if rec := doRequest(h, "POST", "/v1/drive-snapshots", map[string]any{"drive": "state", "expires_in": "soon"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad expires_in: %d %s", rec.Code, rec.Body)
	}

	rec = doRequest(h, "GET", "/v1/drive-snapshots?drive=state", nil)
	var list []json.RawMessage
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &list) != nil || len(list) != 1 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if rec := doRequest(h, "GET", "/v1/drive-snapshots/"+snap.ID, nil); rec.Code != http.StatusOK {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	if rec := doRequest(h, "PATCH", "/v1/drive-snapshots/"+snap.ID, map[string]any{"expires_at": "never"}); rec.Code != http.StatusOK {
		t.Fatalf("expire never: %d %s", rec.Code, rec.Body)
	} else if snap.ExpiresAt = nil; json.Unmarshal(rec.Body.Bytes(), &snap) != nil || snap.ExpiresAt != nil {
		t.Fatalf("expiry not cleared: %s", rec.Body)
	}
	if rec := doRequest(h, "PATCH", "/v1/drive-snapshots/"+snap.ID, map[string]any{"expires_at": "2027-01-01T00:00:00Z"}); rec.Code != http.StatusOK {
		t.Fatalf("expire at: %d %s", rec.Code, rec.Body)
	}
	if rec := doRequest(h, "POST", "/v1/drive-snapshots/"+snap.ID+"/restore", map[string]any{"name": "state-copy"}); rec.Code != http.StatusCreated {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(h, "POST", "/v1/drive-snapshots/"+snap.ID+"/rollback", nil)
	var rb struct {
		Drive struct {
			Name string `json:"name"`
		} `json:"drive"`
		Pre struct {
			Kind      string  `json:"kind"`
			ExpiresAt *string `json:"expires_at"`
		} `json:"pre_rollback_snapshot"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &rb) != nil ||
		rb.Drive.Name != "state" || rb.Pre.Kind != "pre-rollback" || rb.Pre.ExpiresAt == nil {
		t.Fatalf("rollback: %d %s", rec.Code, rec.Body)
	}
	if rec := doRequest(h, "DELETE", "/v1/drives/state", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete drive: %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(h, "GET", "/v1/drive-snapshots?drive=state", nil)
	if json.Unmarshal(rec.Body.Bytes(), &list) != nil || len(list) != 3 {
		t.Fatalf("after drive deletion: %d %s", rec.Code, rec.Body)
	}
	if rec := doRequest(h, "DELETE", "/v1/drive-snapshots/"+snap.ID, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete snapshot: %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(h, "GET", "/v1/drive-snapshots?drive=state&deleted=true", nil)
	if json.Unmarshal(rec.Body.Bytes(), &list) != nil || len(list) != 1 {
		t.Fatalf("deleted list: %d %s", rec.Code, rec.Body)
	}
	if rec := doRequest(h, "GET", "/v1/drive-snapshots/nope", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("missing: %d %s", rec.Code, rec.Body)
	}
}
