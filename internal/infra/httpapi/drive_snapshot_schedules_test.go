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

func TestDriveSnapshotScheduleRoutes(t *testing.T) {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(store, newHandlerFakeStorage()), app.WithDriveSnapshotStore(store),
		app.WithDriveSnapshotScheduleStore(store))
	health := app.NewHealthService()
	health.Start(context.Background())
	h := httpapi.NewHandler(svc, health)

	if rec := doRequest(h, "POST", "/v1/drives", map[string]any{"name": "state", "size": "1Mi", "mount_path": "/state"}); rec.Code != http.StatusCreated {
		t.Fatalf("create drive: %d %s", rec.Code, rec.Body)
	}
	rec := doRequest(h, "POST", "/v1/drive-snapshot-schedules", map[string]any{
		"name": "daily", "drive": "state", "interval": "24h", "offset": "3h", "keep": 7, "max_age": "720h",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create schedule: %d %s", rec.Code, rec.Body)
	}
	var sc struct {
		ID        string  `json:"id"`
		DriveID   string  `json:"drive_id"`
		Interval  string  `json:"interval"`
		Offset    string  `json:"offset"`
		Keep      int     `json:"keep"`
		MaxAge    string  `json:"max_age"`
		Enabled   bool    `json:"enabled"`
		NextRunAt *string `json:"next_run_at"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sc); err != nil {
		t.Fatal(err)
	}
	if sc.DriveID == "" || sc.Interval != "24h0m0s" || sc.Offset != "3h0m0s" || sc.Keep != 7 || sc.MaxAge != "720h0m0s" ||
		!sc.Enabled || sc.NextRunAt == nil {
		t.Fatalf("schedule = %s", rec.Body)
	}
	for _, bad := range []map[string]any{
		{"name": "short", "all": true, "interval": "5m", "keep": 1},
		{"name": "nokeep", "all": true, "interval": "1h"},
		{"name": "two", "all": true, "owner": "me", "interval": "1h", "keep": 1},
		{"name": "noselector", "interval": "1h", "keep": 1},
		{"name": "baddur", "all": true, "interval": "daily", "keep": 1},
		{"name": "daily", "all": true, "interval": "1h", "keep": 1},
	} {
		if rec := doRequest(h, "POST", "/v1/drive-snapshot-schedules", bad); rec.Code < 400 || rec.Code >= 500 {
			t.Errorf("create %v: %d %s", bad, rec.Code, rec.Body)
		}
	}

	rec = doRequest(h, "GET", "/v1/drive-snapshot-schedules", nil)
	var list []json.RawMessage
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &list) != nil || len(list) != 1 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if rec := doRequest(h, "GET", "/v1/drive-snapshot-schedules/daily", nil); rec.Code != http.StatusOK {
		t.Fatalf("get by name: %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(h, "PATCH", "/v1/drive-snapshot-schedules/"+sc.ID, map[string]any{"enabled": false, "keep": 3})
	if rec.Code != http.StatusOK {
		t.Fatalf("pause: %d %s", rec.Code, rec.Body)
	}
	sc.NextRunAt = nil
	if json.Unmarshal(rec.Body.Bytes(), &sc) != nil || sc.Enabled || sc.Keep != 3 || sc.NextRunAt != nil || sc.Interval != "24h0m0s" {
		t.Fatalf("after pause: %s", rec.Body)
	}
	if rec := doRequest(h, "DELETE", "/v1/drive-snapshot-schedules/daily?snapshots=sometimes", nil); rec.Code != http.StatusUnprocessableEntity && rec.Code != http.StatusBadRequest {
		t.Fatalf("bad snapshots mode: %d %s", rec.Code, rec.Body)
	}
	if rec := doRequest(h, "DELETE", "/v1/drive-snapshot-schedules/daily?snapshots=delete", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if rec := doRequest(h, "GET", "/v1/drive-snapshot-schedules/daily", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("get deleted: %d %s", rec.Code, rec.Body)
	}
}
