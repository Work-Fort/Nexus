// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestDriveTierAndPinHotEndpoints(t *testing.T) {
	ctx := context.Background()
	h, svc, _ := setupHandlerWithStorage(t)
	if _, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "data", Size: "10Mi", MountPath: "/data"}); err != nil {
		t.Fatalf("CreateDrive: %v", err)
	}

	type drive struct {
		Tier   string `json:"tier"`
		PinHot *bool  `json:"pin_hot"`
	}
	check := func(method, path string, body any, pinned bool) {
		t.Helper()
		rec := doRequest(h, method, path, body)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s: status %d: %s", method, path, rec.Code, rec.Body.String())
		}
		var got drive
		decodeJSON(t, rec, &got)
		if got.Tier != "hot" || got.PinHot == nil || *got.PinHot != pinned {
			t.Errorf("%s %s: got %+v, want tier hot, pin_hot %v", method, path, got, pinned)
		}
	}

	check("GET", "/v1/drives/data", nil, false)
	check("PUT", "/v1/drives/data/pin-hot", map[string]any{"pin_hot": true}, true)
	check("GET", "/v1/drives/data", nil, true)
	check("PUT", "/v1/drives/data/pin-hot", map[string]any{"pin_hot": false}, false)

	rec := doRequest(h, "PUT", "/v1/drives/missing/pin-hot", map[string]any{"pin_hot": true})
	if rec.Code != http.StatusNotFound {
		t.Errorf("pin missing drive: status %d, want 404: %s", rec.Code, rec.Body.String())
	}
}

func TestStageDriveHotEndpoint(t *testing.T) {
	ctx := context.Background()
	h, svc, _ := setupHandlerWithStorage(t)
	if _, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "data", Size: "10Mi", MountPath: "/data"}); err != nil {
		t.Fatalf("CreateDrive: %v", err)
	}
	rec := doRequest(h, "POST", "/v1/drives/data/stage-hot", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"tier":"hot"`) {
		t.Fatalf("stage-hot: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doRequest(h, "POST", "/v1/drives/missing/stage-hot", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("stage-hot missing: %d", rec.Code)
	}
}
