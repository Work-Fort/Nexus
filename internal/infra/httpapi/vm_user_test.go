// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"net/http"
	"testing"
)

func TestCreateVMUserAndRoot(t *testing.T) {
	h := setupHandler()
	rec := doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "user", "user": "1000:1000", "additional_gids": []int{44, 105},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create with a user: status %d: %s", rec.Code, rec.Body.String())
	}
	rec = doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "root", "allow_root": true, "allow_root_reason": "runs systemd",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create with allow_root: status %d: %s", rec.Code, rec.Body.String())
	}
	var vm map[string]any
	rec = doRequest(h, "GET", "/v1/vms/user", nil)
	decodeJSON(t, rec, &vm)
	if gids, _ := vm["additional_gids"].([]any); vm["user"] != "1000:1000" || len(gids) != 2 || gids[0] != float64(44) {
		t.Errorf("GET user VM: user %v, additional_gids %v", vm["user"], vm["additional_gids"])
	}
	vm = nil
	rec = doRequest(h, "GET", "/v1/vms/root", nil)
	decodeJSON(t, rec, &vm)
	if vm["allow_root"] != true || vm["allow_root_reason"] != "runs systemd" {
		t.Errorf("GET root VM: allow_root %v, reason %v", vm["allow_root"], vm["allow_root_reason"])
	}

	for name, body := range map[string]map[string]any{
		"bare uid":            {"name": "bad1", "user": "1000"},
		"named user":          {"name": "bad2", "user": "app:app"},
		"root without reason": {"name": "bad3", "allow_root": true},
		"blank reason":        {"name": "bad4", "allow_root": true, "allow_root_reason": "  "},
		"reason without root": {"name": "bad5", "allow_root_reason": "x"},
	} {
		if rec := doRequest(h, "POST", "/v1/vms", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400: %s", name, rec.Code, rec.Body.String())
		}
	}

	if rec := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "rootimg", "image": rootImage}); rec.Code != http.StatusForbidden {
		t.Errorf("root image without opt-in: status %d, want 403: %s", rec.Code, rec.Body.String())
	}
	if rec := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "rootimg", "image": rootImage, "user": "1000:1000"}); rec.Code != http.StatusCreated {
		t.Errorf("root image with a user: status %d, want 201: %s", rec.Code, rec.Body.String())
	}
}
