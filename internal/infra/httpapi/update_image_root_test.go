// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"net/http"
	"testing"
)

// PUT /v1/vms/{id}/image sets, keeps and clears the VM's allow_root opt-in.
func TestUpdateImageAllowRoot(t *testing.T) {
	h := setupHandler()
	rec := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "box"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var vm map[string]any
	decodeJSON(t, rec, &vm)
	path := "/v1/vms/" + vm["id"].(string) + "/image"

	put := func(body map[string]any, status int, allowRoot bool, reason string) {
		t.Helper()
		rec := doRequest(h, "PUT", path, body)
		if rec.Code != status {
			t.Fatalf("%v: status %d, want %d: %s", body, rec.Code, status, rec.Body.String())
		}
		if status != http.StatusOK {
			return
		}
		var got map[string]any
		decodeJSON(t, rec, &got)
		gotAllow, _ := got["allow_root"].(bool)
		gotReason, _ := got["allow_root_reason"].(string)
		if gotAllow != allowRoot || gotReason != reason {
			t.Errorf("%v: allow_root %v, reason %v; want %v %q", body, got["allow_root"], got["allow_root_reason"], allowRoot, reason)
		}
	}
	put(map[string]any{"image": "a", "allow_root": true}, http.StatusBadRequest, false, "")
	put(map[string]any{"image": "a", "allow_root_reason": "systemd"}, http.StatusBadRequest, false, "")
	put(map[string]any{"image": "a", "allow_root": false, "allow_root_reason": "systemd"}, http.StatusBadRequest, false, "")
	put(map[string]any{"image": "a", "allow_root": true, "allow_root_reason": "systemd"}, http.StatusOK, true, "systemd")
	put(map[string]any{"image": "b"}, http.StatusOK, true, "systemd")
	put(map[string]any{"image": "c", "allow_root": false}, http.StatusOK, false, "")
}
