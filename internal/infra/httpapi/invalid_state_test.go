// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"net/http"
	"testing"
)

// A request that the VM's state rules out says why.
func TestInvalidStateSaysWhy(t *testing.T) {
	h := setupHandler()
	rec := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "web", "image": "img"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	check := func(method, path string, body any, want string) {
		t.Helper()
		rec := doRequest(h, method, "/v1/vms/web/"+path, body)
		var problem struct{ Detail string }
		decodeJSON(t, rec, &problem)
		if want += ": invalid state transition"; rec.Code != http.StatusConflict || problem.Detail != want {
			t.Errorf("%s = %d %q, want 409 %q", path, rec.Code, problem.Detail, want)
		}
	}
	exec := map[string]any{"cmd": []string{"true"}}

	check("POST", "exec", exec, "vm must be running to run a command, but it is created")
	check("POST", "heartbeat", nil, "vm must be running to record activity, but it is created")
	check("POST", "stop", nil, "vm must be running to be stopped, but it is created")

	if rec := doRequest(h, "POST", "/v1/vms/web/start", nil); rec.Code >= 300 {
		t.Fatalf("start = %d %s", rec.Code, rec.Body)
	}
	check("POST", "start", nil, "vm is already running")
	check("PUT", "image", map[string]any{"image": "new"}, "vm must be stopped to update image")
	check("PUT", "resources", map[string]any{"cores": 2}, "vm must be stopped to update resources")
}
