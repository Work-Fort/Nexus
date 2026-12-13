// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"maps"
	"net/http"
	"testing"
)

func createEnvVM(t *testing.T, h http.Handler, env map[string]string) {
	t.Helper()
	rec := doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "env-vm", "tags": []string{"agent"}, "image": "alpine:latest",
		"runtime": "io.containerd.runc.v2", "env": env,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", rec.Code, rec.Body.String())
	}
}

func envOf(t *testing.T, h http.Handler) map[string]string {
	t.Helper()
	rec := doRequest(h, "GET", "/v1/vms/env-vm", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get status = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Env map[string]string `json:"env"`
	}
	decodeJSON(t, rec, &resp)
	return resp.Env
}

func TestPatchEnvKeepsOtherKeys(t *testing.T) {
	h := setupHandler()
	createEnvVM(t, h, map[string]string{"SHARKFIN_URL": "s", "HIVE_URL": "h", "OLD": "o"})

	rec := doRequest(h, "PATCH", "/v1/vms/env-vm/env", map[string]any{
		"set":   map[string]string{"ADJUTANT_SHARKFIN_HANDLE": "nexus"},
		"unset": []string{"OLD"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("patch status = %d: %s", rec.Code, rec.Body.String())
	}
	want := map[string]string{"SHARKFIN_URL": "s", "HIVE_URL": "h", "ADJUTANT_SHARKFIN_HANDLE": "nexus"}
	if got := envOf(t, h); !maps.Equal(got, want) {
		t.Errorf("env = %v, want %v", got, want)
	}
}

func TestPatchEnvConflictIsBadRequest(t *testing.T) {
	h := setupHandler()
	createEnvVM(t, h, map[string]string{"A": "1"})

	rec := doRequest(h, "PATCH", "/v1/vms/env-vm/env", map[string]any{
		"set": map[string]string{"A": "2"}, "unset": []string{"A"},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if got := envOf(t, h); !maps.Equal(got, map[string]string{"A": "1"}) {
		t.Errorf("env changed: %v", got)
	}
}

func TestPatchEnvUnknownVMIsNotFound(t *testing.T) {
	h := setupHandler()
	rec := doRequest(h, "PATCH", "/v1/vms/missing/env", map[string]any{"set": map[string]string{"A": "1"}})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404: %s", rec.Code, rec.Body.String())
	}
}

func TestPutEnvReplaces(t *testing.T) {
	h := setupHandler()
	createEnvVM(t, h, map[string]string{"A": "1", "B": "2"})

	rec := doRequest(h, "PUT", "/v1/vms/env-vm/env", map[string]any{"env": map[string]string{"C": "3"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("put status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := envOf(t, h); !maps.Equal(got, map[string]string{"C": "3"}) {
		t.Errorf("env = %v, want only C=3", got)
	}
}
