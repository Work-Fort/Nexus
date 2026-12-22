// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"net/http"
	"testing"
)

func TestCreateVMMemoryMiB(t *testing.T) {
	tests := []struct {
		name   string
		body   map[string]any
		status int
		mib    float64
		gib    float64
	}{
		{name: "mib", body: map[string]any{"memory_mib": 768}, status: http.StatusCreated, mib: 768, gib: 1},
		{name: "gib", body: map[string]any{"memory_gib": 2}, status: http.StatusCreated, mib: 2048, gib: 2},
		{name: "both agree", body: map[string]any{"memory_mib": 2048, "memory_gib": 2}, status: http.StatusCreated, mib: 2048, gib: 2},
		{name: "both disagree", body: map[string]any{"memory_mib": 768, "memory_gib": 1}, status: http.StatusBadRequest},
		{name: "negative mib", body: map[string]any{"memory_mib": -1}, status: http.StatusBadRequest},
		{name: "kata below minimum", body: map[string]any{"memory_mib": 128, "runtime": "io.containerd.kata.v2"}, status: http.StatusBadRequest},
		{name: "none", body: map[string]any{}, status: http.StatusCreated},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := setupHandler()
			tc.body["name"] = "lead"
			rec := doRequest(h, "POST", "/v1/vms", tc.body)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
			if tc.status != http.StatusCreated {
				return
			}
			var resp map[string]any
			decodeJSON(t, rec, &resp)
			if tc.mib == 0 {
				if _, ok := resp["memory_mib"]; ok {
					t.Errorf("memory_mib = %v, want absent", resp["memory_mib"])
				}
				return
			}
			if resp["memory_mib"] != tc.mib || resp["memory_gib"] != tc.gib {
				t.Errorf("memory_mib = %v, memory_gib = %v; want %v, %v", resp["memory_mib"], resp["memory_gib"], tc.mib, tc.gib)
			}
		})
	}
}

func TestUpdateResourcesMemoryMiB(t *testing.T) {
	h := setupHandler()
	rec := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "lead", "memory_gib": 2})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var vm map[string]any
	decodeJSON(t, rec, &vm)
	path := "/v1/vms/" + vm["id"].(string) + "/resources"

	rec = doRequest(h, "PUT", path, map[string]any{"memory_mib": 768})
	if rec.Code != http.StatusOK {
		t.Fatalf("update memory_mib: %d %s", rec.Code, rec.Body.String())
	}
	decodeJSON(t, rec, &vm)
	if vm["memory_mib"] != 768.0 || vm["memory_gib"] != 1.0 {
		t.Errorf("after memory_mib 768: memory_mib = %v, memory_gib = %v", vm["memory_mib"], vm["memory_gib"])
	}

	rec = doRequest(h, "PUT", path, map[string]any{"memory_gib": 3})
	if rec.Code != http.StatusOK {
		t.Fatalf("update memory_gib: %d %s", rec.Code, rec.Body.String())
	}
	decodeJSON(t, rec, &vm)
	if vm["memory_mib"] != 3072.0 || vm["memory_gib"] != 3.0 {
		t.Errorf("after memory_gib 3: memory_mib = %v, memory_gib = %v", vm["memory_mib"], vm["memory_gib"])
	}

	rec = doRequest(h, "PUT", path, map[string]any{"memory_mib": 1000, "memory_gib": 1})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("disagreeing fields: %d %s", rec.Code, rec.Body.String())
	}
}
