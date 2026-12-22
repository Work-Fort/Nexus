// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"fmt"
	"net/http"
	"testing"
)

func TestCreateVMLabels(t *testing.T) {
	h := setupHandler()
	rec := doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "labelled", "labels": map[string]string{"example.org/item": "wi_x"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: status %d: %s", rec.Code, rec.Body.String())
	}
	for _, path := range []string{"/v1/vms/labelled", "/v1/vms"} {
		rec := doRequest(h, "GET", path, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", path, rec.Code)
		}
		var vm map[string]any
		if path == "/v1/vms" {
			var list []map[string]any
			decodeJSON(t, rec, &list)
			for _, v := range list {
				if v["name"] == "labelled" {
					vm = v
				}
			}
		} else {
			decodeJSON(t, rec, &vm)
		}
		labels, _ := vm["labels"].(map[string]any)
		if labels["example.org/item"] != "wi_x" {
			t.Errorf("GET %s: labels = %v", path, vm["labels"])
		}
	}

	tooMany := map[string]string{}
	for i := 0; i < 33; i++ {
		tooMany[fmt.Sprintf("k%d", i)] = "v"
	}
	for name, labels := range map[string]map[string]string{
		"bad key":  {"bad key": "v"},
		"too many": tooMany,
	} {
		rec := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "bad-" + fmt.Sprint(len(labels)), "labels": labels})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400: %s", name, rec.Code, rec.Body.String())
		}
	}
}
