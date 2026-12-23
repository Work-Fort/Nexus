// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
)

// A create request written with Proto's wire helpers, and one with
// json_name keys and numbers as strings, create the same VM as today's
// hand-written body.
func TestCreateVMWireForms(t *testing.T) {
	wireBody, err := wire.Marshal(&nexusv1.CreateVmRequest{Name: "w1", MemoryMib: 768, Labels: map[string]string{"team": "a"}, StopGraceSec: 30})
	if err != nil {
		t.Fatal(err)
	}
	for i, body := range []string{
		`{"name":"w0","memory_mib":768,"labels":{"team":"a"},"stop_grace_sec":30,"allow_root":false,"cores":0}`,
		string(wireBody),
		`{"name":"w2","memoryMib":"768","labels":{"team":"a"},"stopGraceSec":"30"}`,
	} {
		h := setupHandler()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/vms", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("form %d %s: %d %s", i, body, rec.Code, rec.Body.String())
		}
		var vm nexusv1.Vm
		if err := wire.Unmarshal(rec.Body.Bytes(), &vm); err != nil {
			t.Fatal(err)
		}
		if vm.GetMemoryMib() != 768 || vm.GetStopGraceSec() != 30 || vm.GetLabels()["team"] != "a" {
			t.Errorf("form %d: %+v", i, &vm)
		}
	}
}
