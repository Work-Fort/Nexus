// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// GET /v1/node/status has storage_warnings only when there are any.
func TestNodeStatusStorageWarnings(t *testing.T) {
	for name, warnings := range map[string][]string{"none": nil, "one": {"drives share a filesystem"}} {
		t.Run(name, func(t *testing.T) {
			store, err := sqlite.Open("")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			svc, _ := service.New(service.Config{MachineName: "node-a", Policy: testkit.Policy(1)},
				service.Deps{Store: store, Log: slog.New(slog.DiscardHandler), StorageWarnings: warnings})
			mux := http.NewServeMux()
			httpapi.RegisterClusterControl(mux, svc, nil, nil, nil)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/node/status", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
			var body map[string]json.RawMessage
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			raw, present := body["storage_warnings"]
			if present != (len(warnings) > 0) {
				t.Fatalf("storage_warnings present=%v: %s", present, rec.Body)
			}
			var got []string
			if present {
				if err := json.Unmarshal(raw, &got); err != nil {
					t.Fatal(err)
				}
			}
			if !slices.Equal(got, warnings) {
				t.Fatalf("storage_warnings = %q, want %q", got, warnings)
			}
		})
	}
}
