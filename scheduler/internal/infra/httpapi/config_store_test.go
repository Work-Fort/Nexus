// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

func TestConfigStoreHTTPRoutes(t *testing.T) {
	st, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	svc, _ := service.New(service.Config{Policy: &domain.Policy{}}, service.Deps{
		Store: st,
		ValidateDBConfig: func(snap domain.DBConfigSnapshot) error {
			if _, bad := snap.Tools["@bad"]; bad {
				return errors.New("tool rejected")
			}
			return nil
		},
	})
	mux := http.NewServeMux()
	httpapi.RegisterClusterControl(mux, svc, nil, nil, nil)

	// PUT & GET tool
	rw := httptest.NewRecorder()
	mux.ServeHTTP(rw, httptest.NewRequest(http.MethodPut, "/v1/config/tools/bench", strings.NewReader(`{"argv":["/bin/echo"]}`)))
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), `"restart_required":true`) {
		t.Fatalf("put tool = %d: %s", rw.Code, rw.Body.String())
	}

	rw = httptest.NewRecorder()
	mux.ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/v1/config/tools", nil))
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), "bench") {
		t.Fatalf("list tools = %d: %s", rw.Code, rw.Body.String())
	}

	// PUT invalid JSON returns 422
	rw = httptest.NewRecorder()
	mux.ServeHTTP(rw, httptest.NewRequest(http.MethodPut, "/v1/config/tools/badjson", strings.NewReader(`{`)))
	if rw.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad json status = %d: %s", rw.Code, rw.Body.String())
	}

	// PUT & GET gpu-clocks and baseline
	rw = httptest.NewRecorder()
	mux.ServeHTTP(rw, httptest.NewRequest(http.MethodPut, "/v1/config/gpu-clocks", strings.NewReader(`{"driver":"none"}`)))
	if rw.Code != http.StatusOK {
		t.Fatalf("put gpu-clocks = %d: %s", rw.Code, rw.Body.String())
	}
	rw = httptest.NewRecorder()
	mux.ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/v1/config/gpu-clocks", nil))
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), `"driver":"none"`) {
		t.Fatalf("get gpu-clocks = %d: %s", rw.Code, rw.Body.String())
	}

	// Import without overwrite rejects existing tool
	rw = httptest.NewRecorder()
	mux.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/v1/config/import", strings.NewReader(`{"tools":{"bench":{"argv":["/bin/false"]}}}`)))
	if rw.Code != http.StatusUnprocessableEntity {
		t.Fatalf("import dup status = %d: %s", rw.Code, rw.Body.String())
	}

	// Import with overwrite replaces cleanly
	rw = httptest.NewRecorder()
	mux.ServeHTTP(rw, httptest.NewRequest(http.MethodPost, "/v1/config/import", strings.NewReader(`{"tools":{"newt":{"argv":["/bin/true"]}},"overwrite":true}`)))
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), "newt") {
		t.Fatalf("import overwrite = %d: %s", rw.Code, rw.Body.String())
	}

	// Delete missing tool returns 404
	rw = httptest.NewRecorder()
	mux.ServeHTTP(rw, httptest.NewRequest(http.MethodDelete, "/v1/config/tools/missing", nil))
	if rw.Code != http.StatusNotFound {
		t.Fatalf("delete missing = %d: %s", rw.Code, rw.Body.String())
	}
}
