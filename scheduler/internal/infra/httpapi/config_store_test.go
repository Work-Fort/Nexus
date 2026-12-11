// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/config"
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

func TestPutConfigEngineHostNetworkAndTCPHealth(t *testing.T) {
	st, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	svc, _ := service.New(service.Config{Policy: &domain.Policy{}}, service.Deps{
		Store: st,
		ValidateDBConfig: func(snap domain.DBConfigSnapshot) error {
			for k, raw := range snap.Engines {
				e, err := config.ParseEngineJSON(k, raw)
				if err != nil {
					return err
				}
				if err := e.Settings().Validate(); err != nil {
					return err
				}
			}
			return nil
		},
	})
	mux := http.NewServeMux()
	httpapi.RegisterClusterControl(mux, svc, nil, nil, nil)

	for name, body := range map[string]string{
		"rdma-http":     `{"image_name":"localhost/vllm","models_root_host":"/models","container_port":8000,"network":"host","publish":[],"devices":["/dev/infiniband"]}`,
		"rdma-flag":     `{"image_name":"localhost/vllm","models_root_host":"/models","container_port":8000,"extra_run_args":["--network=host"],"publish":[]}`,
		"tp2-empty":     `{"image_name":"localhost/rpc","models_root_host":"/models","container_port":50052,"network":"host","publish":[],"health_path":""}`,
		"tp2-tcp-check": `{"image_name":"localhost/rpc","models_root_host":"/models","container_port":50052,"network":"host","health_check":"tcp"}`,
	} {
		rw := httptest.NewRecorder()
		mux.ServeHTTP(rw, httptest.NewRequest(http.MethodPut, "/v1/config/engines/"+name, strings.NewReader(body)))
		if rw.Code != http.StatusOK {
			t.Fatalf("PUT /v1/config/engines/%s = %d: %s", name, rw.Code, rw.Body.String())
		}
	}

	// Bridged engine without publish still fails validation (422).
	rw := httptest.NewRecorder()
	mux.ServeHTTP(rw, httptest.NewRequest(http.MethodPut, "/v1/config/engines/bad-bridge", strings.NewReader(`{"image_name":"localhost/vllm","models_root_host":"/models","container_port":8000,"publish":[]}`)))
	if rw.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bridged without publish = %d, want 422: %s", rw.Code, rw.Body.String())
	}

	// Put memory + builds sections with container profile fields (image, runtime, volumes).
	memRW := httptest.NewRecorder()
	mux.ServeHTTP(memRW, httptest.NewRequest(http.MethodPut, "/v1/config/memory", strings.NewReader(`{"capacity_gib":128,"reserved_gib":16,"pools":{"builds":48}}`)))
	if memRW.Code != http.StatusOK {
		t.Fatalf("PUT /v1/config/memory = %d: %s", memRW.Code, memRW.Body.String())
	}
	buildsBody := `{"workspace_root":"/dev/shm/nexus-builds","slots":2,"serve_artifacts":true,"profiles":{"rust-build":{"repos":{"app":"https://example.com/repo.git"},"refs":["^main$"],"image":"localhost/rust-builder:1","runtime":"podman","isolation":"sandbox","allow":["192.168.241.2:8781"],"volumes":["/srv/ram:/srv/ram","{workspace}:{workspace}"],"steps":[{"name":"build","argv":["cargo","build"]}],"artifacts":["target/*"],"memory_gib":8}}}`
	buildsRW := httptest.NewRecorder()
	mux.ServeHTTP(buildsRW, httptest.NewRequest(http.MethodPut, "/v1/config/builds", strings.NewReader(buildsBody)))
	if buildsRW.Code != http.StatusOK {
		t.Fatalf("PUT /v1/config/builds = %d: %s", buildsRW.Code, buildsRW.Body.String())
	}
	getBuilds := httptest.NewRecorder()
	mux.ServeHTTP(getBuilds, httptest.NewRequest(http.MethodGet, "/v1/config/builds", nil))
	if getBuilds.Code != http.StatusOK || !strings.Contains(getBuilds.Body.String(), "rust-builder:1") ||
		!strings.Contains(getBuilds.Body.String(), `"isolation":"sandbox"`) ||
		!strings.Contains(getBuilds.Body.String(), `"192.168.241.2:8781"`) {
		t.Fatalf("GET /v1/config/builds = %d: %s", getBuilds.Code, getBuilds.Body.String())
	}
}
