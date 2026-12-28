// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/authz"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

type profileAPI struct {
	t   *testing.T
	mux *http.ServeMux
	svc *service.Service
}

// newProfileAPI serves the config routes; the caller is the identity in header As (a
// build:profile holder "builder" or node:admin holder "admin"), or the daemon itself.
func newProfileAPI(t *testing.T, boot *config.BuildsConfig) *profileAPI {
	t.Helper()
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["builder"], "capabilities": ["build:profile"]},
		{"principals": ["admin"], "capabilities": ["node:admin"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc, _ := service.New(service.Config{Policy: &domain.Policy{Builds: &domain.BuildSettings{Slots: 1, Profiles: map[string]*domain.BuildProfile{}}}},
		service.Deps{Store: st, AuthPolicy: authz.Provider(func() *auth.PolicyEngine { return pe })})
	svc.SetBuildsBootstrap(boot)
	mux := http.NewServeMux()
	httpapi.RegisterClusterControl(mux, svc, nil, nil, nil)
	return &profileAPI{t: t, mux: mux, svc: svc}
}

func (a *profileAPI) do(as, method, path, body string) (int, string) {
	a.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if as != "" {
		req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{Subject: as, AuthMethod: "apikey"}))
	}
	rw := httptest.NewRecorder()
	a.mux.ServeHTTP(rw, req)
	return rw.Code, rw.Body.String()
}

const baseProfile = `"steps":[{"name":"build","argv":["make"]}],"artifacts":["out/*"],"memory_gib":4`

func TestBuildProfileSwapImageOfStrongProfileRefused(t *testing.T) {
	a := newProfileAPI(t, nil)
	for name, extra := range map[string]string{"withsecret": `"secrets":{"TOKEN":"ref"}`, "withgpu": `"gpus":1`} {
		if code, body := a.do("", http.MethodPut, "/v1/config/builds/profiles/"+name, `{"image":"img:1",`+extra+`,`+baseProfile+`}`); code != http.StatusOK {
			t.Fatalf("node:admin PUT %s = %d: %s", name, code, body)
		}
		if code, body := a.do("builder", http.MethodPut, "/v1/config/builds/profiles/"+name, `{"image":"img:2",`+baseProfile+`}`); code != http.StatusForbidden {
			t.Fatalf("build:profile swap image of %s = %d, want 403: %s", name, code, body)
		}
		if code, body := a.do("builder", http.MethodDelete, "/v1/config/builds/profiles/"+name, ""); code != http.StatusForbidden {
			t.Fatalf("build:profile delete %s = %d, want 403: %s", name, code, body)
		}
		if code, body := a.do("admin", http.MethodPut, "/v1/config/builds/profiles/"+name, `{"image":"img:2",`+extra+`,`+baseProfile+`}`); code != http.StatusOK {
			t.Fatalf("node:admin swap image of %s = %d: %s", name, code, body)
		}
	}
	for _, bad := range []string{`"secrets":{"A":"b"},`, `"gpus":1,`, `"devices":["gpu"],`, `"wrapper":["sudo"],`} {
		if code, body := a.do("builder", http.MethodPut, "/v1/config/builds/profiles/fresh", `{"image":"img:1",`+bad+baseProfile+`}`); code != http.StatusForbidden {
			t.Fatalf("build:profile PUT with %s = %d, want 403: %s", bad, code, body)
		}
	}
	if code, body := a.do("builder", http.MethodPut, "/v1/config/builds/profiles/fresh", `{`+baseProfile+`}`); code != http.StatusForbidden {
		t.Fatalf("build:profile PUT without image = %d, want 403: %s", code, body)
	}
}

func TestBuildProfileAllowlistedMountOnlyForListedProfiles(t *testing.T) {
	dir := t.TempDir()
	a := newProfileAPI(t, &config.BuildsConfig{AllowedVolumes: []config.AllowedVolumeConfig{{HostPath: dir, Profiles: []string{"listed"}}}})
	vol := `"volumes":["` + dir + `:/data:ro"],`
	if code, body := a.do("builder", http.MethodPut, "/v1/config/builds/profiles/listed", `{"image":"img:1",`+vol+baseProfile+`}`); code != http.StatusOK {
		t.Fatalf("listed profile = %d: %s", code, body)
	}
	if code, body := a.do("builder", http.MethodPut, "/v1/config/builds/profiles/unlisted", `{"image":"img:1",`+vol+baseProfile+`}`); code != http.StatusForbidden {
		t.Fatalf("unlisted profile = %d, want 403: %s", code, body)
	}
	rw := `"volumes":["` + dir + `:/data:rw"],`
	if code, body := a.do("builder", http.MethodPut, "/v1/config/builds/profiles/listed", `{"image":"img:1",`+rw+baseProfile+`}`); code != http.StatusForbidden {
		t.Fatalf("read-write mount of a read-only entry = %d, want 403: %s", code, body)
	}
}

func TestBuildProfileSymlinkToRefusedFolderRefusedAtSave(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink("/etc", filepath.Join(dir, "evil")); err != nil {
		t.Fatal(err)
	}
	a := newProfileAPI(t, &config.BuildsConfig{AllowedVolumes: []config.AllowedVolumeConfig{{HostPath: dir, AllowSubpaths: true, Profiles: []string{"app"}}}})
	vol := `"volumes":["` + filepath.Join(dir, "evil") + `:/data:ro"],`
	if code, body := a.do("builder", http.MethodPut, "/v1/config/builds/profiles/app", `{"image":"img:1",`+vol+baseProfile+`}`); code != http.StatusForbidden || !strings.Contains(body, "/etc") {
		t.Fatalf("symlink to /etc = %d, want 403 naming /etc: %s", code, body)
	}
}

func TestBuildProfileBelowNodeDefaultRefused(t *testing.T) {
	a := newProfileAPI(t, &config.BuildsConfig{DefaultIsolation: "sandbox", DefaultRuntime: "kata"})
	for _, body := range []string{
		`{"image":"img:1","isolation":"none","runtime":"kata",` + baseProfile + `}`,
		`{"image":"img:1","isolation":"sandbox","runtime":"containerd",` + baseProfile + `}`,
		`{"image":"img:1","runtime":"kata",` + baseProfile + `}`,
	} {
		if code, out := a.do("builder", http.MethodPut, "/v1/config/builds/profiles/app", body); code != http.StatusForbidden {
			t.Fatalf("PUT %s = %d, want 403: %s", body, code, out)
		}
	}
	if code, out := a.do("builder", http.MethodPut, "/v1/config/builds/profiles/app", `{"image":"img:1","isolation":"sandbox","runtime":"kata",`+baseProfile+`}`); code != http.StatusOK {
		t.Fatalf("at the node default = %d: %s", code, out)
	}
}

func TestBuildProfileHotReload(t *testing.T) {
	a := newProfileAPI(t, nil)
	if code, body := a.do("builder", http.MethodPut, "/v1/config/builds/profiles/app", `{"image":"img:1",`+baseProfile+`}`); code != http.StatusOK || !strings.Contains(body, `"restart_required":false`) {
		t.Fatalf("PUT = %d: %s", code, body)
	}
	p := a.svc.Policy().Builds.Profiles["app"]
	if p == nil || p.Image != "img:1" {
		t.Fatalf("live policy profile = %+v, want image img:1 without a restart", p)
	}
	if a.svc.Policy().Builds.Slots != 1 {
		t.Fatal("hot reload changed builds settings other than profiles")
	}
	if code, body := a.do("builder", http.MethodGet, "/v1/config/builds/profiles/app", ""); code != http.StatusOK || !strings.Contains(body, "img:1") {
		t.Fatalf("GET = %d: %s", code, body)
	}
	if code, body := a.do("builder", http.MethodGet, "/v1/config/builds/profiles", ""); code != http.StatusOK || !strings.Contains(body, `"app"`) {
		t.Fatalf("list = %d: %s", code, body)
	}
	if code, body := a.do("builder", http.MethodDelete, "/v1/config/builds/profiles/app", ""); code != http.StatusOK {
		t.Fatalf("DELETE = %d: %s", code, body)
	}
	if _, ok := a.svc.Policy().Builds.Profiles["app"]; ok {
		t.Fatal("deleted profile still live")
	}
	if code, _ := a.do("builder", http.MethodGet, "/v1/config/builds/profiles/app", ""); code != http.StatusNotFound {
		t.Fatalf("GET deleted = %d, want 404", code)
	}
}
