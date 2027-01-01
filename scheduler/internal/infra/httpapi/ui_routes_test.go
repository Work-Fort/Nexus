package httpapi_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
)

func get(t *testing.T, srv *httptest.Server, path string) (*http.Response, string) {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestUIRoutesServeTheEmbeddedPage(t *testing.T) {
	mux := http.NewServeMux()
	httpapi.RegisterUI(mux, fstest.MapFS{
		"index.html":       {Data: []byte("<html><head></head>page</html>")},
		"assets/app-1a.js": {Data: []byte("console.log(1)")},
	}, "abc123def456")
	srv := httptest.NewServer(mux)
	defer srv.Close()

	if resp, body := get(t, srv, "/ui/health"); resp.StatusCode != 200 || !strings.Contains(body, `"status":"ok"`) || !strings.Contains(body, `"display":"menu"`) {
		t.Errorf("health: %d %s", resp.StatusCode, body)
	}
	if resp, _ := get(t, srv, "/"); resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/ui/" {
		t.Errorf("/ must lead to the page: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, body := get(t, srv, "/ui/"); resp.StatusCode != 200 || !strings.Contains(body, "page</html>") || resp.Header.Get("Cache-Control") != "no-cache" {
		t.Errorf("page: %d %q %q", resp.StatusCode, body, resp.Header.Get("Cache-Control"))
	}
	if resp, body := get(t, srv, "/ui/assets/app-1a.js"); resp.StatusCode != 200 || body != "console.log(1)" || !strings.Contains(resp.Header.Get("Cache-Control"), "immutable") {
		t.Errorf("asset: %d %q %q", resp.StatusCode, body, resp.Header.Get("Cache-Control"))
	}
	if resp, _ := get(t, srv, "/ui/assets/missing.js"); resp.StatusCode != 404 {
		t.Errorf("a missing asset: %d", resp.StatusCode)
	}
	if resp, _ := get(t, srv, "/ui/../v1/queue"); resp.StatusCode == 200 {
		t.Error("a path outside the page's files was served")
	}
}

func TestUIRoutesWithoutABuiltPage(t *testing.T) {
	mux := http.NewServeMux()
	httpapi.RegisterUI(mux, fstest.MapFS{".gitkeep": {}}, "")
	srv := httptest.NewServer(mux)
	defer srv.Close()
	if resp, body := get(t, srv, "/ui/health"); resp.StatusCode != 503 || !strings.Contains(body, `"status":"unavailable"`) {
		t.Errorf("health: %d %s", resp.StatusCode, body)
	}
	if resp, body := get(t, srv, "/ui/"); resp.StatusCode != 503 || !strings.Contains(body, "mise run build") {
		t.Errorf("page: %d %s", resp.StatusCode, body)
	}
}

// The page knows its build, a reload always gets the new one, and the id follows the files.
func TestUIBuildID(t *testing.T) {
	one := fstest.MapFS{"index.html": {Data: []byte("<html><head></head></html>")}, "assets/app-1a.js": {Data: []byte("console.log(1)")}}
	two := fstest.MapFS{"index.html": {Data: []byte("<html><head></head></html>")}, "assets/app-2b.js": {Data: []byte("console.log(2)")}}
	a, b := httpapi.UIBuild(one), httpapi.UIBuild(two)
	if !httpapi.ValidUIBuild(a) || len(a) != 12 || a == b || a != httpapi.UIBuild(one) {
		t.Errorf("build ids %q and %q", a, b)
	}
	if got := httpapi.UIBuild(fstest.MapFS{".gitkeep": {}}); got != "" {
		t.Errorf("a binary without the page has build %q", got)
	}
	mux := http.NewServeMux()
	httpapi.RegisterUI(mux, one, a)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	for _, path := range []string{"/ui/", "/ui/index.html"} {
		resp, body := get(t, srv, path)
		if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-cache" || !strings.Contains(body, `<meta name="nexus-ui-build" content="`+a+`" />`) {
			t.Errorf("%s: %d %q %s", path, resp.StatusCode, resp.Header.Get("Cache-Control"), body)
		}
	}
	if resp, _ := get(t, srv, "/ui/assets/app-1a.js"); resp.Header.Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Errorf("a hashed asset: %q", resp.Header.Get("Cache-Control"))
	}
}

func TestUIAssetsAreGzippedForClientsThatAcceptIt(t *testing.T) {
	big := strings.Repeat("console.log('page');\n", 500)
	mux := http.NewServeMux()
	httpapi.RegisterUI(mux, fstest.MapFS{
		"index.html":        {Data: []byte("<html><head></head>page</html>")},
		"assets/app-1a.js":  {Data: []byte(big)},
		"assets/font.woff2": {Data: []byte(big)},
	}, "abc123def456")
	srv := httptest.NewServer(mux)
	defer srv.Close()
	fetch := func(path, accept string) (*http.Response, int) {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Header.Set("Accept-Encoding", accept)
		tr := &http.Transport{DisableCompression: true}
		resp, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp, len(b)
	}
	resp, n := fetch("/ui/assets/app-1a.js", "gzip, br")
	if resp.Header.Get("Content-Encoding") != "gzip" || n >= len(big)/5 || !strings.Contains(resp.Header.Get("Content-Type"), "javascript") || !strings.Contains(resp.Header.Get("Cache-Control"), "immutable") {
		t.Errorf("gzip asset: %q %d bytes %q %q", resp.Header.Get("Content-Encoding"), n, resp.Header.Get("Content-Type"), resp.Header.Get("Cache-Control"))
	}
	if resp, n := fetch("/ui/assets/app-1a.js", "identity"); resp.Header.Get("Content-Encoding") != "" || n != len(big) {
		t.Errorf("plain asset: %q %d", resp.Header.Get("Content-Encoding"), n)
	}
	if resp, n := fetch("/ui/assets/app-1a.js", "gzip;q=0"); resp.Header.Get("Content-Encoding") != "" || n != len(big) {
		t.Errorf("gzip refused: %q %d", resp.Header.Get("Content-Encoding"), n)
	}
	if resp, _ := fetch("/ui/assets/font.woff2", "gzip"); resp.Header.Get("Content-Encoding") != "" {
		t.Errorf("a font is not recompressed: %q", resp.Header.Get("Content-Encoding"))
	}
}

func TestAPIJSONIsGzippedWhenLarge(t *testing.T) {
	big := `{"jobs":"` + strings.Repeat("x", 5000) + `"}`
	small := `{"ok":true}`
	mux := http.NewServeMux()
	for path, body := range map[string]string{"/v1/big": big, "/v1/small": small, "/v1/changes": big, "/other": big} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		})
	}
	srv := httptest.NewServer(httpapi.WithMiddleware(mux, slog.New(slog.NewTextHandler(io.Discard, nil))))
	defer srv.Close()
	get := func(path string) (*http.Response, []byte) {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Header.Set("Accept-Encoding", "gzip")
		resp, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}
	resp, raw := get("/v1/big")
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil || resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("a large answer is gzipped: %v %q", err, resp.Header.Get("Content-Encoding"))
	}
	if plain, _ := io.ReadAll(zr); string(plain) != big {
		t.Error("the gzipped body differs")
	}
	for _, p := range []string{"/v1/small", "/v1/changes", "/other"} {
		if resp, raw := get(p); resp.Header.Get("Content-Encoding") != "" || len(raw) == 0 {
			t.Errorf("%s must be sent as it is: %q", p, resp.Header.Get("Content-Encoding"))
		}
	}
}

func TestUIHealthVersionAndHash(t *testing.T) {
	fsys := fstest.MapFS{
		"index.html":     {Data: []byte("<html><head></head>page</html>")},
		"remoteEntry.js": {Data: []byte("export const x = 1;")},
		"assets/app.js":  {Data: []byte("console.log('hi')")},
	}
	wantHash := httpapi.UIHash(fsys)
	if len(wantHash) != 16 {
		t.Fatalf("UIHash len = %d (%q), want 16", len(wantHash), wantHash)
	}

	mux := http.NewServeMux()
	httpapi.RegisterUIWithVersion(mux, fsys, httpapi.UIBuild(fsys), "v0.30.6")
	srv := httptest.NewServer(mux)
	defer srv.Close()

	resp, body := get(t, srv, "/ui/health")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("GET /ui/health status=%d cache-control=%q body=%s", resp.StatusCode, resp.Header.Get("Cache-Control"), body)
	}
	var manifest commonv1.ServiceManifest
	if err := wire.Unmarshal([]byte(body), &manifest); err != nil {
		t.Fatalf("decode /ui/health: %v", err)
	}
	if manifest.GetName() != "nexus" || manifest.GetLabel() != "Compute" || manifest.GetRoute() != "/nexus" || manifest.GetDisplay() != "menu" ||
		len(manifest.GetWsPaths()) != 1 || manifest.GetWsPaths()[0] != "/v1/vms/{id}/console" ||
		manifest.GetVersion() != "v0.30.6" || manifest.GetUiHash() != wantHash || manifest.GetStatus() != "ok" ||
		manifest.GetCommandsPath() != "/v1/commands" || !strings.Contains(body, `"commands_path":"/v1/commands"`) ||
		manifest.GetIcon() != "server" || !strings.Contains(body, `"icon":"server"`) {
		t.Fatalf("unexpected /ui/health manifest: %v (want ui_hash=%q)", &manifest, wantHash)
	}
	if caps := manifest.GetCapabilities(); len(caps) != 1 || caps[0] != "workfort.policy.v1" ||
		manifest.GetCapabilityBasePaths()["workfort.policy.v1"] != "/v1/policy/shared" ||
		!strings.Contains(body, `"capability_base_paths":{"workfort.policy.v1":"/v1/policy/shared"}`) {
		t.Fatalf("/ui/health does not advertise workfort.policy.v1: %s", body)
	}
	if again, err := wire.Marshal(&manifest); err != nil || string(again) != strings.TrimSpace(body) {
		t.Fatalf("/ui/health does not round-trip: %s vs %s (%v)", again, body, err)
	}

	reResp, _ := get(t, srv, "/ui/remoteEntry.js")
	if reResp.StatusCode != http.StatusOK || reResp.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("GET /ui/remoteEntry.js status=%d cache-control=%q", reResp.StatusCode, reResp.Header.Get("Cache-Control"))
	}

	unbuiltMux := http.NewServeMux()
	httpapi.RegisterUIWithVersion(unbuiltMux, fstest.MapFS{".gitkeep": {}}, "", "v0.30.6")
	unbuiltSrv := httptest.NewServer(unbuiltMux)
	defer unbuiltSrv.Close()

	uResp, uBody := get(t, unbuiltSrv, "/ui/health")
	if uResp.StatusCode != http.StatusServiceUnavailable || uResp.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("unbuilt GET /ui/health status=%d cache-control=%q", uResp.StatusCode, uResp.Header.Get("Cache-Control"))
	}
	var unbuilt commonv1.ServiceManifest
	if err := wire.Unmarshal([]byte(uBody), &unbuilt); err != nil || unbuilt.GetVersion() != "v0.30.6" || unbuilt.UiHash != nil ||
		unbuilt.GetStatus() != "unavailable" || strings.Contains(uBody, `"ui_hash"`) || unbuilt.GetCommandsPath() != "/v1/commands" {
		t.Fatalf("unexpected unbuilt /ui/health body: %s (%v)", uBody, err)
	}

	noVersionMux := http.NewServeMux()
	httpapi.RegisterUI(noVersionMux, fsys, "")
	noVersionSrv := httptest.NewServer(noVersionMux)
	defer noVersionSrv.Close()
	if _, nvBody := get(t, noVersionSrv, "/ui/health"); strings.Contains(nvBody, `"version"`) {
		t.Fatalf("an empty version is sent: %s", nvBody)
	}
}
