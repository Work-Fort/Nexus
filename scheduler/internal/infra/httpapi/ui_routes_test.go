package httpapi_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"nexus/internal/infra/httpapi"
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
		"index.html":       {Data: []byte("<html>page</html>")},
		"assets/app-1a.js": {Data: []byte("console.log(1)")},
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	if resp, body := get(t, srv, "/ui/health"); resp.StatusCode != 200 || !strings.Contains(body, `"status":"ok"`) {
		t.Errorf("health: %d %s", resp.StatusCode, body)
	}
	if resp, _ := get(t, srv, "/"); resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/ui/" {
		t.Errorf("/ must lead to the page: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, body := get(t, srv, "/ui/"); resp.StatusCode != 200 || body != "<html>page</html>" || resp.Header.Get("Cache-Control") != "no-cache" {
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
	httpapi.RegisterUI(mux, fstest.MapFS{".gitkeep": {}})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	if resp, body := get(t, srv, "/ui/health"); resp.StatusCode != 503 || !strings.Contains(body, `"status":"unavailable"`) {
		t.Errorf("health: %d %s", resp.StatusCode, body)
	}
	if resp, body := get(t, srv, "/ui/"); resp.StatusCode != 503 || !strings.Contains(body, "release:ui") {
		t.Errorf("page: %d %s", resp.StatusCode, body)
	}
}
