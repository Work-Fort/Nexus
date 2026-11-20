package httpapi

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"strings"
)

// uiManifest is the answer of /ui/health.
type uiManifest struct {
	Name   string `json:"name"`
	Label  string `json:"label"`
	Route  string `json:"route"`
	Status string `json:"status"`
}

const noUI = `<!doctype html><meta charset="utf-8"><title>nexus</title>
<p>This nexus binary was built without the web page. Build it with <code>mise run release:ui</code>.</p>
<p>The API is at <a href="/docs">/docs</a>.</p>
`

// RegisterUI mounts /ui/health and the static file server at /ui/ over fsys, which must be
// rooted at the Vite output directory, and sends / to the page. When fsys has no
// index.html (a binary built without the ui tag), /ui/health answers 503 and /ui/ says how
// to build the page.
func RegisterUI(mux *http.ServeMux, fsys fs.FS) {
	built := false
	if f, err := fsys.Open("index.html"); err == nil {
		_ = f.Close()
		built = true
	}
	mux.HandleFunc("GET /ui/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		m := uiManifest{Name: "nexus", Label: "Nexus", Route: "/ui/", Status: "ok"}
		if !built {
			m.Status = "unavailable"
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(w).Encode(m)
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ui/", http.StatusFound)
	})
	if !built {
		mux.HandleFunc("GET /ui/", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(noUI))
		})
		return
	}
	files := http.StripPrefix("/ui/", http.FileServer(http.FS(fsys)))
	mux.Handle("GET /ui/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(strings.TrimPrefix(r.URL.Path, "/ui/"), "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	}))
}
