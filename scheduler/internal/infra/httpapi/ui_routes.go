package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
	"regexp"
	"strings"

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"
)

// ServiceIcon is the symbolic icon key /ui/health advertises for Nexus.
const ServiceIcon = "server"

// uiManifest is the answer of /ui/health: a workfort.common.v1.ServiceManifest. version and
// ui_hash are set only when known.
func uiManifest(version, uiHash, status string) *commonv1.ServiceManifest {
	m := &commonv1.ServiceManifest{
		Name:    "nexus",
		Label:   "Nexus",
		Route:   "/nexus",
		Display: "menu",
		// Symbolic key of Scope's closed icon registry, never markup or a URL.
		Icon:    ServiceIcon,
		WsPaths: []string{"/v1/vms/{id}/console"},
		Status:  proto.String(status),
		// commands_path: the declarative slash-command manifest (see commands.go).
		CommandsPath: proto.String(CommandsPath),
		// The shared Access UI discovers the workfort.policy.v1 API here. Nexus keeps no
		// Policy tab of its own; structured drafts stay refused (see draftRaw), so the shared
		// UI edits Nexus through the HuJSON document.
		Capabilities:        []string{SharedPolicyCapability, StorageUsageCapability},
		CapabilityBasePaths: map[string]string{SharedPolicyCapability: SharedPolicyPath, StorageUsageCapability: StorageUsagePath},
	}
	if version != "" {
		m.Version = proto.String(version)
	}
	if uiHash != "" {
		m.UiHash = proto.String(uiHash)
	}
	return m
}

const noUI = `<!doctype html><meta charset="utf-8"><title>nexus</title>
<p>This nexus binary was built without the web page. Build it with <code>mise run build</code>.</p>
<p>The API is at <a href="/docs">/docs</a>.</p>
`

// RegisterUI mounts /ui/health and the static file server at /ui/ over fsys, which must be
// rooted at the Vite output directory, and sends / to the page. When fsys has no
// index.html (a binary built without the ui tag), /ui/health answers 503 and /ui/ says how
// to build the page.
func RegisterUI(mux *http.ServeMux, fsys fs.FS, build string) {
	RegisterUIWithVersion(mux, fsys, build, "")
}

// RegisterUIWithVersion mounts /ui/health (including version and deterministic ui_hash) and
// the static file server at /ui/ over fsys.
//
// build is the id of this build of the page (see UIBuild). It is written into index.html
// as <meta name="nexus-ui-build">, so a page knows which build it is, and the queue
// state carries the same id, so an open page learns when the daemon serves a newer one.
// index.html and unhashed entrypoints (such as remoteEntry.js) are served with "no-cache"
// (always asked for again) and the files under assets/, whose names carry a hash of their
// content, as immutable: a reload after a deploy always gets the new bundle.
func RegisterUIWithVersion(mux *http.ServeMux, fsys fs.FS, build, version string) {
	built := false
	if f, err := fsys.Open("index.html"); err == nil {
		_ = f.Close()
		built = true
	}
	var uiHash string
	if built {
		uiHash = UIHash(fsys)
	}
	normVersion := strings.TrimSpace(version)
	mux.HandleFunc("GET /ui/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-cache")
		status, code := "ok", http.StatusOK
		if !built {
			status, code = "unavailable", http.StatusServiceUnavailable
		}
		body, err := wire.Marshal(uiManifest(normVersion, uiHash, status))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(code)
		_, _ = w.Write(append(body, '\n'))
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
	index, _ := fs.ReadFile(fsys, "index.html")
	if uiBuildRE.MatchString(build) {
		index = []byte(strings.Replace(string(index), "<head>", `<head><meta name="nexus-ui-build" content="`+build+`" />`, 1))
	}
	cache := &assetCache{}
	files := http.StripPrefix("/ui/", http.FileServer(http.FS(fsys)))
	mux.Handle("GET /ui/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rest := strings.TrimPrefix(r.URL.Path, "/ui/"); rest == "" || rest == "index.html" {
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(index)
			return
		}
		if strings.HasPrefix(strings.TrimPrefix(r.URL.Path, "/ui/"), "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		if rest := strings.TrimPrefix(r.URL.Path, "/ui/"); compressible(rest) && acceptsGzip(r) {
			if z, ok := cache.get(rest, func() ([]byte, error) { return fs.ReadFile(fsys, rest) }); ok {
				serveGzipped(w, r, rest, z)
				return
			}
		}
		files.ServeHTTP(w, r)
	}))
}

var uiBuildRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

func uiContentDigestHex(fsys fs.FS) string {
	if _, err := fs.Stat(fsys, "index.html"); err != nil {
		return ""
	}
	h := sha256.New()
	err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(fsys, path)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(h, "%s\x00%d\x00", path, len(b))
		_, _ = h.Write(b)
		return nil
	})
	if err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// UIBuild is the id of the page's build: the start of a sha256 over the names and the
// contents of every file under fsys. It is "" when the page is not built in.
func UIBuild(fsys fs.FS) string {
	digest := uiContentDigestHex(fsys)
	if len(digest) < 12 {
		return ""
	}
	return digest[:12]
}

// UIHash returns a deterministic 16-hex SHA-256 content digest over built UI files
// under fsys for Scope / Pylon /ui/health cache-busting and auto-refresh detection.
func UIHash(fsys fs.FS) string {
	digest := uiContentDigestHex(fsys)
	if len(digest) < 16 {
		return ""
	}
	return digest[:16]
}

// ValidUIBuild reports whether s can be a build id of the page.
func ValidUIBuild(s string) bool { return uiBuildRE.MatchString(s) }
