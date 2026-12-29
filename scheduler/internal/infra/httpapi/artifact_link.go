package httpapi

import (
	"errors"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// RegisterArtifactLinkOrigin mounts the signed artifact download route
// (GET /v1/artifact-links/{token}) on mux. The token is the only credential: the route takes
// no other authentication, serves only the one local file the token binds after checking it
// against the job and the file's digest, and never logs the token. Without a configured
// signed-link backend it answers 503.
func RegisterArtifactLinkOrigin(mux *http.ServeMux, svc *service.Service) {
	mux.HandleFunc("GET /v1/artifact-links/{token}", func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Robots-Tag", "noindex")
		// The viewer fetches the bytes from the holding node itself: a daemon never relays them.
		if r.Header.Get(viaHeader) != "" {
			linkProblem(w, http.StatusForbidden, "artifact links are served only to the viewer directly, never through a peer")
			return
		}
		token := r.PathValue("token")
		if token == "" || strings.Contains(token, "/") {
			linkProblem(w, http.StatusNotFound, "not found")
			return
		}
		rc, art, err := svc.OpenArtifactLink(r.Context(), token)
		switch {
		case errors.Is(err, domain.ErrArtifactLinkUnavailable):
			linkProblem(w, http.StatusServiceUnavailable, err.Error())
			return
		case errors.Is(err, domain.ErrArtifactLinkExpired):
			linkProblem(w, http.StatusGone, err.Error())
			return
		case err != nil:
			linkProblem(w, http.StatusForbidden, domain.ErrArtifactLinkInvalid.Error())
			return
		}
		defer func() { _ = rc.Close() }()
		// A large artifact takes longer than the server's write timeout: lift it.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Content-Length", strconv.FormatInt(art.Bytes, 10))
		h.Set("Content-Disposition", "attachment; filename="+strconv.Quote(path.Base(art.Name)))
		h.Set("X-Artifact-SHA256", art.SHA256)
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = io.Copy(w, rc)
	})
}

func linkProblem(w http.ResponseWriter, code int, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, `{"title":`+strconv.Quote(http.StatusText(code))+`,"status":`+strconv.Itoa(code)+`,"detail":`+strconv.Quote(detail)+"}\n")
}
