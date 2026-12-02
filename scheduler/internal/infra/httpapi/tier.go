package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"nexus/internal/domain"
	"nexus/internal/service"
)

// RegisterTier mounts the calls a peer's daemon makes to stage models from this machine (README,
// "Tiering", peer sources). They only read; a hold only pins a unit in this daemon's memory.
//
//	GET    /v1/tier/units                 the roots this machine serves and their units
//	GET    /v1/tier/manifest?root=&model= the manifest of a model of a served root
//	POST   /v1/tier/sums                  {root, files}: the size and sha256 of files, read here
//	POST   /v1/tier/holds                 {root, unit}: keep the unit while it is copied
//	POST   /v1/tier/holds/ID/heartbeat    renew the hold
//	DELETE /v1/tier/holds/ID              release it
//
// Every call is answered only to an address of accept (peers.accept_workers_from, the address of
// the connection, never a header), and only for the roots of disk.tiering.serve.
func RegisterTier(mux *http.ServeMux, svc *service.Service, accept Allower) {
	a := &tierAPI{svc: svc, w: &workerAPI{svc: svc, accept: accept}}
	mux.HandleFunc("GET /v1/tier/units", a.guard(a.units))
	mux.HandleFunc("GET /v1/tier/manifest", a.guard(a.manifest))
	mux.HandleFunc("POST /v1/tier/sums", a.guard(a.sums))
	mux.HandleFunc("POST /v1/tier/holds", a.guard(a.hold))
	mux.HandleFunc("POST /v1/tier/holds/{id}/heartbeat", a.guard(a.beat))
	mux.HandleFunc("DELETE /v1/tier/holds/{id}", a.guard(a.release))
}

type tierAPI struct {
	svc *service.Service
	w   *workerAPI
}

func (a *tierAPI) guard(h http.HandlerFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		addr, ok := from(r)
		if a.w.accept == nil || a.w.accept.Empty() || !ok {
			problem(rw, http.StatusForbidden, "this machine serves no models to peers", "peers.accept_workers_from is empty or the address is not one")
			return
		}
		allowed, err := a.w.accept.Allowed(r.Context(), addr)
		if err != nil || !allowed {
			problem(rw, http.StatusForbidden, "this address may not read models here", "it is not in peers.accept_workers_from")
			return
		}
		h(rw, r)
	}
}

func (a *tierAPI) fail(rw http.ResponseWriter, err error) {
	if problems, is := service.IsValidation(err); is {
		problem(rw, http.StatusUnprocessableEntity, "the models call is refused", strings.Join(problems, "; "))
		return
	}
	if errors.Is(err, domain.ErrNotFound) {
		problem(rw, http.StatusNotFound, "not found", "no such unit or hold")
		return
	}
	problem(rw, http.StatusInternalServerError, "the models call failed", err.Error())
}

func ok(rw http.ResponseWriter, code int, v any) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(code)
	_ = json.NewEncoder(rw).Encode(v)
}

func (a *tierAPI) units(rw http.ResponseWriter, r *http.Request) {
	l, err := a.svc.TierListing(r.Context())
	if err != nil {
		a.fail(rw, err)
		return
	}
	ok(rw, http.StatusOK, l)
}

func (a *tierAPI) manifest(rw http.ResponseWriter, r *http.Request) {
	data, found, err := a.svc.TierManifest(r.Context(), r.URL.Query().Get("root"), r.URL.Query().Get("model"))
	switch {
	case err != nil:
		a.fail(rw, err)
	case !found:
		a.fail(rw, domain.ErrNotFound)
	default:
		rw.Header().Set("Content-Type", "application/json")
		rw.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = rw.Write(data)
	}
}

func (a *tierAPI) body(rw http.ResponseWriter, r *http.Request, into any) bool {
	b, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err == nil {
		err = json.Unmarshal(b, into)
	}
	if err != nil {
		problem(rw, http.StatusBadRequest, "the body is not what this call takes", err.Error())
		return false
	}
	return true
}

func (a *tierAPI) sums(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Root  string   `json:"root"`
		Files []string `json:"files"`
	}
	if !a.body(rw, r, &in) {
		return
	}
	sums, err := a.svc.TierSums(r.Context(), in.Root, in.Files)
	if err != nil {
		a.fail(rw, err)
		return
	}
	ok(rw, http.StatusOK, map[string]any{"sums": sums})
}

func (a *tierAPI) hold(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Root string `json:"root"`
		Unit string `json:"unit"`
	}
	if !a.body(rw, r, &in) {
		return
	}
	peer := ""
	if addr, okAddr := from(r); okAddr {
		peer = addr.String()
	}
	h, err := a.svc.TierHold(r.Context(), in.Root, in.Unit, peer)
	if err != nil {
		a.fail(rw, err)
		return
	}
	ok(rw, http.StatusCreated, h)
}

func (a *tierAPI) beat(rw http.ResponseWriter, r *http.Request) {
	h, err := a.svc.TierBeat(r.Context(), r.PathValue("id"))
	if err != nil {
		a.fail(rw, err)
		return
	}
	ok(rw, http.StatusOK, h)
}

func (a *tierAPI) release(rw http.ResponseWriter, r *http.Request) {
	a.svc.TierRelease(r.Context(), r.PathValue("id"))
	ok(rw, http.StatusOK, map[string]any{})
}
