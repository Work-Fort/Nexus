package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// RegisterTier mounts the calls a peer's daemon makes to stage models from this machine (README,
// "Tiering", peer sources), and to have this machine take a unit of its fast root into the cold
// root here (README, "Cold storage on a peer"). The first ones only read; a hold only pins a unit
// in this daemon's memory. An intake is the one call that writes: this daemon copies the unit
// itself and checks it.
//
//	GET    /v1/tier/units                 the roots this machine serves and their units
//	GET    /v1/tier/manifest?root=&model= the manifest of a model of a served root
//	POST   /v1/tier/sums                  {root, files}: the size and sha256 of files, read here
//	POST   /v1/tier/holds                 {root, unit}: keep the unit while it is copied
//	POST   /v1/tier/holds/ID/heartbeat    renew the hold
//	DELETE /v1/tier/holds/ID              release it
//	POST   /v1/tier/intakes               {root, unit, files, nocow}: take the unit into cold storage
//	GET    /v1/tier/intakes/ID            how it stands (asking keeps it alive)
//	DELETE /v1/tier/intakes/ID            cancel it
//
// Every call is answered only to an address of accept (peers.accept_workers_from, the address of
// the connection, never a header), and only for the roots of disk.tiering.serve. An intake call
// is answered only to an address that intake knows as one peer of disk.tiering.accept_into, and
// the peer is known by that address alone.
func RegisterTier(mux *http.ServeMux, svc *service.Service, accept Allower, intake PeerFinder) {
	a := &tierAPI{svc: svc, w: &workerAPI{svc: svc, accept: accept}, intake: intake}
	mux.HandleFunc("GET /v1/tier/units", a.guard(a.units))
	mux.HandleFunc("GET /v1/tier/manifest", a.guard(a.manifest))
	mux.HandleFunc("POST /v1/tier/sums", a.guard(a.sums))
	mux.HandleFunc("POST /v1/tier/holds", a.guard(a.hold))
	mux.HandleFunc("POST /v1/tier/holds/{id}/heartbeat", a.guard(a.beat))
	mux.HandleFunc("DELETE /v1/tier/holds/{id}", a.guard(a.release))
	mux.HandleFunc("POST /v1/tier/intakes", a.guard(a.peer(a.intakeStart)))
	mux.HandleFunc("GET /v1/tier/intakes/{id}", a.guard(a.peer(a.intakeStatus)))
	mux.HandleFunc("DELETE /v1/tier/intakes/{id}", a.guard(a.peer(a.intakeCancel)))
}

// PeerFinder says which peer of disk.tiering.accept_into a connection's address belongs to: ""
// when none, an error when it cannot tell (a name that did not resolve, or two peers).
type PeerFinder interface {
	Peer(ctx context.Context, a netip.Addr) (string, error)
}

// IntakeFrom is the PeerFinder of disk.tiering.accept_into: each peer's from, as an allowlist.
type IntakeFrom map[string]Allower

// Peer returns the one peer whose from holds the address.
func (f IntakeFrom) Peer(ctx context.Context, a netip.Addr) (string, error) {
	found := ""
	var firstErr error
	for name, l := range f {
		ok, err := l.Allowed(ctx, a)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if !ok {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("the address is in the from of both %s and %s", found, name)
		}
		found = name
	}
	if found == "" {
		return "", firstErr
	}
	return found, nil
}

type tierAPI struct {
	svc    *service.Service
	w      *workerAPI
	intake PeerFinder
}

type peerKey struct{}

// peer finds the peer of accept_into that asks, by the connection's address, and refuses any
// other address.
func (a *tierAPI) peer(h http.HandlerFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		addr, okAddr := from(r)
		name := ""
		var err error
		if a.intake != nil && okAddr {
			name, err = a.intake.Peer(r.Context(), addr)
		}
		if name == "" {
			detail := "it is in no from of disk.tiering.accept_into"
			if err != nil {
				detail = err.Error()
			}
			problem(rw, http.StatusForbidden, "this address may not have models taken into cold storage here", detail)
			return
		}
		h(rw, r.WithContext(context.WithValue(r.Context(), peerKey{}, name)))
	}
}

func peerOf(r *http.Request) string { s, _ := r.Context().Value(peerKey{}).(string); return s }

func (a *tierAPI) intakeStart(rw http.ResponseWriter, r *http.Request) {
	var in domain.TierIntakeRequest
	if !a.body(rw, r, &in) {
		return
	}
	got, err := a.svc.TierIntake(r.Context(), peerOf(r), in)
	if err != nil {
		a.fail(rw, err)
		return
	}
	code := http.StatusAccepted
	if got.Final() {
		code = http.StatusOK
	}
	ok(rw, code, got)
}

func (a *tierAPI) intakeStatus(rw http.ResponseWriter, r *http.Request) {
	got, err := a.svc.TierIntakeStatus(r.Context(), peerOf(r), r.PathValue("id"))
	if err != nil {
		a.fail(rw, err)
		return
	}
	ok(rw, http.StatusOK, got)
}

func (a *tierAPI) intakeCancel(rw http.ResponseWriter, r *http.Request) {
	if err := a.svc.TierIntakeCancel(r.Context(), peerOf(r), r.PathValue("id")); err != nil {
		a.fail(rw, err)
		return
	}
	ok(rw, http.StatusOK, map[string]any{})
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
