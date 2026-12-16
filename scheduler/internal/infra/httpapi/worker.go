package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// RegisterWorker mounts the calls a head's daemon makes to take this machine's main lane for
// its worker (README, "A job on two machines"):
//
//	POST   /v1/worker/leases              ask for a lease (the body is a lease job document)
//	GET    /v1/worker/leases/ID           its status
//	POST   /v1/worker/leases/ID/heartbeat renew it, and read its status
//	DELETE /v1/worker/leases/ID           release it: the worker is taken down
//	GET    /v1/worker/leases/ID/journal   the worker's journal, saved when it ended (text)
//
// Every call is answered only to an address of accept (the configuration's
// peers.accept_workers_from: addresses and host names, nothing else): the address of the connection, never a
// header. With an empty list the machine takes no worker. The lease job document passes the
// checks of any job (the worker engine's own flag allowlist); the address check is what
// separates it from a job a client submits.
func RegisterWorker(mux *http.ServeMux, svc *service.Service, accept Allower) {
	w := &workerAPI{svc: svc, accept: accept}
	mux.HandleFunc("POST /v1/worker/leases", w.guard(w.request))
	mux.HandleFunc("GET /v1/worker/leases/{id}", w.guard(w.status))
	mux.HandleFunc("POST /v1/worker/leases/{id}/heartbeat", w.guard(w.heartbeat))
	mux.HandleFunc("DELETE /v1/worker/leases/{id}", w.guard(w.release))
	mux.HandleFunc("GET /v1/worker/leases/{id}/journal", w.guard(w.journal))
}

// Allower decides which source addresses may ask for a worker (domain.Allowlist).
type Allower interface {
	Empty() bool
	Allowed(ctx context.Context, a netip.Addr) (bool, error)
}

type workerAPI struct {
	svc    *service.Service
	accept Allower
}

// from is the address a request came from, without a zone or an IPv4-in-IPv6 form.
func from(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.WithZone("").Unmap(), true
}

func (w *workerAPI) guard(h http.HandlerFunc) http.HandlerFunc {
	return allowGuard(w.accept, "this machine takes no worker", "this address may not ask for a worker", h)
}

// allowGuard answers h only to an address of accept (peers.accept_workers_from): none is the
// title of the refusal when the list is empty, denied when the address is not on it.
func allowGuard(accept Allower, none, denied string, h http.HandlerFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		if accept == nil || accept.Empty() {
			problem(rw, http.StatusForbidden, none, "peers.accept_workers_from is empty")
			return
		}
		a, ok := from(r)
		if !ok {
			problem(rw, http.StatusForbidden, denied, "it is not in peers.accept_workers_from")
			return
		}
		allowed, err := accept.Allowed(r.Context(), a)
		switch {
		case allowed:
			h(rw, r)
		case err != nil:
			problem(rw, http.StatusForbidden, "this address could not be checked against peers.accept_workers_from", err.Error())
		default:
			problem(rw, http.StatusForbidden, denied, "it is not in peers.accept_workers_from")
		}
	}
}

func (w *workerAPI) request(rw http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		problem(rw, http.StatusBadRequest, "the body could not be read", err.Error())
		return
	}
	st, err := w.svc.SubmitLease(r.Context(), body)
	w.answer(rw, st, err, http.StatusCreated)
}

func (w *workerAPI) status(rw http.ResponseWriter, r *http.Request) {
	st, err := w.svc.Lease(r.Context(), r.PathValue("id"))
	w.answer(rw, st, err, http.StatusOK)
}

func (w *workerAPI) heartbeat(rw http.ResponseWriter, r *http.Request) {
	st, err := w.svc.LeaseHeartbeat(r.Context(), r.PathValue("id"))
	w.answer(rw, st, err, http.StatusOK)
}

func (w *workerAPI) release(rw http.ResponseWriter, r *http.Request) {
	st, err := w.svc.LeaseRelease(r.Context(), r.PathValue("id"))
	w.answer(rw, st, err, http.StatusOK)
}

func (w *workerAPI) journal(rw http.ResponseWriter, r *http.Request) {
	text, err := w.svc.LeaseJournal(r.Context(), r.PathValue("id"))
	if err != nil {
		w.answer(rw, nil, err, 0)
		return
	}
	rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
	rw.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = io.WriteString(rw, text)
}

func (w *workerAPI) answer(rw http.ResponseWriter, st *domain.LeaseStatus, err error, ok int) {
	if err != nil {
		if problems, is := service.IsValidation(err); is {
			rw.Header().Set("Content-Type", "application/problem+json")
			rw.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(rw).Encode(map[string]any{"title": "the lease is refused", "status": 422, "detail": strings.Join(problems, "; "), "problems": problems})
			return
		}
		var forbidden *domain.ForbiddenError
		if errors.As(err, &forbidden) {
			problem(rw, http.StatusForbidden, "forbidden", forbidden.Reason)
			return
		}
		if errors.Is(err, domain.ErrNotFound) {
			problem(rw, http.StatusNotFound, "no such lease", "this machine has no lease of that id")
			return
		}
		problem(rw, http.StatusInternalServerError, "the lease call failed", err.Error())
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(ok)
	_ = json.NewEncoder(rw).Encode(st)
}
