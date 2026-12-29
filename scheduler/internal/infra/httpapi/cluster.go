package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// RegisterCluster mounts the calls a cluster head makes to a member (README, "Cluster: a head
// and members"):
//
//	POST /v1/cluster/placements             place a job here: 201 when taken, 409 when this
//	                                        machine cannot start it now (the head tries another)
//	GET  /v1/cluster/placed?head=NAME       the jobs that head placed here
//	POST /v1/cluster/placed/ID/cancel?head= cancel one of them
//
// Like a lease, every call is answered only to an address of peers.accept_workers_from. The
// head reads a placed job's state, logs and artifacts through the ordinary read routes.
func RegisterCluster(mux *http.ServeMux, svc *service.Service, accept Allower) {
	c := &clusterAPI{svc: svc}
	g := func(h http.HandlerFunc) http.HandlerFunc {
		return allowGuard(accept, "this machine takes no placement", "this address may not place jobs here", h)
	}
	mux.HandleFunc("POST /v1/cluster/placements", g(c.admit))
	mux.HandleFunc("GET /v1/cluster/placed", g(c.placed))
	mux.HandleFunc("POST /v1/cluster/placed/{id}/cancel", g(c.cancel))
	registerClusterIsolated(mux, c, g)
}

type clusterAPI struct{ svc *service.Service }

func (c *clusterAPI) admit(rw http.ResponseWriter, r *http.Request) {
	var req domain.AdmitRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		problem(rw, http.StatusBadRequest, "the body is not a placement", err.Error())
		return
	}
	a, err := c.svc.AdmitPlacement(r.Context(), req)
	if err != nil {
		clusterError(rw, err)
		return
	}
	writeJSON(rw, http.StatusCreated, a)
}

func (c *clusterAPI) placed(rw http.ResponseWriter, r *http.Request) {
	list, err := c.svc.PlacedJobs(r.Context(), r.URL.Query().Get("head"))
	if err != nil {
		clusterError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"jobs": list})
}

func (c *clusterAPI) cancel(rw http.ResponseWriter, r *http.Request) {
	j, err := c.svc.CancelPlaced(r.Context(), r.URL.Query().Get("head"), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, domain.ErrAlreadyFinished) {
			writeJSON(rw, http.StatusOK, map[string]any{"id": r.PathValue("id"), "finished": true})
			return
		}
		clusterError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"id": j.ID, "state": j.State.String()})
}

func clusterError(rw http.ResponseWriter, err error) {
	var refusal *domain.AdmitRefusal
	var forbidden *domain.ForbiddenError
	switch {
	case errors.As(err, &forbidden):
		problem(rw, http.StatusForbidden, "forbidden", forbidden.Reason)
	case errors.As(err, &refusal):
		problem(rw, http.StatusConflict, "this machine cannot start the job now", refusal.Reason)
	case errors.Is(err, domain.ErrNotFound):
		problem(rw, http.StatusNotFound, "no such placed job", "this machine has no job of that id placed by that head")
	default:
		if problems, is := service.IsValidation(err); is {
			rw.Header().Set("Content-Type", "application/problem+json")
			rw.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(rw).Encode(map[string]any{"title": "the job is refused", "status": 422, "detail": strings.Join(problems, "; "), "problems": problems})
			return
		}
		problem(rw, http.StatusInternalServerError, "the cluster call failed", err.Error())
	}
}

func writeJSON(rw http.ResponseWriter, status int, v any) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(v)
}

// clusterReadRE: the reads of a job's outputs that, for a head's placed job, are its member
// job's (artifacts, step logs, files, the engine's log).
var clusterReadRE = regexp.MustCompile(`^/v1/jobs/([^/]+)/((?:artifacts|steps|files|engine-log)(?:/.*)?)$`)

// ClusterReads sends the output reads of a head's placed job to its member through the
// read-only peer proxy (/v1/peers/MEMBER/v1/jobs/MEMBER_JOB/...), so the member's own switches
// (outputs.serve, builds.serve_artifacts) decide, and a client talks to the head alone.
// Every other request goes to next.
func ClusterReads(next http.Handler, svc *service.Service) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			// An isolated job's reads never leave through the peer proxy: they stay here, behind
			// the isolated read boundary, whatever the job's id looks like.
			if m := clusterReadRE.FindStringSubmatch(r.URL.Path); m != nil && !svc.HasIsolatedJob(r.Context(), m[1]) {
				if member, job, ok := svc.PlacedOn(r.Context(), m[1]); ok {
					// the caller's right to read the head's job decides, not the member's
					// view of this daemon (the peer proxy reads as this daemon)
					if err := svc.MayReadJob(r.Context(), m[1]); err != nil {
						var forbidden *domain.ForbiddenError
						if errors.As(err, &forbidden) {
							problem(rw, http.StatusForbidden, "forbidden", forbidden.Reason)
						} else {
							problem(rw, http.StatusInternalServerError, "the job could not be read", err.Error())
						}
						return
					}
					fwd := r.Clone(context.WithValue(r.Context(), clusterReadKey{}, true))
					fwd.URL.Path = "/v1/peers/" + member + "/v1/jobs/" + job + "/" + m[2]
					fwd.URL.RawPath = "/v1/peers/" + url.PathEscape(member) + "/v1/jobs/" + url.PathEscape(job) + "/" + m[2]
					fwd.RequestURI = ""
					next.ServeHTTP(rw, fwd)
					return
				}
			}
		}
		next.ServeHTTP(rw, r)
	})
}
