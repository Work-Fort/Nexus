// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

const (
	// HeaderAdminTier carries the admin tier a follower decided for the original caller when it
	// forwards an admin request to the leader. The leader trusts it only from a cluster peer.
	HeaderAdminTier = "X-Nexus-Admin-Tier"
	// HeaderAdminActor carries the original caller's identity alongside HeaderAdminTier.
	HeaderAdminActor = "X-Nexus-Admin-Actor"
	// HeaderAdminNames carries the original caller's policy names (a JSON array, see
	// auth.AdminCallerNames) alongside HeaderAdminTier.
	HeaderAdminNames = "X-Nexus-Admin-Names"
)

type adminCtxKey struct{}

type adminCaller struct {
	tier  auth.AdminTier
	actor string
	names []string
}

// resolveAdminCaller decides the caller's admin tier and identity. A request from a cluster
// peer that carries the forwarding headers keeps the tier and identity the forwarding node
// decided; any other caller's forwarding headers are replaced.
func resolveAdminCaller(r *http.Request, authority *auth.AdminAuthority) adminCaller {
	p, ok := auth.PrincipalFromContext(r.Context())
	if ok && p.IsClusterPeer() {
		if t := strings.TrimSpace(r.Header.Get(HeaderAdminTier)); t != "" {
			c := adminCaller{tier: auth.ParseAdminTier(t), actor: strings.TrimSpace(r.Header.Get(HeaderAdminActor))}
			if c.actor == "" {
				c.actor = p.Subject
			}
			if raw := r.Header.Get(HeaderAdminNames); raw != "" {
				_ = json.Unmarshal([]byte(raw), &c.names)
			}
			return c
		}
	}
	c := adminCaller{tier: authority.Tier(p, ok)}
	if ok {
		c.names = auth.AdminCallerNames(p)
	}
	switch {
	case !ok:
		c.actor = "local"
	case strings.TrimSpace(p.Subject) != "":
		c.actor = p.Subject
	default:
		c.actor = p.Email
	}
	return c
}

// withAdmin refuses callers without an admin tier, records the tier and identity on the
// request context, and sets the forwarding headers so a leader forward keeps them.
func withAdmin(next http.Handler, authority *auth.AdminAuthority) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		c := resolveAdminCaller(r, authority)
		if c.tier == auth.TierNone {
			problem(rw, http.StatusForbidden, "forbidden", "admin endpoints need policy:admin, policy:delegate or key:admin")
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), adminCtxKey{}, c))
		r.Header.Set(HeaderAdminTier, c.tier.String())
		r.Header.Set(HeaderAdminActor, c.actor)
		r.Header.Del(HeaderAdminNames)
		if len(c.names) > 0 {
			if b, err := json.Marshal(c.names); err == nil {
				r.Header.Set(HeaderAdminNames, string(b))
			}
		}
		next.ServeHTTP(rw, r)
	})
}

func adminFromContext(ctx context.Context) adminCaller {
	if c, ok := ctx.Value(adminCtxKey{}).(adminCaller); ok {
		return c
	}
	return adminCaller{tier: auth.TierNone}
}

// RegisterAdminPolicyWithTransport mounts the runtime authorization policy admin routes,
// forwarding writes to the Raft leader (through peerTransport) when raftNode is set.
func RegisterAdminPolicyWithTransport(mux *http.ServeMux, svc *service.Service, raftNode *consensus.RaftNode, peerTransport http.RoundTripper, authority *auth.AdminAuthority) {
	ap := &adminPolicyAPI{svc: svc}
	guard := func(h http.HandlerFunc) http.Handler { return withAdmin(h, authority) }
	write := func(h http.HandlerFunc) http.Handler {
		return withAdmin(LeaderForward(h, raftNode, peerTransport), authority)
	}
	mux.Handle("GET /v1/admin/policy", guard(ap.get))
	mux.Handle("GET /v1/admin/policy/revisions", guard(ap.list))
	mux.Handle("GET /v1/admin/policy/revisions/{revision}", guard(ap.revision))
	mux.Handle("PUT /v1/admin/policy", write(ap.put))
	mux.Handle("POST /v1/admin/policy/rollback", write(ap.rollback))
	registerSharedPolicy(mux, ap, guard, write)
}

type adminPolicyAPI struct{ svc *service.Service }

func policyError(rw http.ResponseWriter, err error) {
	var invalid *service.PolicyInvalidError
	switch {
	case errors.As(err, &invalid):
		problem(rw, http.StatusBadRequest, "invalid policy", invalid.Reason)
	case errors.Is(err, domain.ErrPolicyConflict):
		problem(rw, http.StatusConflict, "policy revision conflict", err.Error())
	default:
		controlError(rw, err)
	}
}

func (a *adminPolicyAPI) get(rw http.ResponseWriter, r *http.Request) {
	rev, err := a.svc.ActivePolicy(r.Context())
	if err != nil {
		policyError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, rev)
}

func (a *adminPolicyAPI) list(rw http.ResponseWriter, r *http.Request) {
	revs, err := a.svc.PolicyRevisions(r.Context())
	if err != nil {
		policyError(rw, err)
		return
	}
	if q := r.URL.Query().Get("include_raw"); q == "true" || q == "1" {
		for i := range revs {
			full, err := a.svc.PolicyRevision(r.Context(), revs[i].Revision)
			if err != nil {
				policyError(rw, err)
				return
			}
			revs[i] = full
		}
	}
	writeJSON(rw, http.StatusOK, map[string]any{"revisions": revs})
}

func (a *adminPolicyAPI) revision(rw http.ResponseWriter, r *http.Request) {
	n, err := strconv.ParseInt(r.PathValue("revision"), 10, 64)
	if err != nil || n <= 0 {
		problem(rw, http.StatusBadRequest, "invalid revision", "revision must be a positive integer")
		return
	}
	rev, err := a.svc.PolicyRevision(r.Context(), n)
	if err != nil {
		policyError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, rev)
}

func queryBool(r *http.Request, name string) bool {
	v := strings.ToLower(strings.TrimSpace(r.URL.Query().Get(name)))
	return v == "true" || v == "1" || v == "yes"
}

func queryRevision(r *http.Request, name string) (*int64, error) {
	v := strings.TrimSpace(r.URL.Query().Get(name))
	if v == "" {
		return nil, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return nil, errors.New(name + " must be a non-negative integer")
	}
	return &n, nil
}

// put stores a new revision. The body is either a JSON envelope
// {"raw_policy", "comment", "expected_revision", "dry_run"} (Content-Type application/json) or
// the raw HuJSON document itself, with comment and expected_revision as query parameters.
// ?dry_run=true validates without storing.
func (a *adminPolicyAPI) put(rw http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, service.MaxPolicyBytes+1<<16))
	if err != nil {
		problem(rw, http.StatusBadRequest, "invalid policy payload", err.Error())
		return
	}
	expected, err := queryRevision(r, "expected_revision")
	if err != nil {
		problem(rw, http.StatusBadRequest, "invalid expected_revision", err.Error())
		return
	}
	w := service.PolicyWrite{DryRun: queryBool(r, "dry_run"), ExpectedRevision: expected, Comment: r.URL.Query().Get("comment")}
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		var env struct {
			RawPolicy        string `json:"raw_policy"`
			Comment          string `json:"comment"`
			ExpectedRevision *int64 `json:"expected_revision"`
			DryRun           bool   `json:"dry_run"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			problem(rw, http.StatusBadRequest, "invalid policy payload", err.Error())
			return
		}
		w.RawPolicy = env.RawPolicy
		if env.Comment != "" {
			w.Comment = env.Comment
		}
		if env.ExpectedRevision != nil {
			w.ExpectedRevision = env.ExpectedRevision
		}
		w.DryRun = w.DryRun || env.DryRun
	} else {
		w.RawPolicy = string(body)
	}
	a.store(rw, r, w, func(w service.PolicyWrite) (service.PolicySetResult, error) {
		return a.svc.SetPolicy(r.Context(), w)
	})
}

func (a *adminPolicyAPI) rollback(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Revision         int64  `json:"revision"`
		Comment          string `json:"comment"`
		ExpectedRevision *int64 `json:"expected_revision"`
		DryRun           bool   `json:"dry_run"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
		problem(rw, http.StatusBadRequest, "invalid rollback payload", err.Error())
		return
	}
	if body.Revision <= 0 {
		problem(rw, http.StatusBadRequest, "invalid revision", "revision must be a positive integer")
		return
	}
	w := service.PolicyWrite{Comment: body.Comment, ExpectedRevision: body.ExpectedRevision, DryRun: body.DryRun || queryBool(r, "dry_run")}
	a.store(rw, r, w, func(w service.PolicyWrite) (service.PolicySetResult, error) {
		return a.svc.RollbackPolicy(r.Context(), body.Revision, w)
	})
}

func (a *adminPolicyAPI) store(rw http.ResponseWriter, r *http.Request, w service.PolicyWrite, do func(service.PolicyWrite) (service.PolicySetResult, error)) {
	c := adminFromContext(r.Context())
	w.Tier, w.Actor, w.CallerNames = c.tier, c.actor, c.names
	res, err := do(w)
	if err != nil {
		policyError(rw, err)
		return
	}
	status := http.StatusCreated
	if res.DryRun {
		status = http.StatusOK
	}
	writeJSON(rw, status, res)
}
