// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// RegisterAdminKeys mounts admin API key management routes onto mux, forwarding mutating requests to
// the Raft leader when raftNode is configured.
func RegisterAdminKeys(mux *http.ServeMux, svc *service.Service, raftNode *consensus.RaftNode) {
	RegisterAdminKeysWithTransport(mux, svc, raftNode, nil)
}

// RegisterAdminKeysWithTransport mounts admin API key management routes onto mux using peerTransport
// when forwarding mutating requests to the Raft leader.
func RegisterAdminKeysWithTransport(mux *http.ServeMux, svc *service.Service, raftNode *consensus.RaftNode, peerTransport http.RoundTripper) {
	RegisterAdminKeysWithAuthority(mux, svc, raftNode, peerTransport, nil)
}

// RegisterAdminKeysWithAuthority is RegisterAdminKeysWithTransport enforcing the admin-tier
// boundary when authority is set: delegated operations admins may manage agents' keys but may
// not mint, register or revoke keys of protected super-admin identities.
func RegisterAdminKeysWithAuthority(mux *http.ServeMux, svc *service.Service, raftNode *consensus.RaftNode, peerTransport http.RoundTripper, authority *auth.AdminAuthority) {
	ak := &adminKeysAPI{svc: svc, authority: authority, raft: raftNode}
	wrap := func(h http.Handler) http.Handler {
		if authority == nil {
			return h
		}
		return withAdmin(h, authority)
	}
	mux.Handle("POST /v1/admin/keys", wrap(LeaderForward(http.HandlerFunc(ak.create), raftNode, peerTransport)))
	mux.Handle("POST /v1/admin/keys/register", wrap(LeaderForward(http.HandlerFunc(ak.register), raftNode, peerTransport)))
	mux.Handle("GET /v1/admin/keys", wrap(http.HandlerFunc(ak.list)))
	mux.Handle("DELETE /v1/admin/keys/{id}", wrap(ak.revokeLocalFirst(LeaderForward(http.HandlerFunc(ak.revoke), raftNode, peerTransport))))
}

type adminKeysAPI struct {
	svc       *service.Service
	authority *auth.AdminAuthority
	raft      *consensus.RaftNode
}

// HeaderLocalKeyRevoked marks a revocation a follower forwards after revoking the key in its own
// local store, so the leader records the cluster tombstone although it has no row for the key.
const HeaderLocalKeyRevoked = "X-Nexus-Local-Key-Revoked"

// revokeLocalFirst runs on the node that received the revocation, before any forward to the
// leader: a key held in this node's local store is revoked here at once and the forwarded
// request says so, so pre-Raft keys only a follower holds are revoked cluster-wide.
func (a *adminKeysAPI) revokeLocalFirst(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderForwardedBy) != "" {
			next.ServeHTTP(rw, r)
			return
		}
		// only this node decides whether it holds the key
		r.Header.Del(HeaderLocalKeyRevoked)
		if a.raft == nil {
			next.ServeHTTP(rw, r)
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		k, found, err := a.svc.LocalAPIKey(r.Context(), id)
		if err != nil {
			controlError(rw, err)
			return
		}
		if found {
			if a.protectedIdentity(rw, r, k.Identity) {
				return
			}
			if _, err := a.svc.RevokeLocalAPIKey(r.Context(), id); err != nil {
				controlError(rw, err)
				return
			}
			r.Header.Set(HeaderLocalKeyRevoked, "1")
		}
		next.ServeHTTP(rw, r)
	})
}

// protectedIdentity refuses a delegated admin acting on a super-admin identity's keys.
func (a *adminKeysAPI) protectedIdentity(rw http.ResponseWriter, r *http.Request, identity string) bool {
	if a.authority == nil || adminFromContext(r.Context()).tier == auth.TierSuper {
		return false
	}
	if a.authority.IsProtectedIdentity(identity) {
		problem(rw, http.StatusForbidden, "forbidden", "delegated admins may not manage keys of super-admin identities")
		return true
	}
	return false
}

// issueRefused refuses a delegated admin creating or registering a key: delegated admins may
// not issue keys for another identity at all, nor for a protected identity (their own
// included, since delegated admins hold protected capabilities).
func (a *adminKeysAPI) issueRefused(rw http.ResponseWriter, r *http.Request, identity string) bool {
	if a.authority == nil {
		return false
	}
	c := adminFromContext(r.Context())
	if c.tier == auth.TierSuper {
		return false
	}
	if strings.TrimSpace(identity) != strings.TrimSpace(c.actor) {
		problem(rw, http.StatusForbidden, "forbidden", "only super-admins may create or register keys for another identity")
		return true
	}
	return a.protectedIdentity(rw, r, identity)
}

func (a *adminKeysAPI) create(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Identity string `json:"identity"`
		TTL      string `json:"ttl"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
		problem(rw, http.StatusBadRequest, "invalid key payload", err.Error())
		return
	}
	var ttl time.Duration
	if raw := strings.TrimSpace(body.TTL); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			problem(rw, http.StatusBadRequest, "invalid ttl", err.Error())
			return
		}
		ttl = parsed
	}
	if a.issueRefused(rw, r, body.Identity) {
		return
	}
	issued, err := a.svc.CreateAPIKey(r.Context(), body.Identity, ttl)
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusCreated, issued)
}

func (a *adminKeysAPI) register(rw http.ResponseWriter, r *http.Request) {
	var body struct {
		Identity  string `json:"identity"`
		SHA256    string `json:"sha256"`
		Hash      string `json:"hash"`
		TokenHash string `json:"token_hash"`
		TTL       string `json:"ttl"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
		problem(rw, http.StatusBadRequest, "invalid key registration payload", err.Error())
		return
	}
	fp := strings.TrimSpace(body.SHA256)
	if fp == "" {
		fp = strings.TrimSpace(body.Hash)
	}
	if fp == "" {
		fp = strings.TrimSpace(body.TokenHash)
	}
	var ttl time.Duration
	if raw := strings.TrimSpace(body.TTL); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			problem(rw, http.StatusBadRequest, "invalid ttl", err.Error())
			return
		}
		ttl = parsed
	}
	if a.issueRefused(rw, r, body.Identity) {
		return
	}
	rec, err := a.svc.RegisterAPIKey(r.Context(), body.Identity, fp, ttl)
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusCreated, rec)
}

func (a *adminKeysAPI) list(rw http.ResponseWriter, r *http.Request) {
	keys, err := a.svc.ListAPIKeys(r.Context())
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"keys": keys})
}

func (a *adminKeysAPI) revoke(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if a.authority != nil && adminFromContext(r.Context()).tier != auth.TierSuper {
		keys, err := a.svc.ListAPIKeys(r.Context())
		if err != nil {
			controlError(rw, err)
			return
		}
		for _, k := range keys {
			if k.ID == id && a.protectedIdentity(rw, r, k.Identity) {
				return
			}
		}
	}
	knownElsewhere := false
	if r.Header.Get(HeaderForwardedBy) != "" && r.Header.Get(HeaderLocalKeyRevoked) == "1" {
		// only another cluster node, or a super-admin whose own credentials the follower passed
		// on, may vouch that a node held and revoked the key; from anyone else (a delegated admin
		// above all: the leader has no row to run the protected-identity check on) the header
		// would revoke arbitrary or protected keys cluster-wide and hide a 404
		p, ok := auth.PrincipalFromContext(r.Context())
		if (ok && p.IsClusterPeer()) || (a.authority != nil && adminFromContext(r.Context()).tier == auth.TierSuper) {
			knownElsewhere = true
		}
	}
	if err := a.svc.RevokeAPIKeyKnown(r.Context(), id, knownElsewhere); err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"revoked": id})
}
