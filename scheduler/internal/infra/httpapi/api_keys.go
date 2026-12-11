// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// RegisterAdminKeys mounts admin API key management routes onto mux, forwarding mutating requests to
// the Raft leader when raftNode is configured.
func RegisterAdminKeys(mux *http.ServeMux, svc *service.Service, raftNode *consensus.RaftNode) {
	ak := &adminKeysAPI{svc: svc}
	mux.Handle("POST /v1/admin/keys", LeaderForward(http.HandlerFunc(ak.create), raftNode, nil))
	mux.HandleFunc("GET /v1/admin/keys", ak.list)
	mux.Handle("DELETE /v1/admin/keys/{id}", LeaderForward(http.HandlerFunc(ak.revoke), raftNode, nil))
}

type adminKeysAPI struct{ svc *service.Service }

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
	issued, err := a.svc.CreateAPIKey(r.Context(), body.Identity, ttl)
	if err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusCreated, issued)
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
	if err := a.svc.RevokeAPIKey(r.Context(), id); err != nil {
		controlError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"revoked": id})
}
