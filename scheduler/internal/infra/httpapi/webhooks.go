// SPDX-License-Identifier: Apache-2.0
package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// RegisterAdminWebhooks mounts the webhook subscription routes. They are admin routes: the
// auth policy asks node:admin for every method, GET included. A subscription's secret is
// in the create answer only.
func RegisterAdminWebhooks(mux *http.ServeMux, svc *service.Service) {
	h := &adminWebhooksAPI{svc: svc}
	mux.HandleFunc("POST /v1/admin/webhooks", h.create)
	mux.HandleFunc("GET /v1/admin/webhooks", h.list)
	mux.HandleFunc("GET /v1/admin/webhooks/{id}", h.get)
	mux.HandleFunc("DELETE /v1/admin/webhooks/{id}", h.remove)
	mux.HandleFunc("POST /v1/admin/webhooks/{id}/replay", h.replay)
	mux.HandleFunc("GET /v1/admin/webhooks/{id}/deliveries", h.deliveries)
}

type adminWebhooksAPI struct{ svc *service.Service }

func webhookError(rw http.ResponseWriter, err error) {
	var verr *domain.ValidationError
	if errors.As(err, &verr) {
		rw.Header().Set("Content-Type", "application/problem+json")
		rw.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(rw).Encode(map[string]any{"title": "validation error", "status": http.StatusUnprocessableEntity, "errors": verr.Problems})
		return
	}
	controlError(rw, err)
}

func (h *adminWebhooksAPI) create(rw http.ResponseWriter, r *http.Request) {
	var in domain.WebhookInput
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		problem(rw, http.StatusBadRequest, "invalid webhook payload", "a JSON object {url, secret?, label_filter?, events?}")
		return
	}
	created, err := h.svc.Webhooks().CreateWebhook(r.Context(), in)
	if err != nil {
		webhookError(rw, err)
		return
	}
	rw.Header().Set("Cache-Control", "no-store")
	writeJSON(rw, http.StatusCreated, created)
}

func (h *adminWebhooksAPI) list(rw http.ResponseWriter, r *http.Request) {
	subs, err := h.svc.Webhooks().ListWebhooks(r.Context())
	if err != nil {
		webhookError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"webhooks": subs})
}

func (h *adminWebhooksAPI) get(rw http.ResponseWriter, r *http.Request) {
	w, err := h.svc.Webhooks().GetWebhook(r.Context(), r.PathValue("id"))
	if err != nil {
		webhookError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, w)
}

func (h *adminWebhooksAPI) remove(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.svc.Webhooks().DeleteWebhook(r.Context(), id); err != nil {
		webhookError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"deleted": id})
}

func (h *adminWebhooksAPI) replay(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	n, err := h.svc.Webhooks().ReplayWebhook(r.Context(), id, r.URL.Query().Get("after"))
	if err != nil {
		webhookError(rw, err)
		return
	}
	writeJSON(rw, http.StatusAccepted, map[string]any{"webhook": id, "queued": n})
}

func (h *adminWebhooksAPI) deliveries(rw http.ResponseWriter, r *http.Request) {
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			problem(rw, http.StatusBadRequest, "invalid limit", "1 to 500")
			return
		}
		limit = n
	}
	ds, err := h.svc.Webhooks().WebhookDeliveries(r.Context(), r.PathValue("id"), limit)
	if err != nil {
		webhookError(rw, err)
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{"deliveries": ds})
}
