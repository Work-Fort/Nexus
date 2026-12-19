// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

var remoteDeviceUpgrader = websocket.Upgrader{
	CheckOrigin:     func(*http.Request) bool { return true },
	ReadBufferSize:  64 << 10,
	WriteBufferSize: 64 << 10,
}

type remoteDeviceList struct {
	Devices []domain.RemoteDevice `json:"devices"`
}

type remoteDeviceLeaseBody struct {
	VMID   string `json:"vm_id,omitempty"`
	JobID  string `json:"job_id,omitempty"`
	TTLSec int    `json:"ttl_sec,omitempty"`
}

type remoteDeviceLeaseResponse struct {
	LeaseID   string     `json:"lease_id"`
	DeviceID  string     `json:"device_id"`
	Endpoint  string     `json:"endpoint"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// RegisterRemoteDeviceRoutes mounts the remote device bridge on mux:
//
//	GET    /v1/remote-devices/connect      the client's reverse tunnel (WebSocket)
//	GET    /v1/remote-devices              connected devices and their leases
//	POST   /v1/remote-devices/{id}/lease   a standalone lease
//	DELETE /v1/remote-devices/{id}/lease   end a lease
//
// policy, when set, returns the caller and the policy binding it (nil when
// none does); an authenticated caller may then end only a lease on a device it
// owns, a lease it holds, or any lease with device:attach or node:admin.
func RegisterRemoteDeviceRoutes(mux *http.ServeMux, mgr *remotedev.Manager, policy func(context.Context) (auth.Principal, *auth.PolicyEngine)) {
	if mgr == nil {
		return
	}
	mux.Handle("GET /v1/remote-devices/connect", withoutDeadlines(http.HandlerFunc(handleRemoteDeviceConnect(mgr))))
	mux.HandleFunc("GET /v1/remote-devices", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, remoteDeviceList{Devices: mgr.List()})
	})
	mux.HandleFunc("POST /v1/remote-devices/{id}/lease", handleRemoteDeviceLease(mgr))
	mux.HandleFunc("DELETE /v1/remote-devices/{id}/lease", func(w http.ResponseWriter, r *http.Request) {
		if err := mgr.UnleaseIf(r.Context(), r.PathValue("id"), mayEndLease(r.Context(), policy)); err != nil {
			writeRemoteDeviceError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

// mayEndLease returns the check of who may end a lease. Calls without an
// authenticated caller (no authentication, loopback, cluster peers) may end
// any lease.
func mayEndLease(ctx context.Context, policy func(context.Context) (auth.Principal, *auth.PolicyEngine)) func(owner, lessee string) bool {
	caller, ok := auth.CallerFromContext(ctx)
	if !ok {
		return nil
	}
	var pe *auth.PolicyEngine
	if policy != nil {
		_, pe = policy(ctx)
	}
	return func(owner, lessee string) bool {
		if caller.Subject == owner || (lessee != "" && caller.Subject == lessee) {
			return true
		}
		if pe == nil {
			// Without a policy every authenticated caller holds every
			// capability, as everywhere else in Nexus.
			return true
		}
		for _, c := range []string{"device:attach", "node:admin"} {
			if allowed, _ := pe.CheckCapability(caller, c); allowed {
				return true
			}
		}
		return false
	}
}

// remoteDeviceOwner is the owner of the devices a tunnel registers: the
// authenticated subject. Without authentication (or over loopback) the client
// may name one with ?owner=, else it is "local".
func remoteDeviceOwner(r *http.Request) string {
	if p, ok := auth.PrincipalFromContext(r.Context()); ok && p.Subject != "" && p.AuthMethod != "loopback" {
		return p.Subject
	}
	if o := strings.TrimSpace(r.URL.Query().Get("owner")); o != "" && len(o) <= 256 {
		return o
	}
	return "local"
}

func handleRemoteDeviceConnect(mgr *remotedev.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		owner := remoteDeviceOwner(r)
		ws, err := remoteDeviceUpgrader.Upgrade(w, r, nil)
		if err != nil {
			return // the upgrader answered
		}
		mgr.Serve(ws, owner)
	}
}

func handleRemoteDeviceLease(mgr *remotedev.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body remoteDeviceLeaseBody
		raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "read body: "+err.Error())
			return
		}
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &body); err != nil {
				writeJSONError(w, http.StatusBadRequest, "body: "+err.Error())
				return
			}
		}
		if body.TTLSec < 0 {
			writeJSONError(w, http.StatusBadRequest, "ttl_sec must be positive")
			return
		}
		req := remotedev.LeaseRequest{DeviceID: r.PathValue("id"), VMRef: strings.TrimSpace(body.VMID), JobID: strings.TrimSpace(body.JobID),
			TTL: time.Duration(body.TTLSec) * time.Second, CallerAuthorization: r.Header.Get("Authorization")}
		if p, ok := auth.PrincipalFromContext(r.Context()); ok {
			req.Lessee = p.Subject
		}
		// An OIDC bearer caller is checked by the authorizer through its own
		// Authorization header. Any other authenticated caller (mTLS, API key) is
		// named as the principal instead, so the authorizer never checks this
		// daemon's identity, and a Nexus API key never leaves Nexus.
		if caller, ok := auth.CallerFromContext(r.Context()); ok && caller.AuthMethod != "oidc" {
			req.Principal, req.CallerAuthorization = caller.Subject, ""
		}
		l, err := mgr.Lease(r.Context(), req)
		if err != nil {
			writeRemoteDeviceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, remoteDeviceLeaseResponse{LeaseID: l.LeaseID, DeviceID: l.DeviceID, Endpoint: l.Endpoint, ExpiresAt: l.ExpiresAt})
	}
}

// RemoteDeviceStatus is the HTTP status of a remote device lease error.
func RemoteDeviceStatus(err error) int {
	var denied *domain.RemoteDeviceDeniedError
	switch {
	case errors.Is(err, domain.ErrRemoteDeviceNotFound), errors.Is(err, domain.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, domain.ErrRemoteDeviceLeased):
		return http.StatusConflict
	case errors.As(err, &denied), errors.Is(err, domain.ErrForbidden):
		return http.StatusForbidden
	case errors.Is(err, domain.ErrValidation):
		return http.StatusBadRequest
	case errors.Is(err, domain.ErrUnavailable):
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

func writeRemoteDeviceError(w http.ResponseWriter, err error) {
	status := RemoteDeviceStatus(err)
	msg := err.Error()
	if status == http.StatusInternalServerError {
		msg = "internal server error"
	}
	writeJSONError(w, status, msg)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"status": status, "title": http.StatusText(status), "detail": msg})
}
