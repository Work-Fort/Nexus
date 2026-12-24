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
	// ExpiresAt (RFC 3339) is an alternative to TTLSec.
	ExpiresAt string `json:"expires_at,omitempty"`
}

type remoteDeviceExtendBody struct {
	LeaseID   string `json:"lease_id,omitempty"`
	TTLSec    int    `json:"ttl_sec,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

type remoteDeviceLeaseResponse struct {
	LeaseID   string     `json:"lease_id"`
	DeviceID  string     `json:"device_id"`
	Endpoint  string     `json:"endpoint"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	LentBy    string     `json:"lent_by,omitempty"`
	Lessee    string     `json:"lessee,omitempty"`
	VMID      string     `json:"vm_id,omitempty"`
	JobID     string     `json:"job_id,omitempty"`
}

func leaseResponse(l domain.RemoteDeviceLease) remoteDeviceLeaseResponse {
	return remoteDeviceLeaseResponse{LeaseID: l.LeaseID, DeviceID: l.DeviceID, Endpoint: l.Endpoint, ExpiresAt: l.ExpiresAt,
		LentBy: l.LentBy, Lessee: l.Lessee, VMID: l.VMID, JobID: l.JobID}
}

// RegisterRemoteDeviceRoutes mounts the remote device bridge on mux:
//
//	GET    /v1/remote-devices/connect      the client's reverse tunnel (WebSocket)
//	GET    /v1/remote-devices              connected devices and their leases
//	POST   /v1/remote-devices/{id}/lease   a standalone lease
//	PATCH  /v1/remote-devices/{id}/lease   extend (or shorten) a lease
//	DELETE /v1/remote-devices/{id}/lease   end a lease
//
// policy, when set, returns the caller and the policy binding it (nil when
// none does). The policy layer lets any caller with a nexus rule reach the
// lease routes; these handlers decide:
//   - POST: a device's owner may lend it to a VM or job (lent_by records the
//     owner; no device:use and no authorizer call). Anyone else needs
//     device:use or device:attach, then the authorizer checks them.
//   - PATCH: the device's owner, or device:attach or node:admin.
//   - DELETE: the device's owner (always), the lease's lessee, or
//     device:attach or node:admin.
func RegisterRemoteDeviceRoutes(mux *http.ServeMux, mgr *remotedev.Manager, policy func(context.Context) (auth.Principal, *auth.PolicyEngine)) {
	if mgr == nil {
		return
	}
	mux.Handle("GET /v1/remote-devices/connect", withoutDeadlines(http.HandlerFunc(handleRemoteDeviceConnect(mgr))))
	mux.HandleFunc("GET /v1/remote-devices", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, remoteDeviceList{Devices: mgr.List()})
	})
	mux.HandleFunc("POST /v1/remote-devices/{id}/lease", handleRemoteDeviceLease(mgr, policy))
	mux.HandleFunc("PATCH /v1/remote-devices/{id}/lease", handleRemoteDeviceExtend(mgr, policy))
	mux.HandleFunc("DELETE /v1/remote-devices/{id}/lease", func(w http.ResponseWriter, r *http.Request) {
		if err := mgr.UnleaseIf(r.Context(), r.PathValue("id"), mayEndLease(r.Context(), policy)); err != nil {
			writeRemoteDeviceError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

// callerHas reports whether the authenticated caller holds one of caps. Without
// a policy, or a policy without nexus rules (where the acl rules already
// decided), every caller holds every capability, as everywhere else in Nexus.
func callerHas(ctx context.Context, policy func(context.Context) (auth.Principal, *auth.PolicyEngine), caller auth.Principal, caps ...string) bool {
	var pe *auth.PolicyEngine
	if policy != nil {
		_, pe = policy(ctx)
	}
	if !pe.HasNexusRules() {
		return true
	}
	for _, c := range caps {
		if allowed, _ := pe.CheckCapability(caller, c); allowed {
			return true
		}
	}
	return false
}

// mayExtendLease returns the check of who may extend a lease: the device's
// owner, device:attach or node:admin. Calls without an authenticated caller
// may extend any lease.
func mayExtendLease(ctx context.Context, policy func(context.Context) (auth.Principal, *auth.PolicyEngine)) func(owner string) bool {
	caller, ok := auth.CallerFromContext(ctx)
	if !ok {
		return nil
	}
	return func(owner string) bool {
		return caller.Subject == owner || callerHas(ctx, policy, caller, "device:attach", "node:admin")
	}
}

// parseExpiry parses an optional RFC 3339 expires_at.
func parseExpiry(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, errors.New("expires_at: an RFC 3339 time")
	}
	return t, nil
}

// readJSONBody decodes an optional JSON body into v; it answers and returns
// false on error.
func readJSONBody(w http.ResponseWriter, r *http.Request, v any) bool {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read body: "+err.Error())
		return false
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, v); err != nil {
			writeJSONError(w, http.StatusBadRequest, "body: "+err.Error())
			return false
		}
	}
	return true
}

func handleRemoteDeviceExtend(mgr *remotedev.Manager, policy func(context.Context) (auth.Principal, *auth.PolicyEngine)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body remoteDeviceExtendBody
		if !readJSONBody(w, r, &body) {
			return
		}
		if body.TTLSec < 0 {
			writeJSONError(w, http.StatusBadRequest, "ttl_sec must be positive")
			return
		}
		exp, err := parseExpiry(body.ExpiresAt)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		l, err := mgr.ExtendIf(r.Context(), remotedev.ExtendRequest{DeviceID: r.PathValue("id"), LeaseID: strings.TrimSpace(body.LeaseID),
			TTL: time.Duration(body.TTLSec) * time.Second, ExpiresAt: exp}, mayExtendLease(r.Context(), policy))
		if err != nil {
			writeRemoteDeviceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, leaseResponse(l))
	}
}

// mayEndLease returns the check of who may end a lease. Calls without an
// authenticated caller (no authentication, loopback, cluster peers) may end
// any lease.
func mayEndLease(ctx context.Context, policy func(context.Context) (auth.Principal, *auth.PolicyEngine)) func(owner, lessee string) bool {
	caller, ok := auth.CallerFromContext(ctx)
	if !ok {
		return nil
	}
	return func(owner, lessee string) bool {
		if caller.Subject == owner || (lessee != "" && caller.Subject == lessee) {
			return true
		}
		return callerHas(ctx, policy, caller, "device:attach", "node:admin")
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

func handleRemoteDeviceLease(mgr *remotedev.Manager, policy func(context.Context) (auth.Principal, *auth.PolicyEngine)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body remoteDeviceLeaseBody
		if !readJSONBody(w, r, &body) {
			return
		}
		if body.TTLSec < 0 {
			writeJSONError(w, http.StatusBadRequest, "ttl_sec must be positive")
			return
		}
		exp, err := parseExpiry(body.ExpiresAt)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		req := remotedev.LeaseRequest{DeviceID: r.PathValue("id"), VMRef: strings.TrimSpace(body.VMID), JobID: strings.TrimSpace(body.JobID),
			TTL: time.Duration(body.TTLSec) * time.Second, ExpiresAt: exp, CallerAuthorization: r.Header.Get("Authorization")}
		if p, ok := auth.PrincipalFromContext(r.Context()); ok {
			req.Lessee = p.Subject
		}
		// An OIDC bearer caller is checked by the authorizer through its own
		// Authorization header. Any other authenticated caller (mTLS, API key) is
		// named as the principal instead, so the authorizer never checks this
		// daemon's identity, and a Nexus API key never leaves Nexus.
		caller, authed := auth.CallerFromContext(r.Context())
		if authed && caller.AuthMethod != "oidc" {
			req.Principal, req.CallerAuthorization = caller.Subject, ""
		}
		if authed {
			// The device's owner lends it without device:use; anyone else
			// needs device:use or device:attach (the policy layer no longer
			// checks this route) and then the authorizer.
			if d, ok := mgr.Get(req.DeviceID); ok && caller.Subject != "" && d.Owner == caller.Subject {
				req.OwnerLend = caller.Subject
			} else if !callerHas(r.Context(), policy, caller, "device:use", "device:attach") {
				writeJSONError(w, http.StatusForbidden, "leasing a device needs device:use or device:attach, or owning it")
				return
			}
		}
		l, err := mgr.Lease(r.Context(), req)
		if err != nil {
			writeRemoteDeviceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, leaseResponse(l))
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
