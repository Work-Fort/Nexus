// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

var remoteDeviceUpgrader = websocket.Upgrader{
	CheckOrigin:     func(*http.Request) bool { return true },
	ReadBufferSize:  64 << 10,
	WriteBufferSize: 64 << 10,
}

// rfc3339 formats t as RFC 3339 in UTC; the zero time is empty.
func rfc3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// RemoteDeviceLeaseProto is l as its workfort.nexus.v1.RemoteDeviceLease
// message, the answer of POST and PATCH /v1/remote-devices/{id}/lease.
func RemoteDeviceLeaseProto(l domain.RemoteDeviceLease) *nexusv1.RemoteDeviceLease {
	return remotedev.LeaseProto(l)
}

// RemoteDeviceListProto is devices as the workfort.nexus.v1.RemoteDeviceList
// answer of GET /v1/remote-devices.
func RemoteDeviceListProto(devices []domain.RemoteDevice) *nexusv1.RemoteDeviceList {
	out := &nexusv1.RemoteDeviceList{Devices: make([]*nexusv1.RemoteDevice, 0, len(devices))}
	for _, d := range devices {
		m := &nexusv1.RemoteDevice{Id: d.ID, Kind: d.Kind, Serial: d.Serial, Label: d.Label, Owner: d.Owner, ConnectedAt: rfc3339(d.ConnectedAt), Busy: d.Busy, SessionOnly: d.SessionOnly}
		if d.Lease != nil {
			m.Lease = RemoteDeviceLeaseProto(*d.Lease)
		}
		out.Devices = append(out.Devices, m)
	}
	return out
}

// writeProto answers m encoded with Proto's wire helpers (snake_case names).
func writeProto(w http.ResponseWriter, status int, m proto.Message) {
	b, err := wire.Marshal(m)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// RegisterRemoteDeviceRoutes mounts the remote device bridge on mux:
//
//	GET    /v1/remote-devices/connect      the client's reverse tunnel (WebSocket)
//	GET    /v1/remote-devices              connected devices and their leases
//	POST   /v1/remote-devices/{id}/lease   a standalone lease
//	PATCH  /v1/remote-devices/{id}/lease   extend (or shorten) a lease
//	DELETE /v1/remote-devices/{id}/lease   end a lease
//	GET    /v1/remote-devices/{id}/session-grants   who may use a session-only device
//	PUT    /v1/remote-devices/{id}/session-grants   replace that list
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
//   - session-grants: the device's owner only.
func RegisterRemoteDeviceRoutes(mux *http.ServeMux, mgr *remotedev.Manager, policy func(context.Context) (domain.Principal, domain.AppPolicy)) {
	RegisterClusterRemoteDeviceRoutes(mux, mgr, policy, nil)
}

// RegisterClusterRemoteDeviceRoutes is RegisterRemoteDeviceRoutes for a
// cluster node: with peers set, GET /v1/remote-devices merges the devices of
// every reachable peer, and the peer-only POST /v1/peer/remote-devices/query
// serves this node's own devices to the other nodes.
func RegisterClusterRemoteDeviceRoutes(mux *http.ServeMux, mgr *remotedev.Manager, policy func(context.Context) (domain.Principal, domain.AppPolicy), peers RemoteDevicePeers) {
	registerRemoteDeviceRoutes(mux, mgr, policy, peers, nil, nil)
}

// RegisterClusterRemoteDeviceRoutesWithBridges is RegisterClusterRemoteDeviceRoutes
// plus the peer-only routes that bind cross-node leases: the device node's
// confirm, stream and lease-ended routes and, with host and vms set, the VM
// host's resolve-vm and bridges routes.
func RegisterClusterRemoteDeviceRoutesWithBridges(mux *http.ServeMux, mgr *remotedev.Manager, policy func(context.Context) (domain.Principal, domain.AppPolicy), peers RemoteDevicePeers, host *remotedev.BridgeHost, vms RemoteDeviceVMs) {
	registerRemoteDeviceRoutes(mux, mgr, policy, peers, host, vms)
}

func registerRemoteDeviceRoutes(mux *http.ServeMux, mgr *remotedev.Manager, policy func(context.Context) (domain.Principal, domain.AppPolicy), peers RemoteDevicePeers, host *remotedev.BridgeHost, vms RemoteDeviceVMs) {
	if mgr == nil {
		return
	}
	mux.Handle("GET /v1/remote-devices/connect", withoutDeadlines(http.HandlerFunc(handleRemoteDeviceConnect(mgr))))
	mux.HandleFunc("GET /v1/remote-devices", func(w http.ResponseWriter, r *http.Request) {
		if peers == nil {
			writeProto(w, http.StatusOK, RemoteDeviceListProto(mgr.List()))
			return
		}
		if list, active, err := replicatedRemoteDeviceList(r.Context(), policy, peers); active || err != nil {
			if err != nil {
				writeJSONError(w, http.StatusServiceUnavailable, err.Error())
				return
			}
			writeProto(w, http.StatusOK, list)
			return
		}
		writeProto(w, http.StatusOK, listClusterRemoteDevices(r.Context(), mgr, peers, publicCallerIdentity(r.Context(), peers)))
	})
	selfID := func() string {
		if peers == nil {
			return ""
		}
		return peers.SelfID()
	}
	mux.HandleFunc("POST /v1/peer/remote-devices/query", handlePeerRemoteDeviceQuery(mgr, policy, selfID))
	mux.HandleFunc("POST /v1/remote-devices/{id}/lease", handleRemoteDeviceLease(mgr, policy, peers))
	mux.HandleFunc("PATCH /v1/remote-devices/{id}/lease", handleRemoteDeviceExtend(mgr, policy, peers))
	mux.HandleFunc("DELETE /v1/remote-devices/{id}/lease", handleRemoteDeviceUnlease(mgr, policy, peers))
	mux.HandleFunc("POST /v1/peer/remote-devices/{id}/lease", handlePeerRemoteDeviceLease(mgr, policy))
	mux.HandleFunc("POST /v1/peer/remote-devices/{id}/attach", handlePeerRemoteDeviceAttach(mgr, policy))
	mux.HandleFunc("GET /v1/remote-devices/{id}/session-grants", handleGetSessionGrants(mgr, peers))
	mux.HandleFunc("PUT /v1/remote-devices/{id}/session-grants", handlePutSessionGrants(mgr, peers))
	mux.HandleFunc("POST /v1/peer/remote-devices/{id}/session-grants/query", handlePeerGetSessionGrants(mgr))
	mux.HandleFunc("PUT /v1/peer/remote-devices/{id}/session-grants", handlePeerPutSessionGrants(mgr))
	// PATCH and DELETE /v1/peer/remote-devices/{id}/lease share their shape
	// with the bridge routes (bridges/{lease_id}, leases/{lease_id}), which
	// ServeMux refuses to register side by side. Device IDs are never
	// "bridges" or "leases".
	extend := handlePeerRemoteDeviceExtend(mgr, policy)
	unlease := handlePeerRemoteDeviceUnlease(mgr, policy)
	var bridgeUpdate, bridgeDelete http.HandlerFunc
	if host != nil && vms != nil {
		bridgeUpdate, bridgeDelete = handlePeerBridgeUpdate(host, vms), handlePeerBridgeDelete(host)
		mux.HandleFunc("POST /v1/peer/remote-devices/resolve-vm", handlePeerResolveVM(vms))
		mux.HandleFunc("POST /v1/peer/remote-devices/bridges", handlePeerBridgeCreate(host, vms))
	}
	leaseEnded := handlePeerLeaseEnded(mgr)
	mux.HandleFunc("POST /v1/peer/remote-devices/leases/{lease_id}/confirm", handlePeerLeaseConfirm(mgr))
	mux.Handle("GET /v1/peer/remote-devices/leases/{lease_id}/stream", withoutDeadlines(http.HandlerFunc(handlePeerLeaseStream(mgr))))
	// The bridge contract routes share their shape with these: two sub-muxes
	// hold them apart, and one pattern per method picks the sub-mux by the
	// first segment.
	leaseSub, bridgeSub := http.NewServeMux(), http.NewServeMux()
	leaseSub.HandleFunc("PATCH /v1/peer/remote-devices/{id}/lease", extend)
	leaseSub.HandleFunc("DELETE /v1/peer/remote-devices/{id}/lease", unlease)
	if bridgeUpdate != nil {
		bridgeSub.HandleFunc("PATCH /v1/peer/remote-devices/bridges/{lease_id}", bridgeUpdate)
		bridgeSub.HandleFunc("DELETE /v1/peer/remote-devices/bridges/{lease_id}", bridgeDelete)
	}
	bridgeSub.HandleFunc("DELETE /v1/peer/remote-devices/leases/{lease_id}", leaseEnded)
	dispatch := func(w http.ResponseWriter, r *http.Request) {
		switch r.PathValue("first") {
		case "bridges", "leases":
			bridgeSub.ServeHTTP(w, r)
		default:
			leaseSub.ServeHTTP(w, r)
		}
	}
	mux.HandleFunc("PATCH /v1/peer/remote-devices/{first}/{second}", dispatch)
	mux.HandleFunc("DELETE /v1/peer/remote-devices/{first}/{second}", dispatch)
}

// callerHas reports whether the authenticated caller holds one of caps. Without
// a policy, or a policy without nexus rules (where the acl rules already
// decided), every caller holds every capability, as everywhere else in Nexus.
func callerHas(ctx context.Context, policy func(context.Context) (domain.Principal, domain.AppPolicy), caller auth.Principal, caps ...string) bool {
	var pe *auth.PolicyEngine
	if policy != nil {
		_, bound := policy(ctx)
		pe = auth.EngineOf(bound)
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
func mayExtendLease(ctx context.Context, policy func(context.Context) (domain.Principal, domain.AppPolicy)) func(owner string) bool {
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

// readProtoBody decodes an optional JSON body into m with its generated Proto
// type (Proto's wire helpers: snake_case or lowerCamelCase names, unknown
// fields ignored); it answers and returns false on error.
func readProtoBody(w http.ResponseWriter, r *http.Request, m proto.Message) bool {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read body: "+err.Error())
		return false
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := wire.Unmarshal(raw, m); err != nil {
			writeJSONError(w, http.StatusBadRequest, "body: "+err.Error())
			return false
		}
	}
	return true
}

func handleRemoteDeviceExtend(mgr *remotedev.Manager, policy func(context.Context) (domain.Principal, domain.AppPolicy), peers RemoteDevicePeers) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body nexusv1.ExtendRemoteDeviceLeaseRequest
		if !readProtoBody(w, r, &body) {
			return
		}
		id := r.PathValue("id")
		// The ingress node refuses a body naming no valid duration before
		// resolving or forwarding to the device's node.
		if _, err := validateExtendBody(&body, time.Now()); err != nil {
			writeRemoteDeviceErrorFor(w, id, err)
			return
		}
		if peers != nil {
			owner, ok := resolveForPublic(w, r, mgr, peers, id)
			if !ok {
				return
			}
			if !owner.Local {
				rec := owner.Record
				if body.GetLeaseId() != "" && body.GetLeaseId() != rec.GetActiveLeaseId() {
					writeJSONError(w, http.StatusConflict, fmt.Sprintf("lease %s is no longer the lease on %s", body.GetLeaseId(), id))
					return
				}
				if rec.GetActiveLeaseId() == "" {
					if rec.GetDevice().GetLease() != nil {
						writeJSONError(w, http.StatusForbidden, fmt.Sprintf("not permitted to change the lease on remote device %s", id))
						return
					}
					writeJSONError(w, http.StatusNotFound, fmt.Sprintf("remote device %s holds no lease", id))
					return
				}
				forwardToOwner(w, r, peers, owner.NodeID, http.MethodPatch, "/v1/peer/remote-devices/"+url.PathEscape(id)+"/lease",
					&nexusv1.PeerExtendRemoteDeviceLeaseRequest{Caller: publicCallerIdentity(r.Context(), peers), Request: &body,
						ExpectedLeaseId: rec.GetActiveLeaseId(), ExpectedLeaseGeneration: rec.GetActiveLeaseGeneration(),
						ExpectedRegistrationEpoch: rec.GetRegistrationEpoch()}, &nexusv1.RemoteDeviceLease{})
				return
			}
		}
		l, err := extendRemoteDeviceLease(r.Context(), mgr, policy, id, &body, 0)
		if err != nil {
			writeRemoteDeviceErrorFor(w, id, err)
			return
		}
		writeProto(w, http.StatusOK, RemoteDeviceLeaseProto(l))
	}
}

// validateExtendBody checks that an extend body names exactly one duration:
// ttl_sec > 0, an expires_at in the future, or until_revoked. It returns the
// parsed deadline.
func validateExtendBody(body *nexusv1.ExtendRemoteDeviceLeaseRequest, now time.Time) (time.Time, error) {
	if body.GetTtlSec() < 0 {
		return time.Time{}, fmt.Errorf("ttl_sec must be positive: %w", domain.ErrValidation)
	}
	exp, err := parseExpiry(body.GetExpiresAt())
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %w", err, domain.ErrValidation)
	}
	set := 0
	if body.GetTtlSec() > 0 {
		set++
	}
	if !exp.IsZero() {
		set++
	}
	if body.GetUntilRevoked() {
		set++
	}
	switch {
	case set == 0:
		return time.Time{}, fmt.Errorf("ttl_sec, expires_at or until_revoked: required: %w", domain.ErrValidation)
	case set > 1:
		return time.Time{}, fmt.Errorf("ttl_sec, expires_at and until_revoked: give exactly one: %w", domain.ErrValidation)
	case !exp.IsZero() && !exp.After(now):
		return time.Time{}, fmt.Errorf("expires_at: must be in the future: %w", domain.ErrValidation)
	}
	return exp, nil
}

// extendRemoteDeviceLease extends device id's lease for the caller in ctx;
// generation, when set, fences the lease.
func extendRemoteDeviceLease(ctx context.Context, mgr *remotedev.Manager, policy func(context.Context) (domain.Principal, domain.AppPolicy), id string, body *nexusv1.ExtendRemoteDeviceLeaseRequest, generation uint64) (domain.RemoteDeviceLease, error) {
	exp, err := validateExtendBody(body, time.Now())
	if err != nil {
		return domain.RemoteDeviceLease{}, err
	}
	return mgr.ExtendIf(ctx, remotedev.ExtendRequest{DeviceID: id, LeaseID: strings.TrimSpace(body.LeaseId), Generation: generation,
		TTL: time.Duration(body.TtlSec) * time.Second, ExpiresAt: exp, UntilRevoked: body.UntilRevoked}, mayExtendLease(ctx, policy))
}

func handleRemoteDeviceUnlease(mgr *remotedev.Manager, policy func(context.Context) (domain.Principal, domain.AppPolicy), peers RemoteDevicePeers) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if peers != nil {
			owner, ok := resolveForPublic(w, r, mgr, peers, id)
			if !ok {
				return
			}
			if !owner.Local {
				rec := owner.Record
				if rec.GetActiveLeaseId() == "" {
					if rec.GetDevice().GetLease() != nil {
						writeJSONError(w, http.StatusForbidden, fmt.Sprintf("not permitted to change the lease on remote device %s", id))
						return
					}
					writeJSONError(w, http.StatusNotFound, fmt.Sprintf("remote device %s holds no lease", id))
					return
				}
				// Bodyless DELETE targets the lease current at lookup.
				forwardToOwner(w, r, peers, owner.NodeID, http.MethodDelete, "/v1/peer/remote-devices/"+url.PathEscape(id)+"/lease",
					&nexusv1.PeerUnleaseRemoteDeviceRequest{Caller: publicCallerIdentity(r.Context(), peers),
						LeaseId: rec.GetActiveLeaseId(), LeaseGeneration: rec.GetActiveLeaseGeneration(), Reason: "released",
						ExpectedRegistrationEpoch: rec.GetRegistrationEpoch()}, nil)
				return
			}
		}
		if err := mgr.UnleaseIf(r.Context(), id, mayEndLease(r.Context(), policy)); err != nil {
			writeRemoteDeviceErrorFor(w, id, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// mayEndLease returns the check of who may end a lease. Calls without an
// authenticated caller (no authentication, loopback, cluster peers) may end
// any lease.
func mayEndLease(ctx context.Context, policy func(context.Context) (domain.Principal, domain.AppPolicy)) func(owner, lessee string) bool {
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

func handleRemoteDeviceLease(mgr *remotedev.Manager, policy func(context.Context) (domain.Principal, domain.AppPolicy), peers RemoteDevicePeers) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body nexusv1.LeaseRemoteDeviceRequest
		if !readProtoBody(w, r, &body) {
			return
		}
		id := r.PathValue("id")
		if peers != nil {
			owner, ok := resolveForPublic(w, r, mgr, peers, id)
			if !ok {
				return
			}
			if !owner.Local {
				fwd := &nexusv1.PeerLeaseRemoteDeviceRequest{Caller: publicCallerIdentity(r.Context(), peers), Request: &body,
					ExpectedRegistrationEpoch: owner.Record.GetRegistrationEpoch()}
				if p, ok := auth.PrincipalFromContext(r.Context()); ok && p.IsOIDC() {
					// Only for the device node's authorizer; never logged or stored.
					fwd.OidcAuthorization = r.Header.Get("Authorization")
				}
				forwardToOwner(w, r, peers, owner.NodeID, http.MethodPost, "/v1/peer/remote-devices/"+url.PathEscape(id)+"/lease", fwd, &nexusv1.RemoteDeviceLease{})
				return
			}
		}
		l, err := leaseRemoteDevice(r.Context(), mgr, policy, id, &body, r.Header.Get("Authorization"))
		if err != nil {
			writeRemoteDeviceErrorFor(w, id, err)
			return
		}
		writeProto(w, http.StatusOK, RemoteDeviceLeaseProto(l))
	}
}

// leaseRemoteDevice grants a standalone lease on device id to the caller in
// ctx. authorization is the caller's own Authorization header (OIDC only).
func leaseRemoteDevice(ctx context.Context, mgr *remotedev.Manager, policy func(context.Context) (domain.Principal, domain.AppPolicy), id string, body *nexusv1.LeaseRemoteDeviceRequest, authorization string) (domain.RemoteDeviceLease, error) {
	if body.TtlSec < 0 {
		return domain.RemoteDeviceLease{}, fmt.Errorf("ttl_sec must be positive: %w", domain.ErrValidation)
	}
	exp, err := parseExpiry(body.ExpiresAt)
	if err != nil {
		return domain.RemoteDeviceLease{}, fmt.Errorf("%w: %w", err, domain.ErrValidation)
	}
	req := remotedev.LeaseRequest{DeviceID: id, VMRef: strings.TrimSpace(body.VmId), JobID: strings.TrimSpace(body.JobId),
		TTL: time.Duration(body.TtlSec) * time.Second, ExpiresAt: exp, UntilRevoked: body.UntilRevoked, CallerAuthorization: authorization}
	if p, ok := auth.PrincipalFromContext(ctx); ok {
		req.Lessee = p.Subject
	}
	// An OIDC bearer caller is checked by the authorizer through its own
	// Authorization header. Any other authenticated caller (mTLS, API key) is
	// named as the principal instead, so the authorizer never checks this
	// daemon's identity, and a Nexus API key never leaves Nexus.
	caller, authed := auth.CallerFromContext(ctx)
	if authed && caller.AuthMethod != "oidc" {
		req.Principal, req.CallerAuthorization = caller.Subject, ""
	}
	if authed {
		// The device's owner lends it without device:use; anyone else
		// needs device:use or device:attach (the policy layer no longer
		// checks this route) and then the authorizer.
		if d, ok := mgr.Get(req.DeviceID); ok && caller.Subject != "" && d.Owner == caller.Subject {
			req.OwnerLend = caller.Subject
		} else if !callerHas(ctx, policy, caller, "device:use", "device:attach") {
			return domain.RemoteDeviceLease{}, fmt.Errorf("leasing a device needs device:use or device:attach, or owning it: %w", domain.ErrForbidden)
		}
	}
	return mgr.Lease(ctx, req)
}

// RemoteDeviceStatus is the HTTP status of a remote device lease error.
func RemoteDeviceStatus(err error) int {
	var denied *domain.RemoteDeviceDeniedError
	switch {
	case errors.Is(err, domain.ErrRemoteDeviceNotFound), errors.Is(err, domain.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, domain.ErrRemoteDeviceLeased), errors.Is(err, remotedev.ErrStaleGeneration), errors.Is(err, remotedev.ErrStaleEpoch):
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
