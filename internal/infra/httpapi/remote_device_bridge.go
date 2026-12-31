// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// RemoteDeviceVMs is the VM host's view of its VMs for cross-node remote
// device bridges.
type RemoteDeviceVMs interface {
	// ResolveLive resolves ref (ID or name) to a running VM's live instance.
	// It answers remotedev.ErrBridgeVMNotFound for a missing or stopped VM.
	ResolveLive(ctx context.Context, ref string) (remotedev.BridgeVM, error)
	// MayUse reports whether caller may use vm (live VM authorization).
	MayUse(ctx context.Context, caller auth.Principal, vm remotedev.BridgeVM) bool
}

// RemoteDevicePeerStreams opens lease-bound WebSocket streams to peers.
type RemoteDevicePeerStreams interface {
	DialPeerWebSocket(ctx context.Context, peer, path string) (*websocket.Conn, error)
}

// Typed peer error codes used below.
const (
	rdpValidation   = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VALIDATION
	rdpUnauthorized = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAUTHORIZED_PEER
	rdpForbidden    = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_FORBIDDEN
	rdpInvalidToken = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_INVALID_TOKEN
	rdpVMNotFound   = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VM_NOT_FOUND
	rdpLeaseMissing = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_LEASE_NOT_FOUND
	rdpStale        = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_STALE_GENERATION
	rdpInstance     = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VM_INSTANCE_MISMATCH
	rdpExpired      = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_EXPIRED
	rdpAmbiguous    = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_AMBIGUOUS_DEVICE
	rdpUnavailable  = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAVAILABLE
)

// relayedCaller validates a caller forwarded through the device node to the
// VM host. Unlike PrincipalFromCaller it does not pin origin_node_id to the
// transport peer: in a C -> A -> B chain the origin is C while the transport
// is A; the VM host pins device_node_id to the transport instead.
func relayedCaller(r *http.Request, c *nexusv1.PeerCallerIdentity) (auth.Principal, nexusv1.RemoteDevicePeerErrorCode, error) {
	if c == nil {
		return auth.Principal{}, rdpForbidden, fmt.Errorf("%w: caller is required", errForwardedCaller)
	}
	transport, _ := peerTransport(r)
	return principalFromCaller(c, transport, false)
}

// bridgeErrorCode maps a BridgeHost or Manager error to its peer error code.
func bridgeErrorCode(err error) nexusv1.RemoteDevicePeerErrorCode {
	switch {
	case errors.Is(err, remotedev.ErrBridgeUnauthorizedPeer), errors.Is(err, remotedev.ErrRemoteUnauthorizedPeer):
		return rdpUnauthorized
	case errors.Is(err, remotedev.ErrBridgeInvalidToken), errors.Is(err, remotedev.ErrRemoteInvalidToken):
		return rdpInvalidToken
	case errors.Is(err, remotedev.ErrBridgeStaleGeneration), errors.Is(err, remotedev.ErrStaleGeneration):
		return rdpStale
	case errors.Is(err, remotedev.ErrBridgeVMInstance), errors.Is(err, remotedev.ErrRemoteMismatch):
		return rdpInstance
	case errors.Is(err, remotedev.ErrBridgeVMNotFound):
		return rdpVMNotFound
	case errors.Is(err, remotedev.ErrBridgeLeaseNotFound), errors.Is(err, domain.ErrNotFound):
		return rdpLeaseMissing
	case errors.Is(err, remotedev.ErrBridgeExpired), errors.Is(err, remotedev.ErrRemoteExpired), errors.Is(err, remotedev.ErrRemotePending):
		return rdpExpired
	case errors.Is(err, remotedev.ErrBridgeValidation), errors.Is(err, domain.ErrValidation):
		return rdpValidation
	case errors.Is(err, remotedev.ErrBridgeConfirmRefused):
		return rdpExpired
	}
	return rdpUnavailable
}

func parseOptionalTime(s string) (time.Time, error) {
	if strings.TrimSpace(s) == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339Nano, s)
}

func formatOptionalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// missingPeerField names the first empty required field, or "".
func missingPeerField(fields ...any) string {
	for i := 0; i+1 < len(fields); i += 2 {
		name := fields[i].(string)
		switch v := fields[i+1].(type) {
		case string:
			if strings.TrimSpace(v) == "" {
				return name
			}
		case uint64:
			if v == 0 {
				return name
			}
		}
	}
	return ""
}

// requirePeerFields answers 400 VALIDATION naming the first missing field.
func requirePeerFields(w http.ResponseWriter, fields ...any) bool {
	if f := missingPeerField(fields...); f != "" {
		writePeerError(w, rdpValidation, f+" is required")
		return false
	}
	return true
}

// peerTransportID authenticates r as a cluster peer and returns its node ID
// ("" when the transport names none), answering 403 otherwise.
func peerTransportID(w http.ResponseWriter, r *http.Request) (string, bool) {
	p, ok := peerTransport(r)
	if !ok {
		writePeerError(w, rdpUnauthorized, "cluster peer authentication required")
		return "", false
	}
	return transportPeerID(p), true
}

func handlePeerResolveVM(vms RemoteDeviceVMs) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req nexusv1.ResolveRemoteDevicePeerVmRequest
		if !readPeerBody(w, r, &req) {
			return
		}
		tid, ok := peerTransportID(w, r)
		if !ok {
			return
		}
		if req.GetDeviceNodeId() == "" || (tid != "" && req.GetDeviceNodeId() != tid) {
			writePeerError(w, rdpUnauthorized, "device_node_id is not the transport peer")
			return
		}
		caller, code, err := relayedCaller(r, req.GetCaller())
		if err != nil {
			writePeerError(w, code, err.Error())
			return
		}
		vm, err := vms.ResolveLive(r.Context(), req.GetVmRef())
		if err != nil {
			writePeerError(w, rdpVMNotFound, fmt.Sprintf("vm %s not found", req.GetVmRef()))
			return
		}
		if !vms.MayUse(r.Context(), caller, vm) {
			writePeerError(w, rdpForbidden, "caller may not use this vm")
			return
		}
		writeProto(w, http.StatusOK, &nexusv1.ResolveRemoteDevicePeerVmResponse{VmId: vm.ID, VmInstanceId: vm.InstanceID, VmOwner: vm.Owner, VmNodeId: selfIDFromVMs(vms)})
	}
}

// selfIDFromVMs returns the VM host's node ID when vms knows it.
func selfIDFromVMs(vms RemoteDeviceVMs) string {
	if s, ok := vms.(interface{ SelfID() string }); ok {
		return s.SelfID()
	}
	return ""
}

// createTimePreparedRun resolves (vmID, instanceID) to a VM run this node
// is creating (prepared, not yet live) for a create-time attach. Only the
// attach this node originated may bind it (an interactive hot-lend from
// another node never sees a prepared run: it falls through to the live
// lookup, which fails closed), and, when the create named a caller, only
// for that exact caller: another caller is forbidden.
func createTimePreparedRun(host *remotedev.BridgeHost, vms RemoteDeviceVMs, relayed *nexusv1.PeerCallerIdentity, caller auth.Principal, vmID, instanceID string) (vm remotedev.BridgeVM, ok, forbidden bool) {
	prep, found := host.PreparedVM(vmID, instanceID)
	if !found {
		return remotedev.BridgeVM{}, false, false
	}
	self := selfIDFromVMs(vms)
	if self == "" || relayed.GetOriginNodeId() != self {
		return remotedev.BridgeVM{}, false, false
	}
	if prep.CallerSubject != "" && caller.Subject != prep.CallerSubject {
		return remotedev.BridgeVM{}, false, true
	}
	return prep, true, false
}

func handlePeerBridgeCreate(host *remotedev.BridgeHost, vms RemoteDeviceVMs) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req nexusv1.CreateRemoteDevicePeerBridgeRequest
		if !readPeerBody(w, r, &req) {
			return
		}
		tid, ok := peerTransportID(w, r)
		if !ok {
			return
		}
		if !requirePeerFields(w, "device_node_id", req.GetDeviceNodeId(), "lease_id", req.GetLeaseId(), "lease_generation", req.GetLeaseGeneration(),
			"device_id", req.GetDeviceId(), "bridge_token", req.GetBridgeToken()) {
			return
		}
		target, err := resolvePeerTarget(req.GetVmId(), req.GetVmInstanceId(), req.GetTarget())
		if err != nil {
			writePeerError(w, rdpValidation, err.Error())
			return
		}
		if tid != "" && req.GetDeviceNodeId() != tid {
			writePeerError(w, rdpUnauthorized, "device_node_id is not the transport peer")
			return
		}
		caller, standing, code, err := bridgeCaller(r, host, vms, req.GetCaller(), remotedev.StandingAttach{DeviceNodeID: req.GetDeviceNodeId(),
			DeviceID: req.GetDeviceId(), VMID: target.VMID, VMInstanceID: target.VMInstanceID})
		if err != nil {
			writePeerError(w, code, err.Error())
			return
		}
		exp, err := parseOptionalTime(req.GetExpiresAt())
		if err != nil {
			writePeerError(w, rdpValidation, "invalid expires_at")
			return
		}
		if req.GetUntilRevoked() && !exp.IsZero() {
			writePeerError(w, rdpValidation, "expires_at and until_revoked: give one")
			return
		}
		if target.isJob() {
			// A job attempt is bridged only while this node holds its own
			// prepared reservation for it (created by its own job start,
			// which already authorized the worker); BridgeHost refuses
			// anything else, and never binds on a shared host address.
			key, inst := target.hostKey()
			spec := remotedev.BridgeSpec{LeaseID: req.GetLeaseId(), Generation: req.GetLeaseGeneration(), DeviceID: req.GetDeviceId(), DeviceNodeID: req.GetDeviceNodeId(),
				VMID: key, VMInstanceID: inst, BridgeToken: req.GetBridgeToken(), ExpiresAt: exp, UntilRevoked: req.GetUntilRevoked(), DeviceKind: req.GetDeviceKind()}
			endpoint, err := host.Create(r.Context(), spec, tid)
			if err != nil {
				writePeerError(w, bridgeErrorCode(err), err.Error())
				return
			}
			got, _, _ := host.Get(spec.LeaseID)
			writeProto(w, http.StatusOK, &nexusv1.CreateRemoteDevicePeerBridgeResponse{LeaseId: spec.LeaseID, LeaseGeneration: spec.Generation,
				Endpoint: endpoint, ExpiresAt: formatOptionalTime(got.ExpiresAt)})
			return
		}
		if prep, ok, forbidden := createTimePreparedRun(host, vms, req.GetCaller(), caller, target.VMID, target.VMInstanceID); forbidden {
			writePeerError(w, rdpForbidden, "caller did not create this vm run")
			return
		} else if ok {
			// A VM run this node is creating (not yet live), for the
			// create-time attach this node originated.
			spec := remotedev.BridgeSpec{LeaseID: req.GetLeaseId(), Generation: req.GetLeaseGeneration(), DeviceID: req.GetDeviceId(), DeviceNodeID: req.GetDeviceNodeId(),
				VMID: prep.ID, VMInstanceID: prep.InstanceID, BridgeToken: req.GetBridgeToken(), ExpiresAt: exp, UntilRevoked: req.GetUntilRevoked(),
				DeviceKind: req.GetDeviceKind()}
			endpoint, err := host.Create(r.Context(), spec, tid)
			if err != nil {
				writePeerError(w, bridgeErrorCode(err), err.Error())
				return
			}
			got, _, _ := host.Get(spec.LeaseID)
			writeProto(w, http.StatusOK, &nexusv1.CreateRemoteDevicePeerBridgeResponse{LeaseId: spec.LeaseID, LeaseGeneration: spec.Generation, VmId: prep.ID,
				VmInstanceId: prep.InstanceID, VmOwner: prep.Owner, Endpoint: endpoint, ExpiresAt: formatOptionalTime(got.ExpiresAt)})
			return
		}
		vm, err := vms.ResolveLive(r.Context(), target.VMID)
		if err != nil {
			writePeerError(w, rdpVMNotFound, fmt.Sprintf("vm %s not found", target.VMID))
			return
		}
		if target.VMID != vm.ID {
			// A name or other reference instead of the canonical VM ID.
			writePeerError(w, rdpValidation, "vm_id must be the canonical vm id")
			return
		}
		if !standing && !vms.MayUse(r.Context(), caller, vm) {
			writePeerError(w, rdpForbidden, "caller may not use this vm")
			return
		}
		spec := remotedev.BridgeSpec{LeaseID: req.GetLeaseId(), Generation: req.GetLeaseGeneration(), DeviceID: req.GetDeviceId(), DeviceNodeID: req.GetDeviceNodeId(),
			VMID: target.VMID, VMInstanceID: target.VMInstanceID, BridgeToken: req.GetBridgeToken(), ExpiresAt: exp, UntilRevoked: req.GetUntilRevoked(),
			DeviceKind: req.GetDeviceKind(), Shared: standing}
		endpoint, err := host.Create(r.Context(), spec, tid)
		if err != nil {
			writePeerError(w, bridgeErrorCode(err), err.Error())
			return
		}
		got, _, _ := host.Get(spec.LeaseID)
		writeProto(w, http.StatusOK, &nexusv1.CreateRemoteDevicePeerBridgeResponse{LeaseId: spec.LeaseID, LeaseGeneration: spec.Generation, VmId: vm.ID,
			VmInstanceId: vm.InstanceID, VmOwner: vm.Owner, Endpoint: endpoint, ExpiresAt: formatOptionalTime(got.ExpiresAt)})
	}
}

func handlePeerBridgeUpdate(host *remotedev.BridgeHost, vms RemoteDeviceVMs) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req nexusv1.UpdateRemoteDevicePeerBridgeRequest
		if !readPeerBody(w, r, &req) {
			return
		}
		tid, ok := peerTransportID(w, r)
		if !ok {
			return
		}
		if !requirePeerFields(w, "lease_generation", req.GetLeaseGeneration()) {
			return
		}
		target, err := resolvePeerTarget(req.GetVmId(), req.GetVmInstanceId(), req.GetTarget())
		if err != nil {
			writePeerError(w, rdpValidation, err.Error())
			return
		}
		leaseID := r.PathValue("lease_id")
		cur, _, found := host.Get(leaseID)
		if !found {
			writePeerError(w, rdpLeaseMissing, "bridge lease not found")
			return
		}
		if tid != "" && tid != cur.DeviceNodeID {
			writePeerError(w, rdpUnauthorized, "not the lease's device node")
			return
		}
		caller, standing, code, err := bridgeCaller(r, host, vms, req.GetCaller(), remotedev.StandingAttach{DeviceNodeID: cur.DeviceNodeID,
			DeviceID: cur.DeviceID, VMID: cur.VMID, VMInstanceID: cur.VMInstanceID})
		if err != nil {
			writePeerError(w, code, err.Error())
			return
		}
		exp, err := parseOptionalTime(req.GetExpiresAt())
		if err != nil {
			writePeerError(w, rdpValidation, "invalid expires_at")
			return
		}
		key, inst := target.hostKey()
		if target.isJob() != remotedev.IsJobBridgeKey(cur.VMID) {
			writePeerError(w, rdpInstance, "lease target kind mismatch")
			return
		}
		prepared := false
		if !target.isJob() {
			_, ok, forbidden := createTimePreparedRun(host, vms, req.GetCaller(), caller, cur.VMID, cur.VMInstanceID)
			if forbidden {
				writePeerError(w, rdpForbidden, "caller did not create this vm run")
				return
			}
			// A prepared run's extension is checked by BridgeHost against
			// the run this node still has prepared.
			prepared = ok
		}
		if !target.isJob() && !prepared {
			vm, err := vms.ResolveLive(r.Context(), cur.VMID)
			if err != nil || vm.InstanceID != cur.VMInstanceID {
				writePeerError(w, rdpInstance, "vm instance changed")
				return
			}
			// Extension rechecks the caller's live VM authorization.
			if !standing && !vms.MayUse(r.Context(), caller, vm) {
				writePeerError(w, rdpForbidden, "caller may no longer use this vm")
				return
			}
		}
		// A job attempt's extension is checked by BridgeHost against the
		// attempt this node still runs (or has prepared).
		if req.GetUntilRevoked() && !exp.IsZero() {
			writePeerError(w, rdpValidation, "expires_at and until_revoked: give one")
			return
		}
		spec, err := host.UpdateDuration(r.Context(), leaseID, req.GetLeaseGeneration(), key, inst, exp, req.GetUntilRevoked(), tid)
		if err != nil {
			writePeerError(w, bridgeErrorCode(err), err.Error())
			return
		}
		writeProto(w, http.StatusOK, &nexusv1.UpdateRemoteDevicePeerBridgeResponse{LeaseId: leaseID, LeaseGeneration: spec.Generation, VmInstanceId: spec.VMInstanceID,
			ExpiresAt: formatOptionalTime(spec.ExpiresAt), UntilRevoked: spec.UntilRevoked && spec.ExpiresAt.IsZero()})
	}
}

func handlePeerBridgeDelete(host *remotedev.BridgeHost) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req nexusv1.DeleteRemoteDevicePeerBridgeRequest
		if !readPeerBody(w, r, &req) {
			return
		}
		tid, ok := peerTransportID(w, r)
		if !ok {
			return
		}
		if !requirePeerFields(w, "lease_generation", req.GetLeaseGeneration()) {
			return
		}
		target, err := resolvePeerTarget(req.GetVmId(), req.GetVmInstanceId(), req.GetTarget())
		if err != nil {
			writePeerError(w, rdpValidation, err.Error())
			return
		}
		key, inst := target.hostKey()
		if err := host.Delete(r.Context(), r.PathValue("lease_id"), req.GetLeaseGeneration(), key, inst, tid, req.GetReason()); err != nil {
			writePeerError(w, bridgeErrorCode(err), err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// handlePeerLeaseConfirm serves the device node's /confirm. A pinned,
// token-validated call with a negative lease decision answers 200 with
// active: false and a typed error.
func handlePeerLeaseConfirm(mgr *remotedev.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req nexusv1.ConfirmRemoteDevicePeerLeaseRequest
		if !readPeerBody(w, r, &req) {
			return
		}
		tid, ok := peerTransportID(w, r)
		if !ok {
			return
		}
		if !requirePeerFields(w, "vm_node_id", req.GetVmNodeId(), "device_id", req.GetDeviceId(),
			"lease_generation", req.GetLeaseGeneration(), "bridge_token", req.GetBridgeToken()) {
			return
		}
		target, err := resolvePeerTarget(req.GetVmId(), req.GetVmInstanceId(), req.GetTarget())
		if err != nil {
			writePeerError(w, rdpValidation, err.Error())
			return
		}
		leaseID := r.PathValue("lease_id")
		exp, err := mgr.ConfirmRemote(remotedev.RemoteCheck{LeaseID: leaseID, Generation: req.GetLeaseGeneration(), DeviceID: req.GetDeviceId(),
			VMID: target.VMID, VMInstanceID: target.VMInstanceID, JobID: target.JobID, AttemptID: target.AttemptID,
			VMNodeID: req.GetVmNodeId(), BridgeToken: req.GetBridgeToken()}, tid)
		if err != nil {
			code := bridgeErrorCode(err)
			if code == rdpUnauthorized || code == rdpInvalidToken {
				writePeerError(w, code, err.Error())
				return
			}
			writeProto(w, http.StatusOK, &nexusv1.ConfirmRemoteDevicePeerLeaseResponse{Active: false,
				Error: &nexusv1.RemoteDevicePeerError{Code: code, Message: err.Error(), LeaseId: leaseID, LeaseGeneration: req.GetLeaseGeneration()}})
			return
		}
		// committed is true only once a create-time attach was durably
		// committed in the ledger and is unexpired; active alone proves
		// only the reservation.
		writeProto(w, http.StatusOK, &nexusv1.ConfirmRemoteDevicePeerLeaseResponse{Active: true, ExpiresAt: formatOptionalTime(exp),
			Committed: mgr.AttachLedger().Committed(leaseID)})
	}
}

func handlePeerLeaseEnded(mgr *remotedev.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req nexusv1.NotifyRemoteDevicePeerLeaseEndedRequest
		if !readPeerBody(w, r, &req) {
			return
		}
		tid, ok := peerTransportID(w, r)
		if !ok {
			return
		}
		if !requirePeerFields(w, "lease_generation", req.GetLeaseGeneration(), "bridge_token", req.GetBridgeToken()) {
			return
		}
		target, err := resolvePeerTarget(req.GetVmId(), req.GetVmInstanceId(), req.GetTarget())
		if err != nil {
			writePeerError(w, rdpValidation, err.Error())
			return
		}
		err = mgr.RemoteEnded(remotedev.RemoteCheck{LeaseID: r.PathValue("lease_id"), Generation: req.GetLeaseGeneration(), VMID: target.VMID,
			VMInstanceID: target.VMInstanceID, JobID: target.JobID, AttemptID: target.AttemptID, BridgeToken: req.GetBridgeToken()}, tid, req.GetReason())
		if err != nil {
			writePeerError(w, bridgeErrorCode(err), err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

var peerStreamUpgrader = websocket.Upgrader{
	ReadBufferSize:  32 << 10,
	WriteBufferSize: 32 << 10,
	// Peers are authenticated by the transport, not by Origin.
	CheckOrigin: func(*http.Request) bool { return true },
}

// handlePeerLeaseStream serves the device node's lease-bound stream: a typed
// JSON open handshake, then raw device bytes in binary frames. After the
// upgrade every refusal is a typed RemoteDevicePeerStreamOpenResponse frame.
func handlePeerLeaseStream(mgr *remotedev.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tid, ok := peerTransportID(w, r)
		if !ok {
			return
		}
		ws, err := peerStreamUpgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		refuse := func(code nexusv1.RemoteDevicePeerErrorCode, msg string) {
			b, _ := wire.Marshal(&nexusv1.RemoteDevicePeerStreamOpenResponse{Ok: false, Error: &nexusv1.RemoteDevicePeerError{Code: code, Message: msg}})
			_ = ws.WriteMessage(websocket.TextMessage, b)
			_ = ws.Close()
		}
		_ = ws.SetReadDeadline(time.Now().Add(10 * time.Second))
		typ, data, err := ws.ReadMessage()
		if err != nil || typ != websocket.TextMessage {
			refuse(rdpValidation, "expected a stream open request")
			return
		}
		var open nexusv1.RemoteDevicePeerStreamOpenRequest
		if err := wire.Unmarshal(data, &open); err != nil {
			refuse(rdpValidation, "invalid RemoteDevicePeerStreamOpenRequest")
			return
		}
		if open.GetLeaseId() != r.PathValue("lease_id") {
			refuse(rdpValidation, "lease_id does not match the route")
			return
		}
		// vm_id and vm_instance_id are checked against the lease's own target
		// in AttachRemoteStream: empty only for a job attempt, never a wildcard.
		if f := missingPeerField("vm_node_id", open.GetVmNodeId(), "device_id", open.GetDeviceId(),
			"lease_generation", open.GetLeaseGeneration(), "bridge_token", open.GetBridgeToken()); f != "" {
			refuse(rdpValidation, f+" is required")
			return
		}
		run, err := mgr.AttachRemoteStream(remotedev.RemoteCheck{LeaseID: open.GetLeaseId(), Generation: open.GetLeaseGeneration(), DeviceID: open.GetDeviceId(),
			VMID: open.GetVmId(), VMInstanceID: open.GetVmInstanceId(), VMNodeID: open.GetVmNodeId(), BridgeToken: open.GetBridgeToken()}, tid)
		if err != nil {
			refuse(bridgeErrorCode(err), err.Error())
			return
		}
		_ = ws.SetReadDeadline(time.Time{})
		b, _ := wire.Marshal(&nexusv1.RemoteDevicePeerStreamOpenResponse{Ok: true})
		if err := ws.WriteMessage(websocket.TextMessage, b); err != nil {
			_ = ws.Close()
			return
		}
		run(newWSConn(ws))
	}
}

// wsConn carries raw bytes over binary WebSocket frames as a net.Conn.
type wsConn struct {
	ws   *websocket.Conn
	rmu  sync.Mutex
	wmu  sync.Mutex
	rbuf []byte
}

func newWSConn(ws *websocket.Conn) *wsConn { return &wsConn{ws: ws} }

func (c *wsConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.rbuf) == 0 {
		typ, data, err := c.ws.ReadMessage()
		if err != nil {
			return 0, io.EOF
		}
		if typ == websocket.BinaryMessage {
			c.rbuf = data
		}
	}
	n := copy(p, c.rbuf)
	c.rbuf = c.rbuf[n:]
	return n, nil
}

func (c *wsConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := c.ws.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsConn) Close() error         { return c.ws.Close() }
func (c *wsConn) LocalAddr() net.Addr  { return c.ws.LocalAddr() }
func (c *wsConn) RemoteAddr() net.Addr { return c.ws.RemoteAddr() }
func (c *wsConn) SetDeadline(t time.Time) error {
	_ = c.ws.SetReadDeadline(t)
	return c.ws.SetWriteDeadline(t)
}
func (c *wsConn) SetReadDeadline(t time.Time) error  { return c.ws.SetReadDeadline(t) }
func (c *wsConn) SetWriteDeadline(t time.Time) error { return c.ws.SetWriteDeadline(t) }

// callPeerProto sends m to peer's path and decodes a 2xx answer into out (nil
// to ignore it). A non-2xx answer is decoded as a RemoteDevicePeerError.
func callPeerProto(ctx context.Context, peers RemoteDevicePeers, peer, method, path string, m, out proto.Message) error {
	body, err := wire.Marshal(m)
	if err != nil {
		return err
	}
	resp, status, err := peers.CallPeer(ctx, peer, method, path, body)
	if err != nil {
		return fmt.Errorf("%w: peer %s: %v", domain.ErrUnavailable, peer, err)
	}
	if status < 200 || status > 299 {
		var pe nexusv1.RemoteDevicePeerError
		if wire.Unmarshal(resp, &pe) == nil && pe.GetCode() != 0 {
			return &PeerError{Status: status, Err: &pe}
		}
		return fmt.Errorf("%w: peer %s answered %d", domain.ErrUnavailable, peer, status)
	}
	if out != nil && len(resp) > 0 {
		if err := wire.Unmarshal(resp, out); err != nil {
			return fmt.Errorf("%w: peer %s: invalid answer", domain.ErrUnavailable, peer)
		}
	}
	return nil
}

// PeerError is a typed error a peer answered.
type PeerError struct {
	Status int
	Err    *nexusv1.RemoteDevicePeerError
}

func (e *PeerError) Error() string {
	return fmt.Sprintf("peer refused (%s): %s", e.Err.GetCode(), e.Err.GetMessage())
}

// Unwrap maps the peer's code onto the local errors.
func (e *PeerError) Unwrap() error {
	switch e.Err.GetCode() {
	case rdpStale:
		return remotedev.ErrStaleGeneration
	case rdpForbidden, rdpUnauthorized, rdpInvalidToken:
		return domain.ErrForbidden
	case rdpVMNotFound, rdpLeaseMissing:
		return domain.ErrNotFound
	case rdpValidation:
		return domain.ErrValidation
	case rdpInstance, rdpExpired, rdpAmbiguous:
		return domain.ErrConflict
	}
	return domain.ErrUnavailable
}

// PeerRemoteBridge is the device node's remotedev.RemoteBridge and
// remotedev.RemoteVMResolver over the peer routes.
type PeerRemoteBridge struct {
	Peers RemoteDevicePeers
	// Caller returns the sanitized caller of ctx.
	Caller func(ctx context.Context) *nexusv1.PeerCallerIdentity
}

// ResolveVM finds the node running ref. When the cluster's replicated
// placement records ref, only its owner node is asked, with the canonical VM
// ID; an unreachable, refusing or VM-less owner fails closed and the name is
// never rebound on another node. Without a record it asks every peer. Exactly
// one may run it: none is domain.ErrNotFound, several is a conflict, and an
// unreachable peer fails closed with domain.ErrUnavailable.
func (b *PeerRemoteBridge) ResolveVM(ctx context.Context, ref string) (*remotedev.RemoteVMTarget, error) {
	caller := b.Caller(ctx)
	self := b.Peers.SelfID()
	if owners, ok := b.Peers.(RemoteDeviceVMOwners); ok {
		if canonicalID, owner, found := owners.ResolveVMOwner(ref); found {
			return b.resolveVMOn(ctx, caller, self, owner, canonicalID)
		}
	}
	var hits []*remotedev.RemoteVMTarget
	var unreachable error
	for _, peer := range otherPeers(b.Peers) {
		var resp nexusv1.ResolveRemoteDevicePeerVmResponse
		err := callPeerProto(ctx, b.Peers, peer, http.MethodPost, "/v1/peer/remote-devices/resolve-vm",
			&nexusv1.ResolveRemoteDevicePeerVmRequest{Caller: caller, VmRef: ref, DeviceNodeId: self}, &resp)
		var pe *PeerError
		switch {
		case errors.As(err, &pe) && pe.Err.GetCode() == rdpVMNotFound:
			continue
		case errors.As(err, &pe):
			return nil, err
		case err != nil:
			unreachable = err
			continue
		}
		hits = append(hits, &remotedev.RemoteVMTarget{NodeID: peer, VMID: resp.GetVmId(), InstanceID: resp.GetVmInstanceId(), Owner: resp.GetVmOwner(), Caller: caller})
	}
	switch {
	case len(hits) > 1:
		return nil, fmt.Errorf("vm %s is claimed by more than one node: %w", ref, domain.ErrConflict)
	case unreachable != nil:
		return nil, fmt.Errorf("vm %s: a cluster node could not be asked: %w", ref, unreachable)
	case len(hits) == 0:
		return nil, fmt.Errorf("vm %s not found: %w", ref, domain.ErrNotFound)
	}
	return hits[0], nil
}

// resolveVMOn asks only owner, the recorded host of canonicalID, for it.
func (b *PeerRemoteBridge) resolveVMOn(ctx context.Context, caller *nexusv1.PeerCallerIdentity, self, owner, canonicalID string) (*remotedev.RemoteVMTarget, error) {
	if owner == self {
		// This node's own VM was already looked up locally and is not live.
		return nil, fmt.Errorf("vm %s not found: %w", canonicalID, domain.ErrNotFound)
	}
	var resp nexusv1.ResolveRemoteDevicePeerVmResponse
	if err := callPeerProto(ctx, b.Peers, owner, http.MethodPost, "/v1/peer/remote-devices/resolve-vm",
		&nexusv1.ResolveRemoteDevicePeerVmRequest{Caller: caller, VmRef: canonicalID, DeviceNodeId: self}, &resp); err != nil {
		return nil, fmt.Errorf("vm %s on node %s: %w", canonicalID, owner, err)
	}
	if resp.GetVmId() != canonicalID || resp.GetVmInstanceId() == "" {
		return nil, fmt.Errorf("vm %s: node %s answered another or no live instance: %w", canonicalID, owner, domain.ErrNotFound)
	}
	return &remotedev.RemoteVMTarget{NodeID: owner, VMID: resp.GetVmId(), InstanceID: resp.GetVmInstanceId(), Owner: resp.GetVmOwner(), Caller: caller}, nil
}

// Bind implements remotedev.RemoteBridge.
func (b *PeerRemoteBridge) Bind(ctx context.Context, rb remotedev.RemoteBind) (string, error) {
	var resp nexusv1.CreateRemoteDevicePeerBridgeResponse
	vmID, inst, tgt := bindWireTarget(rb)
	err := callPeerProto(ctx, b.Peers, rb.VMNodeID, http.MethodPost, "/v1/peer/remote-devices/bridges", &nexusv1.CreateRemoteDevicePeerBridgeRequest{
		LeaseId: rb.LeaseID, LeaseGeneration: rb.Generation, DeviceId: rb.DeviceID, DeviceKind: rb.DeviceKind, DeviceSerial: rb.DeviceSerial,
		DeviceOwner: rb.DeviceOwner, VmId: vmID, VmInstanceId: inst, Target: tgt, DeviceNodeId: b.Peers.SelfID(), BridgeToken: rb.BridgeToken,
		ExpiresAt: formatOptionalTime(rb.ExpiresAt), UntilRevoked: rb.UntilRevoked && rb.ExpiresAt.IsZero(), Caller: rb.Caller,
	}, &resp)
	if err != nil {
		return "", err
	}
	if resp.GetLeaseId() != rb.LeaseID || resp.GetLeaseGeneration() != rb.Generation || resp.GetEndpoint() == "" {
		return "", fmt.Errorf("%w: vm host answered for another lease", domain.ErrUnavailable)
	}
	return resp.GetEndpoint(), nil
}

// Update implements remotedev.RemoteBridge.
func (b *PeerRemoteBridge) Update(ctx context.Context, rb remotedev.RemoteBind, exp time.Time, caller *nexusv1.PeerCallerIdentity) error {
	if caller == nil {
		caller = b.Caller(ctx)
	}
	vmID, inst, tgt := bindWireTarget(rb)
	return callPeerProto(ctx, b.Peers, rb.VMNodeID, http.MethodPatch, "/v1/peer/remote-devices/bridges/"+url.PathEscape(rb.LeaseID),
		&nexusv1.UpdateRemoteDevicePeerBridgeRequest{LeaseGeneration: rb.Generation, VmId: vmID, VmInstanceId: inst, Target: tgt,
			ExpiresAt: formatOptionalTime(exp), UntilRevoked: rb.UntilRevoked && exp.IsZero(), Caller: caller}, nil)
}

// Unbind implements remotedev.RemoteBridge.
func (b *PeerRemoteBridge) Unbind(ctx context.Context, rb remotedev.RemoteBind, reason string) {
	vmID, inst, tgt := bindWireTarget(rb)
	_ = callPeerProto(ctx, b.Peers, rb.VMNodeID, http.MethodDelete, "/v1/peer/remote-devices/bridges/"+url.PathEscape(rb.LeaseID),
		&nexusv1.DeleteRemoteDevicePeerBridgeRequest{LeaseGeneration: rb.Generation, VmId: vmID, VmInstanceId: inst, Target: tgt, Reason: reason}, nil)
}

// UnbindVerified implements remotedev.VerifiedUnbinder: only a 204 No Content answer counts as
// verified teardown; a bare 404 or 409, any other status or a transport error is an error.
func (b *PeerRemoteBridge) UnbindVerified(ctx context.Context, rb remotedev.RemoteBind, reason string) error {
	vmID, inst, tgt := bindWireTarget(rb)
	body, err := wire.Marshal(&nexusv1.DeleteRemoteDevicePeerBridgeRequest{LeaseGeneration: rb.Generation, VmId: vmID,
		VmInstanceId: inst, Target: tgt, Reason: reason})
	if err != nil {
		return err
	}
	resp, status, err := b.Peers.CallPeer(ctx, rb.VMNodeID, http.MethodDelete, "/v1/peer/remote-devices/bridges/"+url.PathEscape(rb.LeaseID), body)
	if err != nil {
		return fmt.Errorf("%w: peer %s: %v", domain.ErrUnavailable, rb.VMNodeID, err)
	}
	if status == http.StatusNoContent {
		return nil
	}
	var pe nexusv1.RemoteDevicePeerError
	if wire.Unmarshal(resp, &pe) == nil && pe.GetCode() != 0 {
		return &PeerError{Status: status, Err: &pe}
	}
	return fmt.Errorf("%w: peer %s answered %d, not a verified teardown", domain.ErrUnavailable, rb.VMNodeID, status)
}

// PeerBridgeHostClient is the VM host's side of the peer calls a BridgeHost
// makes to device nodes: confirm, stream open and lease-ended.
type PeerBridgeHostClient struct {
	Peers   RemoteDevicePeers
	Streams RemoteDevicePeerStreams
}

// Confirm implements BridgeHostOptions.Confirm. Any non-2xx, invalid answer
// or active: false forbids binding.
func (c *PeerBridgeHostClient) Confirm(ctx context.Context, s remotedev.BridgeSpec) (bool, time.Time, error) {
	var resp nexusv1.ConfirmRemoteDevicePeerLeaseResponse
	vmID, inst, tgt := specWireTarget(s)
	err := callPeerProto(ctx, c.Peers, s.DeviceNodeID, http.MethodPost, "/v1/peer/remote-devices/leases/"+url.PathEscape(s.LeaseID)+"/confirm",
		&nexusv1.ConfirmRemoteDevicePeerLeaseRequest{LeaseGeneration: s.Generation, DeviceId: s.DeviceID, VmId: vmID, VmInstanceId: inst, Target: tgt,
			VmNodeId: c.Peers.SelfID(), BridgeToken: s.BridgeToken}, &resp)
	if err != nil {
		return false, time.Time{}, err
	}
	if !resp.GetActive() {
		return false, time.Time{}, fmt.Errorf("device node refused: %s", resp.GetError().GetMessage())
	}
	exp, err := parseOptionalTime(resp.GetExpiresAt())
	if err != nil {
		return false, time.Time{}, err
	}
	return true, exp, nil
}

// ConfirmCommitted implements BridgeHostOptions.ConfirmCommitted: true only
// when the device node answers active AND committed.
func (c *PeerBridgeHostClient) ConfirmCommitted(ctx context.Context, s remotedev.BridgeSpec) (bool, error) {
	var resp nexusv1.ConfirmRemoteDevicePeerLeaseResponse
	vmID, inst, tgt := specWireTarget(s)
	err := callPeerProto(ctx, c.Peers, s.DeviceNodeID, http.MethodPost, "/v1/peer/remote-devices/leases/"+url.PathEscape(s.LeaseID)+"/confirm",
		&nexusv1.ConfirmRemoteDevicePeerLeaseRequest{LeaseGeneration: s.Generation, DeviceId: s.DeviceID, VmId: vmID, VmInstanceId: inst, Target: tgt,
			VmNodeId: c.Peers.SelfID(), BridgeToken: s.BridgeToken}, &resp)
	if err != nil {
		return false, err
	}
	return resp.GetActive() && resp.GetCommitted(), nil
}

// OpenStream implements BridgeHostOptions.OpenStream.
func (c *PeerBridgeHostClient) OpenStream(ctx context.Context, s remotedev.BridgeSpec) (io.ReadWriteCloser, error) {
	if c.Streams == nil {
		return nil, fmt.Errorf("%w: peer streams are not configured", domain.ErrUnavailable)
	}
	ws, err := c.Streams.DialPeerWebSocket(ctx, s.DeviceNodeID, "/v1/peer/remote-devices/leases/"+url.PathEscape(s.LeaseID)+"/stream")
	if err != nil {
		return nil, err
	}
	// A job attempt's stream names no VM: empty vm_id and vm_instance_id
	// are valid only for a job lease on the device node.
	vmID, inst := s.VMID, s.VMInstanceID
	if remotedev.IsJobBridgeKey(vmID) {
		vmID, inst = "", ""
	}
	b, err := wire.Marshal(&nexusv1.RemoteDevicePeerStreamOpenRequest{LeaseId: s.LeaseID, LeaseGeneration: s.Generation, DeviceId: s.DeviceID, VmId: vmID,
		VmInstanceId: inst, VmNodeId: c.Peers.SelfID(), BridgeToken: s.BridgeToken})
	if err == nil {
		err = ws.WriteMessage(websocket.TextMessage, b)
	}
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = ws.SetReadDeadline(dl)
	}
	typ, data, err := ws.ReadMessage()
	if err != nil || typ != websocket.TextMessage {
		_ = ws.Close()
		return nil, fmt.Errorf("%w: no stream open answer", domain.ErrUnavailable)
	}
	var resp nexusv1.RemoteDevicePeerStreamOpenResponse
	if err := wire.Unmarshal(data, &resp); err != nil || !resp.GetOk() {
		_ = ws.Close()
		return nil, fmt.Errorf("device node refused the stream: %s", resp.GetError().GetMessage())
	}
	_ = ws.SetReadDeadline(time.Time{})
	return newWSConn(ws), nil
}

// NotifyEnded implements BridgeHostOptions.NotifyEnded.
func (c *PeerBridgeHostClient) NotifyEnded(ctx context.Context, s remotedev.BridgeSpec, reason string) {
	vmID, inst, tgt := specWireTarget(s)
	_ = callPeerProto(ctx, c.Peers, s.DeviceNodeID, http.MethodDelete, "/v1/peer/remote-devices/leases/"+url.PathEscape(s.LeaseID),
		&nexusv1.NotifyRemoteDevicePeerLeaseEndedRequest{LeaseGeneration: s.Generation, VmId: vmID, VmInstanceId: inst, Target: tgt,
			BridgeToken: s.BridgeToken, Reason: reason}, nil)
}

// PolicyVMAccess is the live VM authorization rule for forwarded callers
// (#nexus-lead, wi_4e1918ab): with nexus policy rules, the caller must pass
// GET /v1/vms/{id} and the VM must be inside the caller's vm_scope for one of
// the VM-use capabilities. Without nexus rules every caller may.
func PolicyVMAccess(pe *auth.PolicyEngine, caller auth.Principal, vmID, owner string, tags []string) bool {
	if pe == nil || !pe.HasNexusRules() {
		return true
	}
	if ok, _ := pe.Evaluate(caller, http.MethodGet, "/v1/vms/"+vmID); !ok {
		return false
	}
	return pe.VMActionAccess(caller, "vm:launch", "vm:exec", "vm:read", "device:use", "device:attach", "node:admin").Allows(owner, slices.Clone(tags))
}

// PublicCallerIdentity is the sanitized forwarded identity of ctx's caller as
// this node forwards it (this node itself when auth is disabled or local).
func PublicCallerIdentity(ctx context.Context, peers RemoteDevicePeers) *nexusv1.PeerCallerIdentity {
	return publicCallerIdentity(ctx, peers)
}
