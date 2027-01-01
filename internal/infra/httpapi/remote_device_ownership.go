// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/Work-Fort/Nexus/internal/infra/consensus"
)

// Leader-side remote-device ownership routes (remote_device_peer.proto, "Ownership"):
//
//	POST /v1/peer/remote-devices/ownership/claim
//	POST /v1/peer/remote-devices/ownership/renew
//	POST /v1/peer/remote-devices/ownership/release
//	POST /v1/peer/remote-devices/ownership/lease-projection
//	POST /v1/peer/remote-devices/ownership/coverage
//
// Only cluster peers may call them; a witness is refused. owner_node_id (node_id on
// /coverage) is pinned to the authenticated transport peer. The routes are served by the Raft
// leader. A follower does not proxy them, because a proxy would replace the transport peer the
// leader pins the owner to: it answers 503 UNAVAILABLE and the caller retries at the leader.

// DefaultRemoteDeviceLiveness is the advisory liveness a claim or renew grants.
const DefaultRemoteDeviceLiveness = 90 * time.Second

// ownershipReadTimeout bounds the linearizable read after a commit.
const ownershipReadTimeout = 3 * time.Second

// ownershipProposeTimeout bounds a proposal; on quorum loss the call fails closed (503).
const ownershipProposeTimeout = 5 * time.Second

const (
	rdpAlreadyOwned      = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_ALREADY_OWNED
	rdpStaleEpoch        = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_STALE_REGISTRATION_EPOCH
	rdpRequestIDConflict = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_REQUEST_ID_CONFLICT
	rdpStaleProjection   = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_STALE_PROJECTION_REVISION
	rdpDeviceNotFoundOwn = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_DEVICE_NOT_FOUND
)

// RemoteDeviceOwnershipBackend is the replicated state the ownership routes act on.
type RemoteDeviceOwnershipBackend interface {
	// IsLeader reports whether this node is the Raft leader.
	IsLeader() bool
	// NodeRole returns the replicated role of a non-removed node.
	NodeRole(nodeID string) (consensus.NodeRole, bool)
	// Propose commits cmd and returns its own outcome (*consensus.ConflictError when refused).
	Propose(ctx context.Context, cmd consensus.CoordinationCommand) error
	// ReadRemoteDevice returns the ownership row after a linearizable read (ReadIndex and local
	// apply); it fails with consensus.ErrUnavailable when that cannot be confirmed.
	ReadRemoteDevice(ctx context.Context, key string) (consensus.ClusterRemoteDevice, bool, error)
}

// RaftOwnershipBackend adapts a RaftNode with a ClusterFSM.
type RaftOwnershipBackend struct{ Node *consensus.RaftNode }

// IsLeader implements RemoteDeviceOwnershipBackend.
func (b RaftOwnershipBackend) IsLeader() bool {
	_, _, leader := b.Node.LeaderAddr()
	return leader
}

// NodeRole implements RemoteDeviceOwnershipBackend.
func (b RaftOwnershipBackend) NodeRole(id string) (consensus.NodeRole, bool) {
	fsm := b.Node.ClusterFSM()
	if fsm == nil {
		return "", false
	}
	n, ok, err := fsm.Node(id)
	if err != nil || !ok || n.Removed {
		return "", false
	}
	return n.Role, true
}

// Propose implements RemoteDeviceOwnershipBackend.
func (b RaftOwnershipBackend) Propose(ctx context.Context, cmd consensus.CoordinationCommand) error {
	if cmd.RequestID == "" {
		cmd.RequestID = consensus.NewRequestID()
	}
	ctx, cancel := context.WithTimeout(ctx, ownershipProposeTimeout)
	defer cancel()
	return b.Node.ProposeChecked(ctx, cmd)
}

// ReadRemoteDevice implements RemoteDeviceOwnershipBackend.
func (b RaftOwnershipBackend) ReadRemoteDevice(ctx context.Context, key string) (consensus.ClusterRemoteDevice, bool, error) {
	fsm := b.Node.ClusterFSM()
	if fsm == nil {
		return consensus.ClusterRemoteDevice{}, false, consensus.ErrUnavailable
	}
	if _, err := b.Node.LinearizableRead(ctx, ownershipReadTimeout); err != nil {
		return consensus.ClusterRemoteDevice{}, false, err
	}
	return fsm.RemoteDevice(key)
}

// RemoteDeviceOwnershipRoutes serves the leader ownership routes.
type RemoteDeviceOwnershipRoutes struct {
	// Backend returns the current backend; nil (consensus not running yet) answers 503.
	Backend func() RemoteDeviceOwnershipBackend
	// Liveness is the advisory liveness granted by claim and renew (default
	// DefaultRemoteDeviceLiveness).
	Liveness time.Duration
	// Now is the clock (default time.Now).
	Now func() time.Time
}

// Register mounts the routes on mux.
func (o *RemoteDeviceOwnershipRoutes) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/peer/remote-devices/ownership/claim", o.claim)
	mux.HandleFunc("POST /v1/peer/remote-devices/ownership/renew", o.renew)
	mux.HandleFunc("POST /v1/peer/remote-devices/ownership/release", o.release)
	mux.HandleFunc("POST /v1/peer/remote-devices/ownership/lease-projection", o.leaseProjection)
	mux.HandleFunc("POST /v1/peer/remote-devices/ownership/coverage", o.coverage)
}

func (o *RemoteDeviceOwnershipRoutes) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func (o *RemoteDeviceOwnershipRoutes) liveness() time.Duration {
	if o.Liveness > 0 {
		return o.Liveness
	}
	return DefaultRemoteDeviceLiveness
}

// admit authenticates the transport peer, pins nodeID to it, refuses witnesses and requires a
// leader backend. It writes the error and returns nil when the call may not go on.
func (o *RemoteDeviceOwnershipRoutes) admit(w http.ResponseWriter, r *http.Request, nodeID, field string) RemoteDeviceOwnershipBackend {
	tid, ok := peerTransportID(w, r)
	if !ok {
		return nil
	}
	if nodeID == "" {
		writePeerError(w, rdpValidation, field+" is required")
		return nil
	}
	if tid != "" && nodeID != tid {
		writePeerError(w, rdpUnauthorized, field+" is not the transport peer")
		return nil
	}
	var be RemoteDeviceOwnershipBackend
	if o.Backend != nil {
		be = o.Backend()
	}
	if be == nil {
		writePeerError(w, rdpUnavailable, "cluster consensus is not running")
		return nil
	}
	role, known := be.NodeRole(nodeID)
	if !known {
		writePeerError(w, rdpUnauthorized, field+" is not a known cluster node")
		return nil
	}
	if role == consensus.RoleWitness {
		writePeerError(w, rdpUnauthorized, "witness nodes cannot own remote devices")
		return nil
	}
	if !be.IsLeader() {
		writePeerError(w, rdpUnavailable, "this node is not the raft leader")
		return nil
	}
	return be
}

// writeOwnershipError maps a proposal or read failure to its typed peer error.
func writeOwnershipError(w http.ResponseWriter, err error) {
	var ce *consensus.ConflictError
	if errors.As(err, &ce) {
		pe := &nexusv1.RemoteDevicePeerError{Message: ce.Error(), RegistrationEpoch: ce.Epoch}
		switch ce.Check {
		case consensus.CheckAlreadyOwned, consensus.CheckNotOwner:
			pe.Code = rdpAlreadyOwned
		case consensus.CheckEpochMismatch, consensus.CheckSessionMismatch, consensus.CheckNotActive:
			pe.Code = rdpStaleEpoch
		case consensus.CheckStaleProjectionRevision:
			pe.Code = rdpStaleProjection
		case consensus.CheckNotFound:
			pe.Code = rdpDeviceNotFoundOwn
		case consensus.CheckProposerMismatch:
			pe.Code = rdpUnauthorized
		default:
			pe.Code = rdpValidation
		}
		writeProto(w, RemoteDevicePeerStatus(pe.Code), pe)
		return
	}
	writePeerError(w, rdpUnavailable, fmt.Sprintf("ownership state unknown: %v", err))
}

func marshalPayload(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func rfc3339ms(ms int64) string {
	if ms == 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

// committedRow reads the row back after a commit with a linearizable read.
func committedRow(ctx context.Context, w http.ResponseWriter, be RemoteDeviceOwnershipBackend, key string) (consensus.ClusterRemoteDevice, bool) {
	row, ok, err := be.ReadRemoteDevice(ctx, key)
	if err != nil {
		writeOwnershipError(w, err)
		return row, false
	}
	if !ok {
		writePeerError(w, rdpUnavailable, "committed row not visible")
		return row, false
	}
	return row, true
}

func (o *RemoteDeviceOwnershipRoutes) claim(w http.ResponseWriter, r *http.Request) {
	var req nexusv1.ClaimRemoteDeviceOwnershipRequest
	if !readPeerBody(w, r, &req) {
		return
	}
	be := o.admit(w, r, req.GetOwnerNodeId(), "owner_node_id")
	if be == nil {
		return
	}
	if req.GetDeviceKey() == "" || req.GetDeviceId() == "" || req.GetSessionId() == "" ||
		req.GetSerial() == "" || req.GetKind() == "" || len(req.GetKind()) > 256 || len(req.GetSerial()) > 256 {
		writePeerError(w, rdpValidation, "device_key, device_id, session_id, kind and serial are required")
		return
	}
	var connected int64
	if s := req.GetConnectedAt(); s != "" {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			writePeerError(w, rdpValidation, "connected_at is not RFC 3339")
			return
		}
		connected = t.UnixMilli()
	}
	claim := consensus.RemoteDeviceClaim{
		DeviceKey: req.GetDeviceKey(), DeviceID: req.GetDeviceId(), OwnerNodeID: req.GetOwnerNodeId(),
		SessionID: req.GetSessionId(), ExpectedPrevEpoch: req.GetExpectedPrevEpoch(),
		LivenessExpiresAt: o.now().Add(o.liveness()).UnixMilli(),
		DeviceOwner:       req.GetDeviceOwner(), Kind: req.GetKind(), Serial: req.GetSerial(),
		Label: req.GetLabel(), Busy: req.GetBusy(), ConnectedAt: connected, SessionOnly: req.GetSessionOnly(),
	}
	cmd := consensus.CoordinationCommand{Op: consensus.OpClaimRemoteDevice, Key: claim.DeviceKey,
		NodeID: claim.OwnerNodeID, Payload: marshalPayload(claim)}
	if err := be.Propose(r.Context(), cmd); err != nil {
		writeOwnershipError(w, err)
		return
	}
	row, ok := committedRow(r.Context(), w, be, claim.DeviceKey)
	if !ok {
		return
	}
	if !row.Active || row.SessionID != claim.SessionID || row.OwnerNodeID != claim.OwnerNodeID {
		// A newer command overtook this one between commit and read.
		writePeerError(w, rdpStaleEpoch, "claim was superseded")
		return
	}
	writeProto(w, http.StatusOK, &nexusv1.ClaimRemoteDeviceOwnershipResponse{
		DeviceKey: row.DeviceKey, DeviceId: row.DeviceID, RegistrationEpoch: row.RegistrationEpoch,
		ProjectionRevision: row.ProjectionRevision, LivenessExpiresAt: rfc3339ms(row.LivenessExpiresAt),
	})
}

func refFrom(key, id, owner, session string, epoch uint64) consensus.RemoteDeviceRef {
	return consensus.RemoteDeviceRef{DeviceKey: key, DeviceID: id, OwnerNodeID: owner, SessionID: session,
		ExpectedRegistrationEpoch: epoch}
}

func validRef(w http.ResponseWriter, ref consensus.RemoteDeviceRef) bool {
	if ref.DeviceKey == "" || ref.DeviceID == "" || ref.SessionID == "" {
		writePeerError(w, rdpValidation, "device_key, device_id and session_id are required")
		return false
	}
	if ref.ExpectedRegistrationEpoch == 0 {
		writePeerError(w, rdpValidation, "expected_registration_epoch is required")
		return false
	}
	return true
}

func (o *RemoteDeviceOwnershipRoutes) renew(w http.ResponseWriter, r *http.Request) {
	var req nexusv1.RenewRemoteDeviceOwnershipRequest
	if !readPeerBody(w, r, &req) {
		return
	}
	be := o.admit(w, r, req.GetOwnerNodeId(), "owner_node_id")
	if be == nil {
		return
	}
	ref := refFrom(req.GetDeviceKey(), req.GetDeviceId(), req.GetOwnerNodeId(), req.GetSessionId(), req.GetExpectedRegistrationEpoch())
	if !validRef(w, ref) {
		return
	}
	p := consensus.RemoteDeviceRenew{RemoteDeviceRef: ref, LivenessExpiresAt: o.now().Add(o.liveness()).UnixMilli(),
		Set: true, Label: req.GetLabel(), Busy: req.GetBusy()}
	if err := be.Propose(r.Context(), consensus.CoordinationCommand{Op: consensus.OpRenewRemoteDevice,
		Key: ref.DeviceKey, NodeID: ref.OwnerNodeID, Payload: marshalPayload(p)}); err != nil {
		writeOwnershipError(w, err)
		return
	}
	row, ok := committedRow(r.Context(), w, be, ref.DeviceKey)
	if !ok {
		return
	}
	writeProto(w, http.StatusOK, &nexusv1.RenewRemoteDeviceOwnershipResponse{
		DeviceKey: row.DeviceKey, DeviceId: row.DeviceID, RegistrationEpoch: row.RegistrationEpoch,
		LivenessExpiresAt: rfc3339ms(row.LivenessExpiresAt),
	})
}

func (o *RemoteDeviceOwnershipRoutes) release(w http.ResponseWriter, r *http.Request) {
	var req nexusv1.ReleaseRemoteDeviceOwnershipRequest
	if !readPeerBody(w, r, &req) {
		return
	}
	be := o.admit(w, r, req.GetOwnerNodeId(), "owner_node_id")
	if be == nil {
		return
	}
	ref := refFrom(req.GetDeviceKey(), req.GetDeviceId(), req.GetOwnerNodeId(), req.GetSessionId(), req.GetExpectedRegistrationEpoch())
	if !validRef(w, ref) {
		return
	}
	if err := be.Propose(r.Context(), consensus.CoordinationCommand{Op: consensus.OpReleaseRemoteDevice,
		Key: ref.DeviceKey, NodeID: ref.OwnerNodeID, Payload: marshalPayload(ref)}); err != nil {
		writeOwnershipError(w, err)
		return
	}
	writeProto(w, http.StatusOK, &nexusv1.ReleaseRemoteDeviceOwnershipResponse{
		DeviceKey: ref.DeviceKey, DeviceId: ref.DeviceID, RegistrationEpoch: ref.ExpectedRegistrationEpoch, Released: true,
	})
}

func (o *RemoteDeviceOwnershipRoutes) leaseProjection(w http.ResponseWriter, r *http.Request) {
	var req nexusv1.SyncRemoteDeviceLeaseProjectionRequest
	if !readPeerBody(w, r, &req) {
		return
	}
	be := o.admit(w, r, req.GetOwnerNodeId(), "owner_node_id")
	if be == nil {
		return
	}
	ref := refFrom(req.GetDeviceKey(), req.GetDeviceId(), req.GetOwnerNodeId(), req.GetSessionId(), req.GetExpectedRegistrationEpoch())
	if !validRef(w, ref) {
		return
	}
	p := consensus.RemoteDeviceLeaseSync{RemoteDeviceRef: ref, ExpectedProjectionRevision: req.GetExpectedProjectionRevision()}
	if l := req.GetLease(); l != nil {
		b, err := protojson.Marshal(l)
		if err != nil {
			writePeerError(w, rdpValidation, "lease does not encode")
			return
		}
		p.Lease = b
	}
	if err := be.Propose(r.Context(), consensus.CoordinationCommand{Op: consensus.OpSyncRemoteDeviceLease,
		Key: ref.DeviceKey, NodeID: ref.OwnerNodeID, Payload: marshalPayload(p)}); err != nil {
		writeOwnershipError(w, err)
		return
	}
	writeProto(w, http.StatusOK, &nexusv1.SyncRemoteDeviceLeaseProjectionResponse{
		DeviceKey: ref.DeviceKey, DeviceId: ref.DeviceID, RegistrationEpoch: ref.ExpectedRegistrationEpoch,
		ProjectionRevision: p.ExpectedProjectionRevision + 1,
	})
}

func (o *RemoteDeviceOwnershipRoutes) coverage(w http.ResponseWriter, r *http.Request) {
	var req nexusv1.RecordRemoteDeviceCoverageRequest
	if !readPeerBody(w, r, &req) {
		return
	}
	be := o.admit(w, r, req.GetNodeId(), "node_id")
	if be == nil {
		return
	}
	if req.GetCutoverId() == "" || req.GetCoveredAtIndex() == 0 {
		writePeerError(w, rdpValidation, "cutover_id and covered_at_index are required")
		return
	}
	p := consensus.RemoteDeviceCoverage{NodeID: req.GetNodeId(), CutoverID: req.GetCutoverId(), CoveredAtIndex: req.GetCoveredAtIndex()}
	if err := be.Propose(r.Context(), consensus.CoordinationCommand{Op: consensus.OpRecordRemoteDeviceCoverage,
		Key: p.NodeID, NodeID: p.NodeID, Payload: marshalPayload(p)}); err != nil {
		writeOwnershipError(w, err)
		return
	}
	writeProto(w, http.StatusOK, &nexusv1.RecordRemoteDeviceCoverageResponse{
		NodeId: p.NodeID, CutoverId: p.CutoverID, CoveredAtIndex: p.CoveredAtIndex,
	})
}
