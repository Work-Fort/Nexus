// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Proto/wire"
)

// ErrOwnershipIndeterminate reports that an ownership call's outcome is unknown: the reply was
// lost and a linearizable read does not (yet) show the proposal's postcondition. The proposal
// may still commit later. Callers reconcile again (Reconcile*) instead of rolling back or
// retrying blindly against newer state. It wraps domain.ErrUnavailable.
var ErrOwnershipIndeterminate = fmt.Errorf("%w: remote device ownership outcome is indeterminate", domain.ErrUnavailable)

// PeerOwnershipClient is the owner node's client for the leader ownership routes. It calls the
// Raft leader directly over the peer transport (never through a follower, which would replace the
// transport peer the leader pins the owner to). When this node is the leader it serves the call
// in process with its own peer identity.
//
// A transport failure or lost reply is indeterminate: the client reconciles the exact
// (device_key, session_id, registration_epoch, projection_revision) with a linearizable read
// (ReadIndex and local apply) and reports the committed outcome, never assuming success or
// failure.
type PeerOwnershipClient struct {
	Peers RemoteDevicePeers
	// Leader returns the current Raft leader's node ID ("" while there is none).
	Leader func() string
	// Read returns the ownership row after a linearizable read; it fails with
	// consensus.ErrUnavailable when that cannot be confirmed.
	Read func(ctx context.Context, key string) (consensus.ClusterRemoteDevice, bool, error)
	// Local serves the ownership routes when this node is the leader.
	Local *RemoteDeviceOwnershipRoutes

	muxOnce sync.Once
	mux     *http.ServeMux
}

// NewRaftPeerOwnershipClient wires a client to a RaftNode and the local ownership routes.
func NewRaftPeerOwnershipClient(peers RemoteDevicePeers, node *consensus.RaftNode, local *RemoteDeviceOwnershipRoutes) *PeerOwnershipClient {
	be := RaftOwnershipBackend{Node: node}
	return &PeerOwnershipClient{
		Peers: peers,
		Leader: func() string {
			id, _, _ := node.LeaderAddr()
			return id
		},
		Read:  be.ReadRemoteDevice,
		Local: local,
	}
}

func (c *PeerOwnershipClient) call(ctx context.Context, route string, m, out proto.Message) error {
	leader := ""
	if c.Leader != nil {
		leader = c.Leader()
	}
	if leader == "" {
		return fmt.Errorf("%w: no raft leader", domain.ErrUnavailable)
	}
	path := "/v1/peer/remote-devices/ownership/" + route
	if leader != c.Peers.SelfID() {
		return callPeerProto(ctx, c.Peers, leader, http.MethodPost, path, m, out)
	}
	if c.Local == nil {
		return fmt.Errorf("%w: ownership routes are not served here", domain.ErrUnavailable)
	}
	c.muxOnce.Do(func() {
		mux := http.NewServeMux()
		c.Local.Register(mux)
		c.mux = mux
	})
	body, err := wire.Marshal(m)
	if err != nil {
		return err
	}
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, path, bytes.NewReader(body))
	r = r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{AuthMethod: "mtls", PeerID: c.Peers.SelfID(), Groups: []string{"cluster:peers"}}))
	w := httptest.NewRecorder()
	c.mux.ServeHTTP(w, r)
	if w.Code < 200 || w.Code > 299 {
		var pe nexusv1.RemoteDevicePeerError
		if wire.Unmarshal(w.Body.Bytes(), &pe) == nil && pe.GetCode() != 0 {
			return &PeerError{Status: w.Code, Err: &pe}
		}
		return fmt.Errorf("%w: local ownership route answered %d", domain.ErrUnavailable, w.Code)
	}
	if out != nil && w.Body.Len() > 0 {
		return wire.Unmarshal(w.Body.Bytes(), out)
	}
	return nil
}

// indeterminate reports whether err leaves the outcome unknown (anything but a typed refusal).
func indeterminate(err error) bool {
	var pe *PeerError
	if errors.As(err, &pe) {
		return pe.Err.GetCode() == rdpUnavailable
	}
	return err != nil
}

func (c *PeerOwnershipClient) read(ctx context.Context, key string) (consensus.ClusterRemoteDevice, bool, error) {
	if c.Read == nil {
		return consensus.ClusterRemoteDevice{}, false, ErrOwnershipIndeterminate
	}
	row, ok, err := c.Read(ctx, key)
	if err != nil {
		return row, ok, fmt.Errorf("%w: %v", ErrOwnershipIndeterminate, err)
	}
	return row, ok, nil
}

// Claim claims req's device for this node.
func (c *PeerOwnershipClient) Claim(ctx context.Context, req *nexusv1.ClaimRemoteDeviceOwnershipRequest) (*nexusv1.ClaimRemoteDeviceOwnershipResponse, error) {
	var out nexusv1.ClaimRemoteDeviceOwnershipResponse
	err := c.call(ctx, "claim", req, &out)
	if !indeterminate(err) {
		if err != nil {
			return nil, err
		}
		return &out, nil
	}
	return c.ReconcileClaim(ctx, req)
}

// ReconcileClaim reports whether req's claim committed, from a linearizable read.
func (c *PeerOwnershipClient) ReconcileClaim(ctx context.Context, req *nexusv1.ClaimRemoteDeviceOwnershipRequest) (*nexusv1.ClaimRemoteDeviceOwnershipResponse, error) {
	row, ok, err := c.read(ctx, req.GetDeviceKey())
	if err != nil {
		return nil, err
	}
	if ok && row.Active && row.SessionID == req.GetSessionId() && row.OwnerNodeID == req.GetOwnerNodeId() {
		return &nexusv1.ClaimRemoteDeviceOwnershipResponse{
			DeviceKey: row.DeviceKey, DeviceId: row.DeviceID, RegistrationEpoch: row.RegistrationEpoch,
			ProjectionRevision: row.ProjectionRevision, LivenessExpiresAt: rfc3339ms(row.LivenessExpiresAt),
		}, nil
	}
	if ok && row.RegistrationEpoch > req.GetExpectedPrevEpoch() {
		// Another claim took the epoch this one expected to advance: it can never commit.
		if row.Active && row.OwnerNodeID != req.GetOwnerNodeId() {
			return nil, &PeerError{Status: http.StatusConflict, Err: &nexusv1.RemoteDevicePeerError{
				Code: rdpAlreadyOwned, Message: "device is owned by another node", RegistrationEpoch: row.RegistrationEpoch}}
		}
		return nil, &PeerError{Status: http.StatusConflict, Err: &nexusv1.RemoteDevicePeerError{
			Code: rdpStaleEpoch, Message: "claim was superseded", RegistrationEpoch: row.RegistrationEpoch}}
	}
	return nil, ErrOwnershipIndeterminate
}

// Release releases req's session. It is called only after verified quiescence.
func (c *PeerOwnershipClient) Release(ctx context.Context, req *nexusv1.ReleaseRemoteDeviceOwnershipRequest) error {
	err := c.call(ctx, "release", req, nil)
	if !indeterminate(err) {
		return err
	}
	return c.ReconcileRelease(ctx, req)
}

// ReconcileRelease reports whether req's session no longer owns the device.
func (c *PeerOwnershipClient) ReconcileRelease(ctx context.Context, req *nexusv1.ReleaseRemoteDeviceOwnershipRequest) error {
	row, ok, err := c.read(ctx, req.GetDeviceKey())
	if err != nil {
		return err
	}
	if !ok || !row.Active || row.SessionID != req.GetSessionId() || row.RegistrationEpoch != req.GetExpectedRegistrationEpoch() {
		return nil
	}
	return ErrOwnershipIndeterminate
}

// Renew extends the session's advisory liveness. A lost reply is reported as indeterminate
// unless the read shows the session lost ownership; renewing again is safe.
func (c *PeerOwnershipClient) Renew(ctx context.Context, req *nexusv1.RenewRemoteDeviceOwnershipRequest) (*nexusv1.RenewRemoteDeviceOwnershipResponse, error) {
	var out nexusv1.RenewRemoteDeviceOwnershipResponse
	err := c.call(ctx, "renew", req, &out)
	if !indeterminate(err) {
		if err != nil {
			return nil, err
		}
		return &out, nil
	}
	row, ok, rerr := c.read(ctx, req.GetDeviceKey())
	if rerr != nil {
		return nil, rerr
	}
	if !ok || !row.Active || row.SessionID != req.GetSessionId() || row.RegistrationEpoch != req.GetExpectedRegistrationEpoch() {
		return nil, &PeerError{Status: http.StatusConflict, Err: &nexusv1.RemoteDevicePeerError{
			Code: rdpStaleEpoch, Message: "session no longer owns the device", RegistrationEpoch: row.RegistrationEpoch}}
	}
	return nil, ErrOwnershipIndeterminate
}

// SyncLeaseProjection replicates the caller-safe lease projection with projection_revision CAS.
// It returns the committed projection_revision.
func (c *PeerOwnershipClient) SyncLeaseProjection(ctx context.Context, req *nexusv1.SyncRemoteDeviceLeaseProjectionRequest) (uint64, error) {
	var out nexusv1.SyncRemoteDeviceLeaseProjectionResponse
	err := c.call(ctx, "lease-projection", req, &out)
	if !indeterminate(err) {
		if err != nil {
			return 0, err
		}
		return out.GetProjectionRevision(), nil
	}
	return c.ReconcileLeaseProjection(ctx, req)
}

// ReconcileLeaseProjection reports whether req's projection committed: it did when the row of the
// same session and epoch carries expected_projection_revision+1 and req's lease (or none for a
// clear). A row still at expected_projection_revision is indeterminate (the proposal may still
// commit); anything else is stale.
func (c *PeerOwnershipClient) ReconcileLeaseProjection(ctx context.Context, req *nexusv1.SyncRemoteDeviceLeaseProjectionRequest) (uint64, error) {
	row, ok, err := c.read(ctx, req.GetDeviceKey())
	if err != nil {
		return 0, err
	}
	stale := func(code nexusv1.RemoteDevicePeerErrorCode, msg string) (uint64, error) {
		return 0, &PeerError{Status: http.StatusConflict, Err: &nexusv1.RemoteDevicePeerError{
			Code: code, Message: msg, RegistrationEpoch: row.RegistrationEpoch}}
	}
	if !ok || !row.Active || row.SessionID != req.GetSessionId() || row.RegistrationEpoch != req.GetExpectedRegistrationEpoch() {
		return stale(rdpStaleEpoch, "session no longer owns the device")
	}
	want := req.GetExpectedProjectionRevision()
	switch {
	case row.ProjectionRevision == want:
		return 0, ErrOwnershipIndeterminate
	case row.ProjectionRevision == want+1 && sameProjectedLease(row, req.GetLease()):
		return row.ProjectionRevision, nil
	}
	return stale(rdpStaleProjection, "projection was superseded")
}

func sameProjectedLease(row consensus.ClusterRemoteDevice, l *nexusv1.RemoteDeviceLease) bool {
	if l == nil {
		return len(row.Lease) == 0
	}
	if len(row.Lease) == 0 {
		return false
	}
	var got nexusv1.RemoteDeviceLease
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(row.Lease, &got); err != nil {
		return false
	}
	return proto.Equal(&got, l)
}

// RecordCoverage records this node's cutover coverage barrier. It is idempotent; on an
// indeterminate reply the caller records it again.
func (c *PeerOwnershipClient) RecordCoverage(ctx context.Context, req *nexusv1.RecordRemoteDeviceCoverageRequest) error {
	return c.call(ctx, "coverage", req, nil)
}
