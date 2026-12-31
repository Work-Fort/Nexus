// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"errors"
	"fmt"
	"google.golang.org/protobuf/types/known/timestamppb"
	"net/http"
	"net/url"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// CreateTimeBridges is the target node's side of create-time attaches: the
// BridgeHost that bound the bridge while the device node handled /attach.
type CreateTimeBridges interface {
	// MarkAttachCommitted records the device node's commit of leaseID at
	// gen; false when no such bridge is bound here.
	MarkAttachCommitted(leaseID string, gen uint64) bool
	// EndLease tears the bridge down and tells the device node.
	EndLease(leaseID, reason string)
	// RecoverAttachCommit reconciles a lost /attach answer through /confirm:
	// it returns the lease only when the device node committed it, and
	// tears down any bridge bound for the target otherwise.
	RecoverAttachCommit(ctx context.Context, deviceID, vmID, instanceID string) (string, uint64, error)
}

// StandingBridges is the part of CreateTimeBridges a standing-grant attach
// needs: the bridge calls it causes carry no user, so this node accepts them
// only for what it is asking for itself.
type StandingBridges interface {
	ExpectStandingAttach(a remotedev.StandingAttach) (done func())
}

// DefaultCreateTimeAttachTTL is the first-write ttl of a create-time
// attach when PeerCrossNodeAttacher.TTL is zero.
const DefaultCreateTimeAttachTTL = time.Hour

// createTimeAttachAttempts bounds the request_id replays after a lost
// /attach answer.
const createTimeAttachAttempts = 3

// PeerCrossNodeAttacher is the target node's remotedev.CrossNodeAttacher: it
// lists candidates from the replicated ownership and asks a device's node
// for a create-time attach over POST /v1/peer/remote-devices/{id}/attach,
// never through interactive owner-lending. A lost answer is reconciled by
// replaying the same request_id (the device node returns the original lease
// and never reserves a second one). No network address is sent: the bridge
// on this node derives it from the prepared run.
type PeerCrossNodeAttacher struct {
	Peers   RemoteDevicePeers
	Caller  func(ctx context.Context) *nexusv1.PeerCallerIdentity
	Bridges CreateTimeBridges
	TTL     time.Duration
}

// Candidates implements remotedev.CrossNodeAttacher.
func (a *PeerCrossNodeAttacher) Candidates(ctx context.Context, sel domain.RemoteDeviceSelector) ([]remotedev.CrossNodeCandidate, error) {
	return ClusterRemoteDeviceCandidates(ctx, a.Peers, sel)
}

// attachTargetProto converts a lease request's exact target; an incomplete
// one is refused (never a wildcard).
func attachTargetProto(req remotedev.CrossNodeLeaseRequest) (*nexusv1.PeerRemoteDeviceTarget, error) {
	t := remotedev.AttachTarget{VMID: req.VMID, VMInstanceID: req.VMInstanceID, JobID: req.JobID, AttemptID: req.AttemptID}
	if !t.Valid() {
		return nil, fmt.Errorf("create-time attach needs an exact VM run or job attempt: %w", domain.ErrValidation)
	}
	if t.VMID != "" {
		return &nexusv1.PeerRemoteDeviceTarget{Target: &nexusv1.PeerRemoteDeviceTarget_Vm{Vm: &nexusv1.PeerAttachVMTarget{VmId: t.VMID, VmInstanceId: t.VMInstanceID}}}, nil
	}
	return &nexusv1.PeerRemoteDeviceTarget{Target: &nexusv1.PeerRemoteDeviceTarget_Job{Job: &nexusv1.PeerAttachJobTarget{JobId: t.JobID, AttemptId: t.AttemptID}}}, nil
}

// Lease implements remotedev.CrossNodeAttacher.
func (a *PeerCrossNodeAttacher) Lease(ctx context.Context, c remotedev.CrossNodeCandidate, req remotedev.CrossNodeLeaseRequest) (remotedev.CrossNodeLease, error) {
	if req.RequestID == "" || req.Principal == "" {
		return remotedev.CrossNodeLease{}, fmt.Errorf("create-time attach needs a request_id and a worker principal: %w", domain.ErrValidation)
	}
	target, err := attachTargetProto(req)
	if err != nil {
		return remotedev.CrossNodeLease{}, err
	}
	if a.Bridges == nil {
		return remotedev.CrossNodeLease{}, fmt.Errorf("create-time bridges are not configured on this node: %w", domain.ErrUnavailable)
	}
	self := a.Peers.SelfID()
	caller := a.Caller(ctx)
	if caller != nil && caller.GetOriginNodeId() != self {
		// Single hop: only a caller that entered at this node is sent.
		return remotedev.CrossNodeLease{}, fmt.Errorf("caller entered at another node: %w", domain.ErrForbidden)
	}
	if req.StandingGrant {
		sb, ok := a.Bridges.(StandingBridges)
		if !ok || !req.UntilRevoked || req.VMID == "" {
			return remotedev.CrossNodeLease{}, fmt.Errorf("standing-grant attach needs a VM run and no deadline: %w", domain.ErrValidation)
		}
		caller = standingGrantCaller(req.Principal, self)
		defer sb.ExpectStandingAttach(remotedev.StandingAttach{DeviceNodeID: c.NodeID, DeviceID: c.DeviceID,
			VMID: req.VMID, VMInstanceID: req.VMInstanceID, Principal: req.Principal})()
	}
	ttl := a.TTL
	if ttl <= 0 {
		ttl = DefaultCreateTimeAttachTTL
	}
	body := &nexusv1.PeerAttachRemoteDeviceRequest{
		Caller: caller, WorkerPrincipal: req.Principal, ExpectedOwner: c.Owner,
		ExpectedRegistrationEpoch: c.RegistrationEpoch, ExpectedKind: c.Kind, ExpectedSerial: c.Serial,
		TargetNodeId: self, Target: target, RequestId: req.RequestID,
	}
	switch {
	case req.UntilRevoked:
		body.UntilRevoked = true
	case !req.ExpiresAt.IsZero():
		body.ExpiresAt = timestamppb.New(req.ExpiresAt)
	case req.TTL > 0:
		body.TtlSec = int64(req.TTL / time.Second)
	default:
		body.TtlSec = int64(ttl / time.Second)
	}
	path := "/v1/peer/remote-devices/" + url.PathEscape(c.DeviceID) + "/attach"
	var resp nexusv1.PeerAttachRemoteDeviceResponse
	for attempt := 1; ; attempt++ {
		resp.Reset()
		err = callPeerProto(ctx, a.Peers, c.NodeID, http.MethodPost, path, body, &resp)
		var pe *PeerError
		if err == nil || errors.As(err, &pe) || attempt >= createTimeAttachAttempts || ctx.Err() != nil {
			break
		}
		// Transport failure or untyped answer: the device node may have
		// reserved. Replay the same request_id, never a fresh one.
	}
	if err != nil {
		var pe *PeerError
		if !errors.As(err, &pe) {
			// Every replay was lost: the device node may have bound and
			// committed. Only its confirm with committed=true counts; any
			// other answer tears the bound bridge down. A job attempt's
			// bridge is keyed by its job key and attempt id.
			key, inst := req.VMID, req.VMInstanceID
			if req.VMID == "" {
				key, inst = remotedev.JobBridgeKey(req.JobID), req.AttemptID
			}
			if leaseID, _, rerr := a.Bridges.RecoverAttachCommit(context.WithoutCancel(ctx), c.DeviceID, key, inst); rerr == nil {
				release := func(_ context.Context, reason string) { a.Bridges.EndLease(leaseID, reason) }
				return remotedev.CrossNodeLease{Release: release}, nil
			}
		}
		return remotedev.CrossNodeLease{}, attachClientError(c, err)
	}
	if resp.GetLeaseId() == "" || resp.GetLeaseGeneration() == 0 || resp.GetDeviceId() != c.DeviceID {
		return remotedev.CrossNodeLease{}, fmt.Errorf("%w: node %s answered an attach for another lease", domain.ErrUnavailable, c.NodeID)
	}
	leaseID, gen := resp.GetLeaseId(), resp.GetLeaseGeneration()
	release := func(_ context.Context, reason string) { a.Bridges.EndLease(leaseID, reason) }
	if req.UntilRevoked != resp.GetUntilRevoked() || (resp.GetUntilRevoked() && resp.GetExpiresAt() != "") {
		// An older device node ignores until_revoked: never assume it
		// holds the lease without a deadline. Tear the bound bridge down.
		release(context.WithoutCancel(ctx), "attach duration not honored")
		return remotedev.CrossNodeLease{}, fmt.Errorf("%w: node %s did not answer the attach with the asked duration", domain.ErrUnavailable, c.NodeID)
	}
	// The 200 is the device node's commit: only now may the bridge publish
	// the endpoint and, once the target is activated, carry streams.
	if !a.Bridges.MarkAttachCommitted(leaseID, gen) {
		return remotedev.CrossNodeLease{}, fmt.Errorf("%w: lease %s: %w", domain.ErrUnavailable, leaseID, remotedev.ErrBridgeLeaseNotFound)
	}
	out := remotedev.CrossNodeLease{Endpoint: resp.GetEndpoint(), Release: release, LeaseID: leaseID}
	if g, ok := a.Bridges.(interface {
		Get(leaseID string) (remotedev.BridgeSpec, remotedev.BridgeVM, bool)
	}); ok {
		out.Live = func() bool { _, _, live := g.Get(leaseID); return live }
	}
	return out, nil
}

// attachClientError maps a device node's /attach refusal onto the errors
// remotedev aggregates across the cluster. An older node without the route
// (an untyped 404 or 405) fails closed as unavailable: it did nothing.
func attachClientError(c remotedev.CrossNodeCandidate, err error) error {
	var pe *PeerError
	if !errors.As(err, &pe) {
		return err
	}
	switch pe.Err.GetCode() {
	case rdpForbidden:
		return &domain.RemoteDeviceDeniedError{Reason: pe.Err.GetMessage()}
	case nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_ALREADY_LEASED:
		return domain.ErrRemoteDeviceLeased
	case rdpDeviceNotFoundOwn:
		return domain.ErrRemoteDeviceNotFound
	case rdpStaleEpoch:
		return fmt.Errorf("device %s on node %s: stale registration epoch: %w", c.DeviceID, c.NodeID, domain.ErrConflict)
	case rdpRequestIDConflict:
		return fmt.Errorf("device %s on node %s: %w: %w", c.DeviceID, c.NodeID, remotedev.ErrRequestIDConflict, domain.ErrConflict)
	case rdpVMNotFound, rdpUnavailable:
		// The device matched but its node could not bridge it back here
		// (e.g. this node's bridge refused the VM): keep the peer's code
		// and message, never "no matching remote device".
		return fmt.Errorf("device %s on node %s: %v: %w", c.DeviceID, c.NodeID, pe, domain.ErrUnavailable)
	}
	return err
}
