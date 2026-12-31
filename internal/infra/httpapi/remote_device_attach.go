// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// attachDuration is the first-write duration of a create-time attach:
// an absolute deadline, or until_revoked with none.
type attachDuration struct {
	expiresAt    time.Time
	untilRevoked bool
}

// peerAttachDuration reads the duration of a peer attach: at most one of
// ttl_sec, expires_at and until_revoked (400 otherwise). None, also from an
// older node, is Node A's finite default, never until_revoked.
func peerAttachDuration(req *nexusv1.PeerAttachRemoteDeviceRequest, now time.Time) (attachDuration, error) {
	n := 0
	if req.GetTtlSec() != 0 {
		n++
	}
	if req.GetExpiresAt() != nil {
		n++
	}
	if req.GetUntilRevoked() {
		n++
	}
	switch {
	case n > 1:
		return attachDuration{}, errors.New("give at most one of ttl_sec, expires_at and until_revoked")
	case req.GetUntilRevoked():
		return attachDuration{untilRevoked: true}, nil
	case req.GetExpiresAt() != nil:
		if err := req.GetExpiresAt().CheckValid(); err != nil {
			return attachDuration{}, errors.New("expires_at: not a valid time")
		}
		exp := req.GetExpiresAt().AsTime()
		if !exp.After(now) {
			return attachDuration{}, errors.New("expires_at: must be in the future")
		}
		return attachDuration{expiresAt: exp}, nil
	case req.GetTtlSec() < 0:
		return attachDuration{}, errors.New("ttl_sec must be positive")
	case req.GetTtlSec() == 0:
		return attachDuration{expiresAt: now.Add(remotedev.DefaultStandaloneTTL)}, nil
	}
	return attachDuration{expiresAt: now.Add(time.Duration(req.GetTtlSec()) * time.Second)}, nil
}

// attachTarget converts the typed target of a peer attach. It refuses a
// missing target, an unknown kind and any empty ID: an empty ID is never a
// wildcard.
func attachTarget(t *nexusv1.PeerRemoteDeviceTarget) (remotedev.AttachTarget, error) {
	var out remotedev.AttachTarget
	switch {
	case t == nil:
		return out, errors.New("target is required")
	case t.GetVm() != nil:
		out = remotedev.AttachTarget{VMID: t.GetVm().GetVmId(), VMInstanceID: t.GetVm().GetVmInstanceId()}
	case t.GetJob() != nil:
		out = remotedev.AttachTarget{JobID: t.GetJob().GetJobId(), AttemptID: t.GetJob().GetAttemptId()}
	default:
		return out, errors.New("target has no known kind")
	}
	if !out.Valid() {
		return out, errors.New("target needs both IDs of its kind")
	}
	return out, nil
}

// validatePeerAttach checks a POST /v1/peer/remote-devices/{id}/attach body
// against its transport peer and returns the request_id binding, the caller
// and the first-write ttl. On error it returns the peer error code to answer.
//
// The origin check is single-hop: caller.origin_node_id must equal
// target_node_id, and both must equal the authenticated transport peer when
// the transport carries one. No third node's assertion is accepted.
func validatePeerAttach(req *nexusv1.PeerAttachRemoteDeviceRequest, deviceID string, transport auth.Principal) (remotedev.AttachBinding, auth.Principal, time.Duration, nexusv1.RemoteDevicePeerErrorCode, error) {
	var b remotedev.AttachBinding
	validation := nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VALIDATION
	if f := missingPeerField(
		"request_id", req.GetRequestId(),
		"worker_principal", req.GetWorkerPrincipal(),
		"expected_owner", req.GetExpectedOwner(),
		"expected_kind", req.GetExpectedKind(),
		"target_node_id", req.GetTargetNodeId(),
	); f != "" {
		return b, auth.Principal{}, 0, validation, fmt.Errorf("%s is required", f)
	}
	target, err := attachTarget(req.GetTarget())
	if err != nil {
		return b, auth.Principal{}, 0, validation, err
	}
	if req.GetTtlSec() < 0 {
		return b, auth.Principal{}, 0, validation, errors.New("ttl_sec must be positive")
	}
	var caller auth.Principal
	if isStandingGrant(req.GetCaller()) {
		var ok bool
		if caller, ok = standingAttachCaller(req); !ok {
			return b, auth.Principal{}, 0, rdpForbidden, errStandingRefused
		}
	} else {
		var code nexusv1.RemoteDevicePeerErrorCode
		if caller, code, err = PrincipalFromCaller(req.GetCaller(), transport); err != nil {
			return b, auth.Principal{}, 0, code, err
		}
	}
	origin := req.GetCaller().GetOriginNodeId()
	tid := transportPeerID(transport)
	// With authentication on, only a device-peer mTLS transport names a verified node.
	authOn := transport.AuthMethod != ""
	if origin != req.GetTargetNodeId() || (authOn && tid == "") || (tid != "" && req.GetTargetNodeId() != tid) {
		return b, auth.Principal{}, 0, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAUTHORIZED_PEER,
			errors.New("origin_node_id, target_node_id and the transport peer must be the same node")
	}
	b = remotedev.AttachBinding{
		TransportPeer:             tid,
		CallerSubject:             caller.Subject,
		CallerOrigin:              origin,
		WorkerPrincipal:           strings.TrimSpace(req.GetWorkerPrincipal()),
		Target:                    target,
		DeviceID:                  deviceID,
		ExpectedOwner:             req.GetExpectedOwner(),
		ExpectedKind:              req.GetExpectedKind(),
		ExpectedSerial:            req.GetExpectedSerial(),
		ExpectedRegistrationEpoch: req.GetExpectedRegistrationEpoch(),
	}
	return b, caller, time.Duration(req.GetTtlSec()) * time.Second, 0, nil
}

// attachPendingWait bounds how long a repeat waits for an in-flight
// reservation of the same request_id before answering 503.
const attachPendingWait = 2 * time.Second

// handlePeerRemoteDeviceAttach serves POST /v1/peer/remote-devices/{id}/attach
// on the device node: the create-time attach of a VM run or job attempt that
// another node (the transport peer, single hop) is creating. It never lends
// through the owner-lend path, even when the caller owns the device, and
// always asks the authorizer about worker_principal.
//
// Order: validate -> registration epoch -> act-for delegation -> selector and
// owner -> authorizer -> request_id ledger -> bind -> commit. Every refusal
// before the ledger has no side effect.
func handlePeerRemoteDeviceAttach(mgr *remotedev.Manager, policy func(context.Context) (domain.Principal, domain.AppPolicy)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		transport, ok := peerTransport(r)
		if !ok {
			writePeerError(w, rdpUnauthorized, "cluster peer authentication required")
			return
		}
		var req nexusv1.PeerAttachRemoteDeviceRequest
		if !readPeerBody(w, r, &req) {
			return
		}
		id := r.PathValue("id")
		b, caller, _, code, err := validatePeerAttach(&req, id, transport)
		if err != nil {
			writePeerError(w, code, err.Error())
			return
		}
		dur, err := peerAttachDuration(&req, time.Now())
		if err != nil {
			writePeerError(w, rdpValidation, err.Error())
			return
		}
		if !checkPeerEpoch(w, mgr, id, req.GetExpectedRegistrationEpoch()) {
			return
		}
		ctx := withForwardedCaller(auth.WithPrincipal(r.Context(), caller), req.GetCaller())
		var pe *auth.PolicyEngine
		if policy != nil {
			_, bound := policy(ctx)
			pe = auth.EngineOf(bound)
		}
		// Personal device:use never lets the caller act for another worker.
		if !auth.MayActFor(pe, caller, b.WorkerPrincipal) {
			writePeerError(w, rdpForbidden, fmt.Sprintf("%q may not act for %q (needs device:delegate or node:admin)", caller.Subject, b.WorkerPrincipal))
			return
		}
		d, found := mgr.Get(id)
		if !found || d.Owner != b.ExpectedOwner || d.Kind != b.ExpectedKind || (b.ExpectedSerial != "" && d.Serial != b.ExpectedSerial) {
			writePeerError(w, rdpDeviceNotFoundOwn, "no device matches the expected owner, kind and serial")
			return
		}
		if isStandingGrant(req.GetCaller()) && !mgr.StandingGrantsVerifiable() {
			writePeerError(w, rdpUnavailable, "standing grants can't be verified on this node now")
			return
		}
		if err := mgr.CheckDeviceUseFor(ctx, id, b.WorkerPrincipal); err != nil {
			writePeerLeaseError(w, id, err)
			return
		}
		binder := mgr.AttachBinderSet()
		if binder == nil {
			writePeerError(w, rdpUnavailable, "create-time attach is not available on this node")
			return
		}
		attachWithLedger(ctx, w, mgr.AttachLedger(), binder, req.GetRequestId(), b, dur, isStandingGrant(req.GetCaller()))
	}
}

// attachWithLedger runs the request_id state machine: a fresh request_id
// binds and commits; a repeat with identical inputs (authorization already
// rechecked by the caller) returns the original lease and expiry; changed
// inputs or an ended request_id conflict; an in-flight one waits briefly,
// then answers 503 without a second reservation.
func attachWithLedger(ctx context.Context, w http.ResponseWriter, ledger *remotedev.AttachLedger, binder remotedev.AttachBinder, requestID string, b remotedev.AttachBinding, dur attachDuration, shared bool) {
	rec, fresh, err := ledger.BeginDuration(requestID, b, dur.expiresAt, dur.untilRevoked)
	if errors.Is(err, remotedev.ErrAttachPending) {
		if ch := ledger.Wait(requestID); ch != nil {
			t := time.NewTimer(attachPendingWait)
			select {
			case <-ch:
			case <-t.C:
			case <-ctx.Done():
			}
			t.Stop()
		}
		rec, fresh, err = ledger.BeginDuration(requestID, b, dur.expiresAt, dur.untilRevoked)
	}
	switch {
	case errors.Is(err, remotedev.ErrRequestIDConflict):
		writePeerError(w, rdpRequestIDConflict, "request_id is bound to other inputs or its lease has ended")
		return
	case errors.Is(err, remotedev.ErrAttachPending):
		writePeerError(w, rdpUnavailable, "request_id reservation still in flight")
		return
	case err != nil:
		writePeerError(w, rdpUnavailable, err.Error())
		return
	}
	if fresh {
		bound, berr := binder(ctx, remotedev.AttachBindRequest{RequestID: requestID, Binding: b, ExpiresAt: rec.ExpiresAt, UntilRevoked: rec.UntilRevoked, Shared: shared})
		if berr != nil {
			ledger.Cancel(requestID)
			writePeerLeaseError(w, b.DeviceID, berr)
			return
		}
		if !ledger.Commit(requestID, bound.LeaseID, bound.Generation, bound.Endpoint) {
			// Never leave an orphan lease behind an uncommitted request_id.
			if bound.Release != nil {
				bound.Release(context.WithoutCancel(ctx))
			}
			writePeerError(w, rdpExpired, "the reservation ended before it was committed")
			return
		}
		// A lease released between bind and commit never stays committed.
		if bound.Live != nil && !bound.Live() {
			ledger.EndLease(bound.LeaseID)
			writePeerError(w, rdpExpired, "the lease ended before it was committed")
			return
		}
		rec.LeaseID, rec.Generation, rec.Endpoint = bound.LeaseID, bound.Generation, bound.Endpoint
	}
	writeProto(w, http.StatusOK, &nexusv1.PeerAttachRemoteDeviceResponse{
		LeaseId: rec.LeaseID, LeaseGeneration: rec.Generation, DeviceId: b.DeviceID,
		Endpoint: rec.Endpoint, ExpiresAt: formatOptionalTime(rec.ExpiresAt), UntilRevoked: rec.UntilRevoked,
	})
}
