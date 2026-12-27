// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"errors"
	"fmt"
	"strings"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// maxAttachTTL bounds ttl_sec of a create-time attach, as for
// LeaseRemoteDeviceRequest.
const maxAttachTTL = 7 * 24 * time.Hour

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
	if req.GetTtlSec() < 0 || time.Duration(req.GetTtlSec())*time.Second > maxAttachTTL {
		return b, auth.Principal{}, 0, validation, errors.New("ttl_sec must be between 0 and 7 days")
	}
	caller, code, err := PrincipalFromCaller(req.GetCaller(), transport)
	if err != nil {
		return b, auth.Principal{}, 0, code, err
	}
	origin := req.GetCaller().GetOriginNodeId()
	tid := transportPeerID(transport)
	// With authentication on, only an mTLS transport names a verified node.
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
