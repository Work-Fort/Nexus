// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"errors"
	"net/http"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// standingGrantAuthMethod marks an attach a node asks for on its own, for the
// identity one of its running VMs runs as. No user credential stands behind
// it, so it is not forwardable: only the two calls of a standing-grant attach
// accept it, each under its own conditions, and every other route refuses it.
const standingGrantAuthMethod = "standing_grant"

var (
	errStandingRefused    = errors.New("a standing-grant attach is only for the VM's own identity, for a vm run, until revoked")
	errStandingUnexpected = errors.New("this node is not asking for that standing-grant attach")
)

func standingGrantCaller(principal, self string) *nexusv1.PeerCallerIdentity {
	return &nexusv1.PeerCallerIdentity{Subject: principal, AuthMethod: standingGrantAuthMethod, OriginNodeId: self}
}

func isStandingGrant(c *nexusv1.PeerCallerIdentity) bool {
	return c.GetAuthMethod() == standingGrantAuthMethod
}

// standingAttachCaller is the caller of a standing-grant attach on the device
// node. It may ask only for itself, for a VM run and without a deadline; the
// authorizer then decides on that identity. The origin and transport checks
// of every attach still apply.
func standingAttachCaller(req *nexusv1.PeerAttachRemoteDeviceRequest) (auth.Principal, bool) {
	c := req.GetCaller()
	if c.GetSubject() == "" || c.GetSubject() != req.GetWorkerPrincipal() || !req.GetUntilRevoked() || req.GetTarget().GetVm() == nil || len(c.GetCredentialScopes()) > 0 {
		return auth.Principal{}, false
	}
	return auth.Principal{Subject: c.GetSubject(), AuthMethod: standingGrantAuthMethod}, true
}

// bridgeCaller validates the caller of a bridge call on the VM host. standing
// reports a standing-grant attach this node itself is asking for right now,
// for exactly this device, VM run and identity: that request stands in for a
// caller who may use the VM.
func bridgeCaller(r *http.Request, host *remotedev.BridgeHost, vms RemoteDeviceVMs, c *nexusv1.PeerCallerIdentity, a remotedev.StandingAttach) (caller auth.Principal, standing bool, code nexusv1.RemoteDevicePeerErrorCode, err error) {
	if !isStandingGrant(c) {
		caller, code, err = relayedCaller(r, c)
		return caller, false, code, err
	}
	a.Principal = c.GetSubject()
	self := selfIDFromVMs(vms)
	if self == "" || c.GetOriginNodeId() != self || !host.StandingAttachExpected(a) {
		return auth.Principal{}, false, rdpForbidden, errStandingUnexpected
	}
	return auth.Principal{Subject: c.GetSubject(), AuthMethod: standingGrantAuthMethod}, true, 0, nil
}
