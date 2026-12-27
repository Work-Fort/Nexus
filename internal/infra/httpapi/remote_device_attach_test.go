// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

func attachReq() *nexusv1.PeerAttachRemoteDeviceRequest {
	return &nexusv1.PeerAttachRemoteDeviceRequest{
		Caller:                    &nexusv1.PeerCallerIdentity{Subject: "oidc:alice", AuthMethod: "oidc", OriginNodeId: "node-b"},
		WorkerPrincipal:           "agent:w",
		ExpectedOwner:             "oidc:alice",
		ExpectedRegistrationEpoch: 3,
		ExpectedKind:              "phone",
		TargetNodeId:              "node-b",
		Target: &nexusv1.PeerRemoteDeviceTarget{Target: &nexusv1.PeerRemoteDeviceTarget_Job{
			Job: &nexusv1.PeerAttachJobTarget{JobId: "j1", AttemptId: "a1"},
		}},
		TtlSec:    60,
		RequestId: "r1",
	}
}

var mtlsNodeB = auth.Principal{Subject: "node:node-b", AuthMethod: "mtls", PeerID: "node-b", Groups: []string{"cluster:peers"}}

func TestValidatePeerAttachAccepts(t *testing.T) {
	b, caller, ttl, code, err := validatePeerAttach(attachReq(), "dev1", mtlsNodeB)
	if err != nil {
		t.Fatalf("err = %v (code %v)", err, code)
	}
	want := remotedev.AttachBinding{
		TransportPeer: "node-b", CallerSubject: "oidc:alice", CallerOrigin: "node-b", WorkerPrincipal: "agent:w",
		Target: remotedev.AttachTarget{JobID: "j1", AttemptID: "a1"}, DeviceID: "dev1",
		ExpectedOwner: "oidc:alice", ExpectedKind: "phone", ExpectedRegistrationEpoch: 3,
	}
	if b != want || caller.Subject != "oidc:alice" || ttl.Seconds() != 60 {
		t.Fatalf("binding %+v caller %v ttl %v", b, caller, ttl)
	}
}

func TestValidatePeerAttachRefuses(t *testing.T) {
	const (
		validation   = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_VALIDATION
		unauthorized = nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAUTHORIZED_PEER
	)
	cases := map[string]struct {
		mut       func(*nexusv1.PeerAttachRemoteDeviceRequest)
		transport auth.Principal
		want      nexusv1.RemoteDevicePeerErrorCode
	}{
		"no request_id":     {func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.RequestId = "" }, mtlsNodeB, validation},
		"no worker":         {func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.WorkerPrincipal = " " }, mtlsNodeB, validation},
		"no target":         {func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.Target = nil }, mtlsNodeB, validation},
		"empty target kind": {func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.Target = &nexusv1.PeerRemoteDeviceTarget{} }, mtlsNodeB, validation},
		"vm without instance": {func(r *nexusv1.PeerAttachRemoteDeviceRequest) {
			r.Target = &nexusv1.PeerRemoteDeviceTarget{Target: &nexusv1.PeerRemoteDeviceTarget_Vm{Vm: &nexusv1.PeerAttachVMTarget{VmId: "v"}}}
		}, mtlsNodeB, validation},
		"job without attempt": {func(r *nexusv1.PeerAttachRemoteDeviceRequest) {
			r.Target = &nexusv1.PeerRemoteDeviceTarget{Target: &nexusv1.PeerRemoteDeviceTarget_Job{Job: &nexusv1.PeerAttachJobTarget{JobId: "j"}}}
		}, mtlsNodeB, validation},
		"negative ttl": {func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.TtlSec = -1 }, mtlsNodeB, validation},
		"ttl over 7d":  {func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.TtlSec = 7*24*3600 + 1 }, mtlsNodeB, validation},
		"origin != peer": {func(r *nexusv1.PeerAttachRemoteDeviceRequest) {
			r.Caller.OriginNodeId = "node-c"
			r.TargetNodeId = "node-c"
		}, mtlsNodeB, unauthorized},
		"target != origin": {func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.TargetNodeId = "node-c" }, mtlsNodeB, unauthorized},
		"auth on, no mtls": {func(*nexusv1.PeerAttachRemoteDeviceRequest) {}, auth.Principal{Subject: "node:x", AuthMethod: "peer-token", Groups: []string{"cluster:peers"}}, unauthorized},
	}
	for name, c := range cases {
		r := proto.Clone(attachReq()).(*nexusv1.PeerAttachRemoteDeviceRequest)
		c.mut(r)
		_, _, _, code, err := validatePeerAttach(r, "dev1", c.transport)
		if err == nil || code != c.want {
			t.Errorf("%s: code %v err %v, want %v", name, code, err, c.want)
		}
	}
}
