// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
)

func peerMTLS(id string) auth.Principal {
	return auth.Principal{AuthMethod: "mtls", PeerID: id, Groups: []string{"cluster:peers"}}
}

// ownershipCluster is a single-node Raft leader "a1" whose directory also holds a second member
// "a2", an ephemeral laptop and a witness.
func ownershipCluster(t *testing.T) (*consensus.RaftNode, *http.ServeMux) {
	t.Helper()
	rn, err := consensus.NewRaftNode(consensus.RaftConfig{
		ID: "a1", Role: consensus.RoleVoter,
		Peers:  []consensus.PeerConfig{{ID: "a1", Addr: "http://127.0.0.1:1", Role: consensus.RoleVoter}},
		DBPath: filepath.Join(t.TempDir(), "raft.db"), UseClusterFSM: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rn.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if won, err := rn.StartElection(ctx); err != nil || !won {
		t.Fatalf("StartElection = (%v, %v)", won, err)
	}
	for _, n := range []consensus.ClusterNodeRecord{
		{ID: "a1", Role: consensus.RoleVoter}, {ID: "a2", Role: consensus.RoleVoter},
		{ID: "quick-sand-001", Role: consensus.RoleNonVoter, Ephemeral: true}, {ID: "wit", Role: consensus.RoleWitness},
	} {
		raw, _ := json.Marshal(n)
		if err := rn.ProposeChecked(ctx, consensus.CoordinationCommand{Op: consensus.OpUpsertNode, NodeID: n.ID,
			Payload: raw, RequestID: consensus.NewRequestID()}); err != nil {
			t.Fatalf("upsert %s: %v", n.ID, err)
		}
	}
	mux := http.NewServeMux()
	(&RemoteDeviceOwnershipRoutes{Backend: func() RemoteDeviceOwnershipBackend {
		return RaftOwnershipBackend{Node: rn}
	}}).Register(mux)
	return rn, mux
}

func callOwnership(t *testing.T, mux http.Handler, as auth.Principal, path string, req, resp proto.Message) (int, *nexusv1.RemoteDevicePeerError) {
	t.Helper()
	body, err := wire.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/peer/remote-devices/ownership/"+path, bytes.NewReader(body))
	r = r.WithContext(auth.WithPrincipal(r.Context(), as))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code == http.StatusOK {
		if resp != nil {
			if err := wire.Unmarshal(w.Body.Bytes(), resp); err != nil {
				t.Fatalf("decode %s answer: %v", path, err)
			}
		}
		return w.Code, nil
	}
	var pe nexusv1.RemoteDevicePeerError
	if err := wire.Unmarshal(w.Body.Bytes(), &pe); err != nil {
		t.Fatalf("decode %s error %d: %v (%s)", path, w.Code, err, w.Body.String())
	}
	return w.Code, &pe
}

func claimReq(owner, session string, prev uint64) *nexusv1.ClaimRemoteDeviceOwnershipRequest {
	return &nexusv1.ClaimRemoteDeviceOwnershipRequest{DeviceKey: "k1", DeviceId: "rd_1", OwnerNodeId: owner,
		SessionId: session, ExpectedPrevEpoch: prev, DeviceOwner: "u", Kind: "adb", Serial: "S1", Label: "phone"}
}

func wantPeerErr(t *testing.T, code int, pe *nexusv1.RemoteDevicePeerError, status int, want nexusv1.RemoteDevicePeerErrorCode) {
	t.Helper()
	if code != status || pe == nil || pe.GetCode() != want {
		t.Fatalf("got %d %v, want %d %v", code, pe, status, want)
	}
}

func TestOwnershipRoutes_AuthPinningAndWitness(t *testing.T) {
	_, mux := ownershipCluster(t)
	// not a cluster peer
	code, pe := callOwnership(t, mux, auth.Principal{AuthMethod: "oidc", Subject: "u"}, "claim", claimReq("a1", "s1", 0), nil)
	wantPeerErr(t, code, pe, http.StatusForbidden, rdpUnauthorized)
	// owner_node_id is not the transport peer
	code, pe = callOwnership(t, mux, peerMTLS("a2"), "claim", claimReq("a1", "s1", 0), nil)
	wantPeerErr(t, code, pe, http.StatusForbidden, rdpUnauthorized)
	// witnesses never own devices
	code, pe = callOwnership(t, mux, peerMTLS("wit"), "claim", claimReq("wit", "s1", 0), nil)
	wantPeerErr(t, code, pe, http.StatusForbidden, rdpUnauthorized)
	code, pe = callOwnership(t, mux, peerMTLS("wit"), "coverage",
		&nexusv1.RecordRemoteDeviceCoverageRequest{NodeId: "wit", CutoverId: "c1", CoveredAtIndex: 1}, nil)
	wantPeerErr(t, code, pe, http.StatusForbidden, rdpUnauthorized)
	// unknown (never joined or removed) nodes never own devices
	code, pe = callOwnership(t, mux, peerMTLS("ghost"), "claim", claimReq("ghost", "s1", 0), nil)
	wantPeerErr(t, code, pe, http.StatusForbidden, rdpUnauthorized)
	// coverage pins node_id
	code, pe = callOwnership(t, mux, peerMTLS("a2"), "coverage",
		&nexusv1.RecordRemoteDeviceCoverageRequest{NodeId: "a1", CutoverId: "c1", CoveredAtIndex: 1}, nil)
	wantPeerErr(t, code, pe, http.StatusForbidden, rdpUnauthorized)
	// missing fields
	bad := claimReq("a1", "s1", 0)
	bad.Serial = ""
	code, pe = callOwnership(t, mux, peerMTLS("a1"), "claim", bad, nil)
	wantPeerErr(t, code, pe, http.StatusBadRequest, rdpValidation)
	code, pe = callOwnership(t, mux, peerMTLS("a1"), "renew", &nexusv1.RenewRemoteDeviceOwnershipRequest{
		DeviceKey: "k1", DeviceId: "rd_1", OwnerNodeId: "a1", SessionId: "s1"}, nil)
	wantPeerErr(t, code, pe, http.StatusBadRequest, rdpValidation)
}

func TestOwnershipRoutes_LifecycleAndTypedErrors(t *testing.T) {
	rn, mux := ownershipCluster(t)
	var claimed nexusv1.ClaimRemoteDeviceOwnershipResponse
	if code, pe := callOwnership(t, mux, peerMTLS("a1"), "claim", claimReq("a1", "s1", 0), &claimed); code != http.StatusOK {
		t.Fatalf("claim: %d %v", code, pe)
	}
	if claimed.GetRegistrationEpoch() != 1 || claimed.GetProjectionRevision() != 0 || claimed.GetLivenessExpiresAt() == "" {
		t.Fatalf("claim answer = %v", &claimed)
	}
	row, _, _ := rn.ClusterFSM().RemoteDevice("k1")
	if row.Kind != "adb" || row.Serial != "S1" || row.Label != "phone" || row.DeviceOwner != "u" {
		t.Fatalf("caller-safe fields not stored: %+v", row)
	}
	// another node cannot take it, even the ephemeral laptop with a fresh session
	code, pe := callOwnership(t, mux, peerMTLS("a2"), "claim", claimReq("a2", "s2", 1), nil)
	wantPeerErr(t, code, pe, http.StatusConflict, rdpAlreadyOwned)

	ref := func() (string, string, string, string, uint64) { return "k1", "rd_1", "a1", "s1", 1 }
	k, id, o, s, e := ref()
	// renew updates label/busy
	if code, pe := callOwnership(t, mux, peerMTLS("a1"), "renew", &nexusv1.RenewRemoteDeviceOwnershipRequest{
		DeviceKey: k, DeviceId: id, OwnerNodeId: o, SessionId: s, ExpectedRegistrationEpoch: e, Label: "renamed", Busy: true}, nil); code != http.StatusOK {
		t.Fatalf("renew: %d %v", code, pe)
	}
	row, _, _ = rn.ClusterFSM().RemoteDevice("k1")
	if row.Label != "renamed" || !row.Busy {
		t.Fatalf("renew did not update label/busy: %+v", row)
	}
	// stale epoch
	code, pe = callOwnership(t, mux, peerMTLS("a1"), "renew", &nexusv1.RenewRemoteDeviceOwnershipRequest{
		DeviceKey: k, DeviceId: id, OwnerNodeId: o, SessionId: s, ExpectedRegistrationEpoch: 7}, nil)
	wantPeerErr(t, code, pe, http.StatusConflict, rdpStaleEpoch)

	// projection revision CAS: grant (0 -> 1), then a delayed clear at 0 is refused
	var synced nexusv1.SyncRemoteDeviceLeaseProjectionResponse
	if code, pe := callOwnership(t, mux, peerMTLS("a1"), "lease-projection", &nexusv1.SyncRemoteDeviceLeaseProjectionRequest{
		DeviceKey: k, DeviceId: id, OwnerNodeId: o, SessionId: s, ExpectedRegistrationEpoch: e,
		Lease: &nexusv1.RemoteDeviceLease{LeaseId: "l1"}}, &synced); code != http.StatusOK || synced.GetProjectionRevision() != 1 {
		t.Fatalf("lease-projection: %d %v %v", code, pe, &synced)
	}
	code, pe = callOwnership(t, mux, peerMTLS("a1"), "lease-projection", &nexusv1.SyncRemoteDeviceLeaseProjectionRequest{
		DeviceKey: k, DeviceId: id, OwnerNodeId: o, SessionId: s, ExpectedRegistrationEpoch: e}, nil)
	wantPeerErr(t, code, pe, http.StatusConflict, rdpStaleProjection)

	// release, then a delayed renew of the old session fails, and a new claim bumps the epoch
	var rel nexusv1.ReleaseRemoteDeviceOwnershipResponse
	if code, pe := callOwnership(t, mux, peerMTLS("a1"), "release", &nexusv1.ReleaseRemoteDeviceOwnershipRequest{
		DeviceKey: k, DeviceId: id, OwnerNodeId: o, SessionId: s, ExpectedRegistrationEpoch: e}, &rel); code != http.StatusOK || !rel.GetReleased() {
		t.Fatalf("release: %d %v %v", code, pe, &rel)
	}
	code, pe = callOwnership(t, mux, peerMTLS("a1"), "renew", &nexusv1.RenewRemoteDeviceOwnershipRequest{
		DeviceKey: k, DeviceId: id, OwnerNodeId: o, SessionId: s, ExpectedRegistrationEpoch: e}, nil)
	wantPeerErr(t, code, pe, http.StatusConflict, rdpStaleEpoch)
	var again nexusv1.ClaimRemoteDeviceOwnershipResponse
	if code, pe := callOwnership(t, mux, peerMTLS("a2"), "claim", claimReq("a2", "s2", 1), &again); code != http.StatusOK {
		t.Fatalf("reclaim on a2: %d %v", code, pe)
	}
	if again.GetRegistrationEpoch() != 2 || again.GetDeviceId() != "rd_1" {
		t.Fatalf("reclaim answer = %v", &again)
	}
}

type fakeOwnershipBackend struct {
	leader bool
	err    error
}

func (f fakeOwnershipBackend) IsLeader() bool { return f.leader }
func (f fakeOwnershipBackend) NodeRole(string) (consensus.NodeRole, bool) {
	return consensus.RoleVoter, true
}
func (f fakeOwnershipBackend) Propose(context.Context, consensus.CoordinationCommand) error {
	return f.err
}
func (f fakeOwnershipBackend) ReadRemoteDevice(context.Context, string) (consensus.ClusterRemoteDevice, bool, error) {
	return consensus.ClusterRemoteDevice{}, false, consensus.ErrUnavailable
}

// Without consensus, on a follower, or when the proposal or read-back cannot be confirmed
// (quorum loss), the routes fail closed with 503 UNAVAILABLE.
func TestOwnershipRoutes_FailClosedUnavailable(t *testing.T) {
	cases := map[string]func() RemoteDeviceOwnershipBackend{
		"no consensus": func() RemoteDeviceOwnershipBackend { return nil },
		"follower":     func() RemoteDeviceOwnershipBackend { return fakeOwnershipBackend{} },
		"quorum loss": func() RemoteDeviceOwnershipBackend {
			return fakeOwnershipBackend{leader: true, err: context.DeadlineExceeded}
		},
		"read unconfirmed": func() RemoteDeviceOwnershipBackend { return fakeOwnershipBackend{leader: true} },
	}
	for name, be := range cases {
		t.Run(name, func(t *testing.T) {
			mux := http.NewServeMux()
			(&RemoteDeviceOwnershipRoutes{Backend: be}).Register(mux)
			code, pe := callOwnership(t, mux, peerMTLS("a1"), "claim", claimReq("a1", "s1", 0), nil)
			wantPeerErr(t, code, pe, http.StatusServiceUnavailable, rdpUnavailable)
		})
	}
}
