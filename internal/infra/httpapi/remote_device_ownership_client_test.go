// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// leaderPeers is the transport from follower "self" to the leader's mux. It can lose the reply
// after the leader served the call (dropReply), or lose the request before it (dropRequest).
type leaderPeers struct {
	self   string
	leader http.Handler

	mu          sync.Mutex
	dropReply   bool
	dropRequest bool
	called      []string
}

func (p *leaderPeers) SelfID() string  { return p.self }
func (p *leaderPeers) Peers() []string { return []string{"a1"} }
func (p *leaderPeers) CallPeer(ctx context.Context, peer, method, path string, body []byte) ([]byte, int, error) {
	p.mu.Lock()
	p.called = append(p.called, peer+" "+path)
	dropReq, dropRep := p.dropRequest, p.dropReply
	p.mu.Unlock()
	if dropReq {
		return nil, 0, errors.New("connection reset")
	}
	r := httptest.NewRequestWithContext(ctx, method, path, bytes.NewReader(body))
	r = r.WithContext(auth.WithPrincipal(r.Context(), peerMTLS(p.self)))
	w := httptest.NewRecorder()
	p.leader.ServeHTTP(w, r)
	if dropRep {
		return nil, 0, errors.New("reply lost")
	}
	b, _ := io.ReadAll(w.Result().Body)
	return b, w.Code, nil
}

func (p *leaderPeers) set(dropReq, dropRep bool) {
	p.mu.Lock()
	p.dropRequest, p.dropReply = dropReq, dropRep
	p.mu.Unlock()
}

// The owner calls the leader directly; when this node is the leader it serves in process with its
// own peer identity.
func TestPeerOwnershipClient_LeaderDirectAndInProcess(t *testing.T) {
	rn, mux := ownershipCluster(t)
	ctx := context.Background()
	routes := &RemoteDeviceOwnershipRoutes{Backend: func() RemoteDeviceOwnershipBackend { return RaftOwnershipBackend{Node: rn} }}

	// this node ("a1") is the leader: in process
	self := NewRaftPeerOwnershipClient(&leaderPeers{self: "a1", leader: mux}, rn, routes)
	got, err := self.Claim(ctx, claimReq("a1", "s1", 0))
	if err != nil || got.GetRegistrationEpoch() != 1 {
		t.Fatalf("in-process claim = %v, %v", got, err)
	}
	if err := self.Release(ctx, &nexusv1.ReleaseRemoteDeviceOwnershipRequest{DeviceKey: "k1", DeviceId: "rd_1",
		OwnerNodeId: "a1", SessionId: "s1", ExpectedRegistrationEpoch: 1}); err != nil {
		t.Fatalf("in-process release: %v", err)
	}

	// follower "a2": calls the leader "a1" directly
	peers := &leaderPeers{self: "a2", leader: mux}
	c := NewRaftPeerOwnershipClient(peers, rn, nil)
	got, err = c.Claim(ctx, claimReq("a2", "s2", 1))
	if err != nil || got.GetRegistrationEpoch() != 2 {
		t.Fatalf("follower claim = %v, %v", got, err)
	}
	if len(peers.called) != 1 || peers.called[0] != "a1 /v1/peer/remote-devices/ownership/claim" {
		t.Fatalf("calls = %v", peers.called)
	}
	// a typed refusal is returned as is, never reconciled into success
	_, err = c.Claim(ctx, claimReq("a2", "s3", 0))
	var pe *PeerError
	if !errors.As(err, &pe) || pe.Err.GetCode() != rdpStaleEpoch && pe.Err.GetCode() != rdpAlreadyOwned {
		t.Fatalf("stale claim: %v", err)
	}
}

// A lost reply is reconciled with a linearizable read of the exact session and epoch: committed
// claims and releases are reported as committed, a request that never reached the leader is
// indeterminate (never rolled back or retried blindly).
func TestPeerOwnershipClient_LostReplyReconciliation(t *testing.T) {
	rn, mux := ownershipCluster(t)
	ctx := context.Background()
	peers := &leaderPeers{self: "a2", leader: mux}
	c := NewRaftPeerOwnershipClient(peers, rn, nil)

	peers.set(true, false)
	if _, err := c.Claim(ctx, claimReq("a2", "s1", 0)); !errors.Is(err, ErrOwnershipIndeterminate) {
		t.Fatalf("claim with lost request: %v", err)
	}
	peers.set(false, true)
	got, err := c.Claim(ctx, claimReq("a2", "s1", 0))
	if err != nil || got.GetRegistrationEpoch() != 1 || got.GetDeviceId() != "rd_1" {
		t.Fatalf("claim with lost reply = %v, %v", got, err)
	}

	// lease projection: a lost grant reply reconciles to revision 1
	grant := &nexusv1.SyncRemoteDeviceLeaseProjectionRequest{DeviceKey: "k1", DeviceId: "rd_1", OwnerNodeId: "a2",
		SessionId: "s1", ExpectedRegistrationEpoch: 1, Lease: &nexusv1.RemoteDeviceLease{LeaseId: "l1", DeviceId: "rd_1"}}
	if rev, err := c.SyncLeaseProjection(ctx, grant); err != nil || rev != 1 {
		t.Fatalf("grant with lost reply = %d, %v", rev, err)
	}
	// lease 1 cleared (1 -> 2), lease 2 granted (2 -> 3), all replies lost
	clear1 := &nexusv1.SyncRemoteDeviceLeaseProjectionRequest{DeviceKey: "k1", DeviceId: "rd_1", OwnerNodeId: "a2",
		SessionId: "s1", ExpectedRegistrationEpoch: 1, ExpectedProjectionRevision: 1}
	if rev, err := c.SyncLeaseProjection(ctx, clear1); err != nil || rev != 2 {
		t.Fatalf("clear with lost reply = %d, %v", rev, err)
	}
	grant2 := &nexusv1.SyncRemoteDeviceLeaseProjectionRequest{DeviceKey: "k1", DeviceId: "rd_1", OwnerNodeId: "a2",
		SessionId: "s1", ExpectedRegistrationEpoch: 1, ExpectedProjectionRevision: 2, Lease: &nexusv1.RemoteDeviceLease{LeaseId: "l2", DeviceId: "rd_1"}}
	if rev, err := c.SyncLeaseProjection(ctx, grant2); err != nil || rev != 3 {
		t.Fatalf("grant 2 with lost reply = %d, %v", rev, err)
	}
	// reconciling the old clear now reports it stale, never "committed" over lease 2
	if _, err := c.ReconcileLeaseProjection(ctx, clear1); err == nil {
		t.Fatal("old clear reconciled as committed after lease 2")
	}
	row, _, _ := rn.ClusterFSM().RemoteDevice("k1")
	if row.ProjectionRevision != 3 || !bytes.Contains(row.Lease, []byte("l2")) {
		t.Fatalf("row after reconciliation = %+v", row)
	}

	// release with a lost reply reconciles as released
	rel := &nexusv1.ReleaseRemoteDeviceOwnershipRequest{DeviceKey: "k1", DeviceId: "rd_1", OwnerNodeId: "a2",
		SessionId: "s1", ExpectedRegistrationEpoch: 1}
	peers.set(true, false)
	if err := c.Release(ctx, rel); !errors.Is(err, ErrOwnershipIndeterminate) {
		t.Fatalf("release with lost request: %v", err)
	}
	peers.set(false, true)
	if err := c.Release(ctx, rel); err != nil {
		t.Fatalf("release with lost reply: %v", err)
	}
	// a delayed claim reply for the old session reconciles as superseded
	if _, err := c.ReconcileClaim(ctx, claimReq("a2", "s1", 0)); err == nil {
		t.Fatal("released claim reconciled as owned")
	}
}

// Without a leader the client fails closed.
func TestPeerOwnershipClient_NoLeader(t *testing.T) {
	c := &PeerOwnershipClient{Peers: &leaderPeers{self: "a2"}, Leader: func() string { return "" }}
	if _, err := c.Claim(context.Background(), claimReq("a2", "s1", 0)); err == nil {
		t.Fatal("claim without a leader succeeded")
	}
}
