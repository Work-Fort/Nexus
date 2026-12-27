// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

type scriptedAnswer struct {
	body   []byte
	status int
	err    error
}

// scriptedPeers answers CallPeer from a script and records the requests.
type scriptedPeers struct {
	mu     sync.Mutex
	script []scriptedAnswer
	reqs   []*nexusv1.PeerAttachRemoteDeviceRequest
	paths  []string
}

func (p *scriptedPeers) SelfID() string  { return "node-b" }
func (p *scriptedPeers) Peers() []string { return []string{"node-a"} }
func (p *scriptedPeers) CallPeer(_ context.Context, peer, method, path string, body []byte) ([]byte, int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var r nexusv1.PeerAttachRemoteDeviceRequest
	_ = wire.Unmarshal(body, &r)
	p.reqs = append(p.reqs, &r)
	p.paths = append(p.paths, method+" "+peer+" "+path)
	a := p.script[0]
	if len(p.script) > 1 {
		p.script = p.script[1:]
	}
	return a.body, a.status, a.err
}

type fakeCreateBridges struct {
	mu        sync.Mutex
	bound     map[string]uint64
	committed []string
	ended     []string
	// recover is what RecoverAttachCommit answers; nil refuses.
	recover   func(deviceID, vmID, instanceID string) (string, uint64, error)
	recovered int
}

func (f *fakeCreateBridges) RecoverAttachCommit(_ context.Context, deviceID, vmID, instanceID string) (string, uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recovered++
	if f.recover == nil {
		return "", 0, errors.New("not committed")
	}
	return f.recover(deviceID, vmID, instanceID)
}

func (f *fakeCreateBridges) MarkAttachCommitted(id string, gen uint64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if g, ok := f.bound[id]; !ok || g != gen {
		return false
	}
	f.committed = append(f.committed, id)
	return true
}

func (f *fakeCreateBridges) EndLease(id, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ended = append(f.ended, id+":"+reason)
}

func okAttach(t *testing.T) scriptedAnswer {
	t.Helper()
	b, err := wire.Marshal(&nexusv1.PeerAttachRemoteDeviceResponse{LeaseId: "rdl_1", LeaseGeneration: 4, DeviceId: "rdev_1", Endpoint: "10.0.0.1:4000"})
	if err != nil {
		t.Fatal(err)
	}
	return scriptedAnswer{body: b, status: http.StatusOK}
}

func peerErr(t *testing.T, status int, code nexusv1.RemoteDevicePeerErrorCode) scriptedAnswer {
	t.Helper()
	b, err := wire.Marshal(&nexusv1.RemoteDevicePeerError{Code: code, Message: "refused"})
	if err != nil {
		t.Fatal(err)
	}
	return scriptedAnswer{body: b, status: status}
}

var testCand = remotedev.CrossNodeCandidate{NodeID: "node-a", DeviceID: "rdev_1", Kind: "adb", Serial: "S1", Owner: "alice", RegistrationEpoch: 7}

func vmLeaseReq() remotedev.CrossNodeLeaseRequest {
	return remotedev.CrossNodeLeaseRequest{Principal: "agent-w", VMID: "vm1", VMInstanceID: "inst1", RequestID: "att_1", BindIP: "10.0.0.1", ClientIP: "10.0.0.2"}
}

func newAttacher(p *scriptedPeers, br *fakeCreateBridges) *httpapi.PeerCrossNodeAttacher {
	return &httpapi.PeerCrossNodeAttacher{Peers: p, Bridges: br, Caller: func(context.Context) *nexusv1.PeerCallerIdentity {
		return &nexusv1.PeerCallerIdentity{Subject: "flow", OriginNodeId: "node-b"}
	}}
}

// A granted attach sends the exact typed target, the selector and epoch the
// view showed and target_node_id = this node, never an address; the 200
// commits the bridge and Release ends it through the bridge host.
func TestPeerCrossNodeAttacherGranted(t *testing.T) {
	p := &scriptedPeers{script: []scriptedAnswer{okAttach(t)}}
	br := &fakeCreateBridges{bound: map[string]uint64{"rdl_1": 4}}
	xl, err := newAttacher(p, br).Lease(context.Background(), testCand, vmLeaseReq())
	if err != nil {
		t.Fatal(err)
	}
	if xl.Endpoint != "10.0.0.1:4000" || len(br.committed) != 1 {
		t.Fatalf("endpoint %q committed %v", xl.Endpoint, br.committed)
	}
	r := p.reqs[0]
	if p.paths[0] != "POST node-a /v1/peer/remote-devices/rdev_1/attach" || r.GetTargetNodeId() != "node-b" ||
		r.GetTarget().GetVm().GetVmInstanceId() != "inst1" || r.GetExpectedRegistrationEpoch() != 7 ||
		r.GetExpectedOwner() != "alice" || r.GetWorkerPrincipal() != "agent-w" || r.GetRequestId() != "att_1" {
		t.Fatalf("request = %v %v", p.paths[0], r)
	}
	xl.Release(context.Background(), "vm deleted")
	if len(br.ended) != 1 || br.ended[0] != "rdl_1:vm deleted" {
		t.Fatalf("ended = %v", br.ended)
	}
}

// A lost answer is reconciled by replaying the same request_id.
func TestPeerCrossNodeAttacherReplaysRequestIDAfterLostReply(t *testing.T) {
	p := &scriptedPeers{script: []scriptedAnswer{{err: errors.New("connection reset")}, okAttach(t)}}
	br := &fakeCreateBridges{bound: map[string]uint64{"rdl_1": 4}}
	if _, err := newAttacher(p, br).Lease(context.Background(), testCand, vmLeaseReq()); err != nil {
		t.Fatal(err)
	}
	if len(p.reqs) != 2 || p.reqs[0].GetRequestId() != p.reqs[1].GetRequestId() {
		t.Fatalf("replays = %d", len(p.reqs))
	}
}

// Typed refusals map onto the cluster-wide aggregation; an old node without
// the route fails closed with no commit; an incomplete target is never sent.
func TestPeerCrossNodeAttacherRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		ans  scriptedAnswer
		want func(error) bool
	}{
		{"denied", peerErr(t, 403, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_FORBIDDEN), func(e error) bool {
			var d *domain.RemoteDeviceDeniedError
			return errors.As(e, &d)
		}},
		{"busy", peerErr(t, 409, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_ALREADY_LEASED), func(e error) bool { return errors.Is(e, domain.ErrRemoteDeviceLeased) }},
		{"selector", peerErr(t, 404, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_DEVICE_NOT_FOUND), func(e error) bool { return errors.Is(e, domain.ErrRemoteDeviceNotFound) }},
		{"stale epoch", peerErr(t, 409, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_STALE_REGISTRATION_EPOCH), func(e error) bool { return errors.Is(e, domain.ErrConflict) }},
		{"request_id conflict", peerErr(t, 409, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_REQUEST_ID_CONFLICT), func(e error) bool { return errors.Is(e, domain.ErrConflict) }},
		{"origin", peerErr(t, 403, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAUTHORIZED_PEER), func(e error) bool { return errors.Is(e, domain.ErrForbidden) }},
		{"old node 404", scriptedAnswer{body: []byte("404 page not found"), status: 404}, func(e error) bool { return errors.Is(e, domain.ErrUnavailable) }},
		{"old node 405", scriptedAnswer{status: 405}, func(e error) bool { return errors.Is(e, domain.ErrUnavailable) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &scriptedPeers{script: []scriptedAnswer{tc.ans}}
			br := &fakeCreateBridges{bound: map[string]uint64{"rdl_1": 4}}
			_, err := newAttacher(p, br).Lease(context.Background(), testCand, vmLeaseReq())
			if err == nil || !tc.want(err) {
				t.Fatalf("err = %v", err)
			}
			if len(br.committed) != 0 {
				t.Fatal("committed on a refusal")
			}
		})
	}

	p := &scriptedPeers{script: []scriptedAnswer{okAttach(t)}}
	br := &fakeCreateBridges{bound: map[string]uint64{"rdl_1": 4}}
	req := vmLeaseReq()
	req.VMInstanceID = ""
	if _, err := newAttacher(p, br).Lease(context.Background(), testCand, req); !errors.Is(err, domain.ErrValidation) || len(p.reqs) != 0 {
		t.Fatalf("incomplete target: err %v, calls %d", err, len(p.reqs))
	}
	// A 200 for a lease no bridge here holds is never used.
	br2 := &fakeCreateBridges{bound: map[string]uint64{}}
	if _, err := newAttacher(&scriptedPeers{script: []scriptedAnswer{okAttach(t)}}, br2).Lease(context.Background(), testCand, vmLeaseReq()); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("unbound: %v", err)
	}
	// A caller that entered at another node is never relayed (single hop).
	a := newAttacher(&scriptedPeers{script: []scriptedAnswer{okAttach(t)}}, br)
	a.Caller = func(context.Context) *nexusv1.PeerCallerIdentity {
		return &nexusv1.PeerCallerIdentity{Subject: "x", OriginNodeId: "node-c"}
	}
	if _, err := a.Lease(context.Background(), testCand, vmLeaseReq()); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("third node: %v", err)
	}
}

// When every /attach replay is lost, the target node asks the device node
// over /confirm: only committed=true (as RecoverAttachCommit reports it)
// yields a lease; otherwise the attach fails closed.
func TestPeerCrossNodeAttacherRecoversCommitThroughConfirm(t *testing.T) {
	lost := scriptedAnswer{err: errors.New("connection reset")}
	t.Run("committed", func(t *testing.T) {
		p := &scriptedPeers{script: []scriptedAnswer{lost}}
		br := &fakeCreateBridges{recover: func(dev, vm, inst string) (string, uint64, error) {
			if dev != "rdev_1" || vm != "vm1" || inst != "inst1" {
				return "", 0, errors.New("wrong target")
			}
			return "rdl_1", 4, nil
		}}
		xl, err := newAttacher(p, br).Lease(context.Background(), testCand, vmLeaseReq())
		if err != nil || br.recovered != 1 {
			t.Fatalf("lease = %v, recovered %d", err, br.recovered)
		}
		xl.Release(context.Background(), "done")
		if len(br.ended) != 1 || br.ended[0] != "rdl_1:done" {
			t.Fatalf("ended = %v", br.ended)
		}
	})
	t.Run("not committed", func(t *testing.T) {
		p := &scriptedPeers{script: []scriptedAnswer{lost}}
		br := &fakeCreateBridges{}
		if _, err := newAttacher(p, br).Lease(context.Background(), testCand, vmLeaseReq()); err == nil {
			t.Fatal("lease without a committed confirm")
		}
		if br.recovered != 1 || len(br.committed) != 0 {
			t.Fatalf("recovered %d committed %v", br.recovered, br.committed)
		}
	})
	t.Run("job attempt committed", func(t *testing.T) {
		p := &scriptedPeers{script: []scriptedAnswer{lost}}
		br := &fakeCreateBridges{recover: func(dev, key, inst string) (string, uint64, error) {
			if dev != "rdev_1" || key != remotedev.JobBridgeKey("job1") || inst != "att1" {
				return "", 0, errors.New("wrong target")
			}
			return "rdl_1", 4, nil
		}}
		req := remotedev.CrossNodeLeaseRequest{Principal: "agent-w", JobID: "job1", AttemptID: "att1", RequestID: "att_1"}
		if _, err := newAttacher(p, br).Lease(context.Background(), testCand, req); err != nil || br.recovered != 1 {
			t.Fatalf("lease = %v, recovered %d", err, br.recovered)
		}
	})
	t.Run("typed refusal never recovers", func(t *testing.T) {
		p := &scriptedPeers{script: []scriptedAnswer{peerErr(t, 403, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_FORBIDDEN)}}
		br := &fakeCreateBridges{recover: func(string, string, string) (string, uint64, error) { return "rdl_1", 4, nil }}
		if _, err := newAttacher(p, br).Lease(context.Background(), testCand, vmLeaseReq()); err == nil || br.recovered != 0 {
			t.Fatalf("err %v recovered %d", err, br.recovered)
		}
	})
}
