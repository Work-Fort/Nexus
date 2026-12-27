// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// denyAuthz allows every principal except those in deny, and counts calls.
type denyAuthz struct {
	mu    sync.Mutex
	deny  map[string]bool
	calls int
}

func (a *denyAuthz) CheckDeviceUse(_ context.Context, req domain.RemoteDeviceAuthzRequest) (bool, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	if a.deny[req.Principal] {
		return false, "not granted", nil
	}
	return true, "", nil
}

func (a *denyAuthz) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls
}

const attachPolicy = `{"nexus": [
	{"principals": ["alice"], "capabilities": ["vm:launch"]},
	{"principals": ["flow"], "capabilities": ["vm:launch", "device:use", "device:delegate"]},
	{"principals": ["personal"], "capabilities": ["vm:launch", "device:use"]}
]}`

type attachEnv struct {
	s      *rdevServer
	az     *denyAuthz
	id     string
	binds  atomic.Int32
	bindFn func(remotedev.AttachBindRequest) (remotedev.AttachBound, error)
}

// newAttachEnv serves a device node (auth disabled at the transport, so the
// forwarded caller is "unauthenticated") holding alice's device SER1.
func newAttachEnv(t *testing.T, withBinder bool) *attachEnv {
	t.Helper()
	pe, err := auth.ParsePolicy([]byte(attachPolicy))
	if err != nil {
		t.Fatal(err)
	}
	e := &attachEnv{az: &denyAuthz{deny: map[string]bool{"denied-worker": true, "alice": true}}}
	e.s = newRDevServerWith(t, rdevOptions{policy: pe, authz: e.az})
	e.s.connect("?owner=alice", "SER1")
	e.id = deviceID(t, e.s)
	e.bindFn = func(r remotedev.AttachBindRequest) (remotedev.AttachBound, error) {
		return remotedev.AttachBound{LeaseID: "lease-" + r.RequestID, Generation: 1, Endpoint: "10.0.0.2:5555"}, nil
	}
	if withBinder {
		e.s.mgr.SetAttachBinder(func(_ context.Context, r remotedev.AttachBindRequest) (remotedev.AttachBound, error) {
			e.binds.Add(1)
			return e.bindFn(r)
		})
	}
	return e
}

func (e *attachEnv) req(caller, worker string) *nexusv1.PeerAttachRemoteDeviceRequest {
	return &nexusv1.PeerAttachRemoteDeviceRequest{
		Caller:          &nexusv1.PeerCallerIdentity{Subject: caller, AuthMethod: "unauthenticated", OriginNodeId: "node-b"},
		WorkerPrincipal: worker,
		ExpectedOwner:   "alice",
		ExpectedKind:    "adb",
		ExpectedSerial:  "SER1",
		TargetNodeId:    "node-b",
		Target: &nexusv1.PeerRemoteDeviceTarget{Target: &nexusv1.PeerRemoteDeviceTarget_Job{
			Job: &nexusv1.PeerAttachJobTarget{JobId: "j1", AttemptId: "a1"},
		}},
		TtlSec:    60,
		RequestId: "r1",
	}
}

func (e *attachEnv) post(t *testing.T, m *nexusv1.PeerAttachRemoteDeviceRequest) (int, *nexusv1.PeerAttachRemoteDeviceResponse, *nexusv1.RemoteDevicePeerError) {
	t.Helper()
	body, err := wire.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(e.s.srv.URL+"/v1/peer/remote-devices/"+e.id+"/attach", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusOK {
		var out nexusv1.PeerAttachRemoteDeviceResponse
		if err := wire.Unmarshal(b, &out); err != nil {
			t.Fatalf("decode %s: %v", b, err)
		}
		return resp.StatusCode, &out, nil
	}
	var pe nexusv1.RemoteDevicePeerError
	_ = wire.Unmarshal(b, &pe)
	return resp.StatusCode, nil, &pe
}

func TestPeerAttachGrantedAndReplayed(t *testing.T) {
	e := newAttachEnv(t, true)
	code, out, perr := e.post(t, e.req("flow", "agent-w"))
	if code != http.StatusOK {
		t.Fatalf("attach = %d %v", code, perr)
	}
	if out.GetLeaseId() != "lease-r1" || out.GetEndpoint() != "10.0.0.2:5555" || out.GetExpiresAt() == "" {
		t.Fatalf("attach = %+v", out)
	}
	if !e.s.mgr.AttachLedger().Committed("lease-r1") {
		t.Fatal("lease not committed in the ledger")
	}
	calls := e.az.count()
	// Same request_id, identical inputs, a longer ttl: the original lease and
	// expiry, authorization rechecked, no second bind.
	again := e.req("flow", "agent-w")
	again.TtlSec = 3600
	code, out2, perr := e.post(t, again)
	if code != http.StatusOK || out2.GetLeaseId() != out.GetLeaseId() || out2.GetExpiresAt() != out.GetExpiresAt() {
		t.Fatalf("replay = %d %+v %v", code, out2, perr)
	}
	if e.binds.Load() != 1 {
		t.Fatalf("binds = %d, want 1", e.binds.Load())
	}
	if e.az.count() != calls+1 {
		t.Fatal("replay did not recheck authorization")
	}
	// Changed bound inputs conflict.
	changed := e.req("flow", "agent-w")
	changed.Target = &nexusv1.PeerRemoteDeviceTarget{Target: &nexusv1.PeerRemoteDeviceTarget_Job{
		Job: &nexusv1.PeerAttachJobTarget{JobId: "j1", AttemptId: "a2"},
	}}
	if code, _, perr := e.post(t, changed); code != http.StatusConflict || perr.GetCode() != nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_REQUEST_ID_CONFLICT {
		t.Fatalf("changed inputs = %d %v", code, perr)
	}
	// An ended request_id never leases again.
	e.s.mgr.AttachLedger().EndLease("lease-r1")
	if code, _, perr := e.post(t, e.req("flow", "agent-w")); code != http.StatusConflict || perr.GetCode() != nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_REQUEST_ID_CONFLICT {
		t.Fatalf("ended request_id = %d %v", code, perr)
	}
	if e.binds.Load() != 1 {
		t.Fatalf("binds = %d after refusals, want 1", e.binds.Load())
	}
}

func TestPeerAttachRefusals(t *testing.T) {
	forbidden := nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_FORBIDDEN
	cases := map[string]struct {
		mut      func(*nexusv1.PeerAttachRemoteDeviceRequest)
		status   int
		code     nexusv1.RemoteDevicePeerErrorCode
		askAuthz bool
	}{
		// Personal device:use never authorizes acting for another worker,
		// even one the authorizer would allow.
		"delegation refused": {func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.Caller.Subject = "personal" }, http.StatusForbidden, forbidden, false},
		// The caller owns the phone, but the worker is still checked (no
		// owner-lend bypass) and is denied.
		"owner caller, denied worker": {func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.Caller.Subject, r.WorkerPrincipal = "alice", "alice" }, http.StatusForbidden, forbidden, true},
		"denied worker":               {func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.WorkerPrincipal = "denied-worker" }, http.StatusForbidden, forbidden, true},
		"owner mismatch":              {func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.ExpectedOwner = "bob" }, http.StatusNotFound, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_DEVICE_NOT_FOUND, false},
		"serial mismatch":             {func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.ExpectedSerial = "OTHER" }, http.StatusNotFound, nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_DEVICE_NOT_FOUND, false},
		"origin is not the target": {func(r *nexusv1.PeerAttachRemoteDeviceRequest) { r.TargetNodeId = "node-c" }, http.StatusForbidden,
			nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_UNAUTHORIZED_PEER, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e := newAttachEnv(t, true)
			r := e.req("flow", "agent-w")
			c.mut(r)
			code, _, perr := e.post(t, r)
			if code != c.status || perr.GetCode() != c.code {
				t.Fatalf("= %d %v, want %d %v", code, perr, c.status, c.code)
			}
			if e.binds.Load() != 0 {
				t.Fatal("bound despite refusal")
			}
			if asked := e.az.count() > 0; asked != c.askAuthz {
				t.Fatalf("authorizer asked = %v, want %v", asked, c.askAuthz)
			}
			// A refusal before the ledger leaves the request_id unused.
			if code, _, perr := e.post(t, e.req("flow", "agent-w")); code != http.StatusOK {
				t.Fatalf("clean retry = %d %v", code, perr)
			}
		})
	}
}

// Without a binder (a node not wired for create-time attach) the route fails
// closed with 503 and no side effect.
func TestPeerAttachWithoutBinderFailsClosed(t *testing.T) {
	e := newAttachEnv(t, false)
	if code, _, perr := e.post(t, e.req("flow", "agent-w")); code != http.StatusServiceUnavailable {
		t.Fatalf("= %d %v", code, perr)
	}
	if d, _ := e.s.mgr.Get(e.id); d.Lease != nil {
		t.Fatal("leased without a binder")
	}
}

// A failed bind cancels the reservation: the same request_id then conflicts
// instead of leasing again.
func TestPeerAttachFailedBindNeverReleases(t *testing.T) {
	e := newAttachEnv(t, true)
	e.bindFn = func(remotedev.AttachBindRequest) (remotedev.AttachBound, error) {
		return remotedev.AttachBound{}, domain.ErrRemoteDeviceLeased
	}
	if code, _, perr := e.post(t, e.req("flow", "agent-w")); code != http.StatusConflict ||
		perr.GetCode() != nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_ALREADY_LEASED {
		t.Fatalf("busy = %d %v", code, perr)
	}
	e.bindFn = func(r remotedev.AttachBindRequest) (remotedev.AttachBound, error) {
		return remotedev.AttachBound{LeaseID: "x", Generation: 1}, nil
	}
	if code, _, perr := e.post(t, e.req("flow", "agent-w")); code != http.StatusConflict ||
		perr.GetCode() != nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_REQUEST_ID_CONFLICT {
		t.Fatalf("retry after failed bind = %d %v", code, perr)
	}
	if e.binds.Load() != 1 {
		t.Fatalf("binds = %d, want 1", e.binds.Load())
	}
}

// A lease released between bind and commit ends its request_id: the attach
// answers EXPIRED and a repeat conflicts.
func TestPeerAttachLeaseGoneBeforeCommit(t *testing.T) {
	e := newAttachEnv(t, true)
	e.bindFn = func(r remotedev.AttachBindRequest) (remotedev.AttachBound, error) {
		return remotedev.AttachBound{LeaseID: "gone", Generation: 1, Live: func() bool { return false }}, nil
	}
	if code, _, perr := e.post(t, e.req("flow", "agent-w")); code != http.StatusConflict ||
		perr.GetCode() != nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_EXPIRED {
		t.Fatalf("= %d %v", code, perr)
	}
	if e.s.mgr.AttachLedger().Committed("gone") {
		t.Fatal("dead lease stayed committed")
	}
	if code, _, perr := e.post(t, e.req("flow", "agent-w")); code != http.StatusConflict ||
		perr.GetCode() != nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_REQUEST_ID_CONFLICT {
		t.Fatalf("repeat = %d %v", code, perr)
	}
}

// A reservation that ends while the bind runs (commit refused) releases the
// bound lease: no orphan lease survives an uncommitted request_id.
func TestPeerAttachCommitRefusedReleasesLease(t *testing.T) {
	e := newAttachEnv(t, true)
	var released atomic.Int32
	e.bindFn = func(r remotedev.AttachBindRequest) (remotedev.AttachBound, error) {
		e.s.mgr.AttachLedger().Cancel(r.RequestID)
		return remotedev.AttachBound{LeaseID: "orphan", Generation: 1,
			Release: func(context.Context) { released.Add(1) }}, nil
	}
	if code, _, perr := e.post(t, e.req("flow", "agent-w")); code != http.StatusConflict ||
		perr.GetCode() != nexusv1.RemoteDevicePeerErrorCode_REMOTE_DEVICE_PEER_ERROR_CODE_EXPIRED {
		t.Fatalf("= %d %v", code, perr)
	}
	if released.Load() != 1 {
		t.Fatalf("released = %d, want 1", released.Load())
	}
}
