// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// recordingPeers answers device queries like fakePeers and records every
// other peer call (forwards) so a test can prove none happened.
type recordingPeers struct {
	*fakePeers
	mu    sync.Mutex
	calls []string
}

func (r *recordingPeers) CallPeer(ctx context.Context, peer, method, path string, body []byte) ([]byte, int, error) {
	r.mu.Lock()
	r.calls = append(r.calls, method+" "+path)
	r.mu.Unlock()
	if path == "/v1/peer/remote-devices/query" {
		return r.fakePeers.CallPeer(ctx, peer, method, path, body)
	}
	return nil, http.StatusServiceUnavailable, nil
}

func (r *recordingPeers) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func TestRemoteDeviceExtendIngressRefusesInvalidDurationBeforeForward(t *testing.T) {
	peers := &recordingPeers{fakePeers: &fakePeers{self: "c", answers: map[string]*nexusv1.QueryLocalRemoteDevicesResponse{
		"a": {NodeId: "a", Devices: []*nexusv1.LocalRemoteDeviceRecord{rec("d1", "a")}},
	}}}
	mux := http.NewServeMux()
	RegisterClusterRemoteDeviceRoutes(mux, emptyMgr(), nil, peers)
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	bad := map[string]*nexusv1.ExtendRemoteDeviceLeaseRequest{
		"empty":                    {},
		"zero ttl":                 {TtlSec: 0},
		"negative ttl":             {TtlSec: -5},
		"ttl and until_revoked":    {TtlSec: 60, UntilRevoked: true},
		"expires and until_revoke": {ExpiresAt: future, UntilRevoked: true},
		"ttl and expires":          {TtlSec: 60, ExpiresAt: future},
		"past expires_at":          {ExpiresAt: past},
		"unparsable expires_at":    {ExpiresAt: "tomorrow"},
	}
	for name, body := range bad {
		b, _ := wire.Marshal(body)
		r := httptest.NewRequest(http.MethodPatch, "/v1/remote-devices/d1/lease", bytes.NewReader(b))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: ingress got %d %s, want 400", name, w.Code, w.Body)
		}
	}
	if n := peers.count(); n != 0 {
		t.Fatalf("ingress made %d peer calls for invalid bodies: %v", n, peers.calls)
	}
	// An empty raw body is refused the same way.
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPatch, "/v1/remote-devices/d1/lease", nil))
	if w.Code != http.StatusBadRequest || peers.count() != 0 {
		t.Fatalf("empty raw body: %d %s, peer calls %d", w.Code, w.Body, peers.count())
	}
	// A valid body does reach peer resolution and forwarding.
	b, _ := wire.Marshal(&nexusv1.ExtendRemoteDeviceLeaseRequest{UntilRevoked: true})
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPatch, "/v1/remote-devices/d1/lease", bytes.NewReader(b)))
	if peers.count() == 0 {
		t.Fatalf("valid body was not resolved/forwarded: %d %s", w.Code, w.Body)
	}
}

func TestPeerRemoteDeviceExtendRefusesInvalidDuration(t *testing.T) {
	mux := http.NewServeMux()
	RegisterClusterRemoteDeviceRoutes(mux, emptyMgr(), nil, &fakePeers{self: "a"})
	peerC := auth.Principal{AuthMethod: auth.AuthMethodDevicePeer, DevicePeerID: "c"}
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	for name, body := range map[string]*nexusv1.ExtendRemoteDeviceLeaseRequest{
		"absent request":        nil,
		"empty":                 {},
		"ttl and until_revoked": {TtlSec: 60, UntilRevoked: true},
		"ttl and expires":       {TtlSec: 60, ExpiresAt: future},
	} {
		b, _ := wire.Marshal(&nexusv1.PeerExtendRemoteDeviceLeaseRequest{Caller: caller, Request: body, ExpectedLeaseId: "l", ExpectedLeaseGeneration: 1})
		r := httptest.NewRequest(http.MethodPatch, "/v1/peer/remote-devices/d1/lease", bytes.NewReader(b))
		r = r.WithContext(auth.WithPrincipal(r.Context(), peerC))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: peer route got %d %s, want 400", name, w.Code, w.Body)
		}
	}
}
