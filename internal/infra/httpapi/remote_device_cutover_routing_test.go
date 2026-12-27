// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// dirPeers is httpPeers plus the replicated ownership directory; it counts
// calls per peer, and "laptop" is an offline ephemeral node.
type dirPeers struct {
	httpPeers
	mu     sync.Mutex
	calls  map[string]int
	rows   []consensus.ClusterRemoteDevice
	active bool
	err    error
}

func (p *dirPeers) CallPeer(ctx context.Context, peer, method, path string, body []byte) ([]byte, int, error) {
	p.mu.Lock()
	p.calls[peer]++
	p.mu.Unlock()
	if peer == "laptop" || p.urls[peer] == "" {
		return nil, 0, errors.New("peer unreachable")
	}
	return p.httpPeers.CallPeer(ctx, peer, method, path, body)
}

func (p *dirPeers) ActiveRemoteDeviceRows(context.Context) ([]consensus.ClusterRemoteDevice, bool, error) {
	return p.rows, p.active, p.err
}

func (p *dirPeers) count(peer string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls[peer]
}

// After the cutover, GET /v1/remote-devices and lease calls ask only the
// owner node from the replicated ownership: an offline ephemeral laptop that
// owns nothing receives zero RPCs and no longer fails the lease path with 503.
// Before the cutover the legacy fan-out (and its fail-closed 503) stays.
func TestRemoteDeviceCutoverRoutesOnlyToOwner(t *testing.T) {
	a := newRDevServer(t, "")
	a.connect("?owner=alice", "SER1")
	_, list := a.do(http.MethodGet, "/v1/remote-devices", nil)
	id := list["devices"].([]any)[0].(map[string]any)["id"].(string)

	peers := &dirPeers{httpPeers: httpPeers{self: "c", urls: map[string]string{"a": a.srv.URL, "laptop": "http://laptop.invalid"}}, calls: map[string]int{}}
	mgrC := remotedev.New(remotedev.Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	t.Cleanup(mgrC.Close)
	mux := http.NewServeMux()
	httpapi.RegisterClusterRemoteDeviceRoutes(mux, mgrC, nil, peers)
	c := httptest.NewServer(mux)
	t.Cleanup(c.Close)

	// legacy: the unreachable laptop fails the targeted lease closed
	if code, _ := doJSON(t, http.MethodPost, c.URL+"/v1/remote-devices/"+id+"/lease", map[string]any{"ttl_sec": 60}); code != http.StatusServiceUnavailable {
		t.Fatalf("legacy lease with an unreachable peer: %d", code)
	}

	peers.active = true
	peers.rows = []consensus.ClusterRemoteDevice{{DeviceKey: "k1", DeviceID: id, OwnerNodeID: "a", Active: true, RegistrationEpoch: 1}}
	before := peers.count("laptop")
	allCalls := func() int { return peers.count("a") + peers.count("gone") + peers.count("laptop") }
	listCalls := allCalls()
	if code, got := doJSON(t, http.MethodGet, c.URL+"/v1/remote-devices", nil); code != http.StatusOK || len(got["devices"].([]any)) != 1 {
		t.Fatalf("list after cutover: %d %v", code, got)
	}
	if n := allCalls() - listCalls; n != 0 {
		t.Fatalf("GET /v1/remote-devices after cutover made %d peer RPCs, want 0", n)
	}
	code, l := doJSON(t, http.MethodPost, c.URL+"/v1/remote-devices/"+id+"/lease", map[string]any{"ttl_sec": 60})
	if code != http.StatusOK || l["lease_id"] == "" {
		t.Fatalf("lease after cutover: %d %v", code, l)
	}
	if code, _ := doJSON(t, http.MethodDelete, c.URL+"/v1/remote-devices/"+id+"/lease", nil); code != http.StatusNoContent {
		t.Fatalf("unlease after cutover: %d", code)
	}
	if n := peers.count("laptop") - before; n != 0 {
		t.Fatalf("offline ephemeral laptop got %d RPCs after cutover", n)
	}

	// A device whose owner is lost: hidden from the listing once its
	// liveness passed, but a lease fails closed with 503, never 404.
	peers.rows = append(peers.rows, consensus.ClusterRemoteDevice{DeviceKey: "k2", DeviceID: "rdev_lost", OwnerNodeID: "gone", Active: true, RegistrationEpoch: 3, LivenessExpiresAt: 1})
	if code, got := doJSON(t, http.MethodGet, c.URL+"/v1/remote-devices", nil); code != http.StatusOK || len(got["devices"].([]any)) != 1 {
		t.Fatalf("list with a lost owner: %d %v", code, got)
	}
	if peers.count("gone") != 0 {
		t.Fatal("listing asked a node whose rows are past liveness")
	}
	if code, _ := doJSON(t, http.MethodPost, c.URL+"/v1/remote-devices/rdev_lost/lease", map[string]any{"ttl_sec": 60}); code != http.StatusServiceUnavailable {
		t.Fatalf("lease on a lost owner: %d", code)
	}
	// The listing answers from the replicated rows alone: a live row on an
	// unreachable owner is listed without asking (or stalling on) it, and the
	// replicated lease projection appears, never the bridge endpoint.
	peers.rows = append(peers.rows, consensus.ClusterRemoteDevice{DeviceKey: "k3", DeviceID: "rdev_far", OwnerNodeID: "gone", Active: true, RegistrationEpoch: 2,
		DeviceOwner: "bob", Kind: "usb", Serial: "SER3", ConnectedAt: 1_700_000_000_000,
		Lease: []byte(`{"lease_id":"rlease_x","vm_id":"vm1","lessee":"bob","endpoint":"10.0.0.1:1"}`)})
	listCalls = allCalls()
	code, got := doJSON(t, http.MethodGet, c.URL+"/v1/remote-devices", nil)
	if code != http.StatusOK || len(got["devices"].([]any)) != 2 {
		t.Fatalf("list with a replicated lease: %d %v", code, got)
	}
	if n := allCalls() - listCalls; n != 0 {
		t.Fatalf("listing made %d peer RPCs after cutover, want 0", n)
	}
	var far map[string]any
	for _, d := range got["devices"].([]any) {
		if d.(map[string]any)["id"] == "rdev_far" {
			far = d.(map[string]any)
		}
	}
	lease, _ := far["lease"].(map[string]any)
	if far["owner"] != "bob" || far["serial"] != "SER3" || lease["lease_id"] != "rlease_x" || lease["endpoint"] != nil {
		t.Fatalf("replicated row view: %v", far)
	}
	peers.rows = peers.rows[:len(peers.rows)-1]

	// unknown device: 404 without asking anyone
	calls := peers.count("a") + peers.count("gone") + peers.count("laptop")
	if code, _ := doJSON(t, http.MethodPost, c.URL+"/v1/remote-devices/rdev_none/lease", map[string]any{"ttl_sec": 60}); code != http.StatusNotFound {
		t.Fatalf("lease on an unknown device: %d", code)
	}
	if peers.count("a")+peers.count("gone")+peers.count("laptop") != calls {
		t.Fatal("unknown device fanned out")
	}
	// quorum loss: fail closed
	peers.err = errors.New("no quorum")
	if code, _ := doJSON(t, http.MethodGet, c.URL+"/v1/remote-devices", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("list on quorum loss: %d", code)
	}
	if code, _ := doJSON(t, http.MethodPost, c.URL+"/v1/remote-devices/"+id+"/lease", map[string]any{"ttl_sec": 60}); code != http.StatusServiceUnavailable {
		t.Fatalf("lease on quorum loss: %d", code)
	}
}
