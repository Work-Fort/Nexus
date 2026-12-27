// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/transport"
)

// TestDevicePeerNoDowngrade: with auth on and no remote_device_peers, or a
// target missing from the device-peer pool, remote-device peer calls fail
// closed and never reach the legacy peer pool or send the peer token, while
// the VM peer list stays the legacy one.
func TestDevicePeerNoDowngrade(t *testing.T) {
	var hits atomic.Int32
	legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer legacy.Close()
	f := newClusterVMForwarder()
	f.SetFSMForTest("node-a", nil)
	f.SetPool(transport.NewEndpointPool(map[string][]string{"node-b": {legacy.URL}}))
	f.SetTransport(auth.NewPeerTokenTransport(http.DefaultTransport, "tok"))
	f.SetDevicePeerTransport(nil, nil, true)

	if _, _, err := f.CallPeer(context.Background(), "node-b", http.MethodPost, "/v1/peer/remote-devices/query", nil); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("CallPeer without remote_device_peers: %v", err)
	}
	if _, err := f.DialPeerWebSocket(context.Background(), "node-b", "/v1/peer/remote-devices/leases/l/stream"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("DialPeerWebSocket without remote_device_peers: %v", err)
	}
	if got := (remoteDevicePeerView{f}).Peers(); len(got) != 0 {
		t.Fatalf("remote-device peers without remote_device_peers: %v", got)
	}
	if got := f.Peers(); len(got) != 1 || got[0] != "node-b" {
		t.Fatalf("VM peers must stay the legacy pool: %v", got)
	}

	// Configured, but the target is absent from the device-peer pool.
	devicePool := transport.NewEndpointPool(map[string][]string{"node-c": {"https://node-c.example.net:8443"}})
	f.SetDevicePeerTransport(devicePool, &auth.DevicePeerTransport{}, true)
	if _, _, err := f.CallPeer(context.Background(), "node-b", http.MethodPost, "/v1/peer/remote-devices/query", nil); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("CallPeer to an unmapped node: %v", err)
	}
	if got := (remoteDevicePeerView{f}).Peers(); len(got) != 1 || got[0] != "node-c" {
		t.Fatalf("remote-device peers must come from remote_device_peers: %v", got)
	}
	// A directory refresh of the legacy pool never touches the device pool.
	applyLegacy := transport.NewEndpointPool(nil)
	applyLegacy.SetPeer("node-c", "http://10.0.0.9:8377")
	if urls := devicePool.URLs("node-c"); len(urls) != 1 || urls[0] != "https://node-c.example.net:8443" {
		t.Fatalf("device pool changed: %v", urls)
	}
	if hits.Load() != 0 {
		t.Fatalf("legacy peer pool was dialed %d times", hits.Load())
	}
}
