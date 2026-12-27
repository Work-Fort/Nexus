// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/transport"
)

const (
	vmDialProbeTimeout = 500 * time.Millisecond
	vmPeerProbeTimeout = 2 * time.Second
	maxPeerVMListBytes = 16 << 20
)

type clusterVMForwarder struct {
	mu     sync.RWMutex
	selfID string
	fsm    *consensus.ClusterFSM
	rn     *consensus.RaftNode
	pool   *transport.EndpointPool
	rt     http.RoundTripper
}

func newClusterVMForwarder() *clusterVMForwarder {
	return &clusterVMForwarder{}
}

func (f *clusterVMForwarder) SetTransport(rt http.RoundTripper) {
	f.mu.Lock()
	f.rt = rt
	f.mu.Unlock()
}

func (f *clusterVMForwarder) SetPool(pool *transport.EndpointPool) {
	f.mu.Lock()
	f.pool = pool
	f.mu.Unlock()
}

func (f *clusterVMForwarder) SetConsensus(nodeID string, rn *consensus.RaftNode) {
	f.mu.Lock()
	f.selfID = nodeID
	f.rn = rn
	if rn != nil {
		f.fsm = rn.ClusterFSM()
	} else {
		f.fsm = nil
	}
	f.mu.Unlock()
}

func (f *clusterVMForwarder) SetFSMForTest(selfID string, fsm *consensus.ClusterFSM) {
	f.mu.Lock()
	f.selfID = selfID
	f.fsm = fsm
	f.mu.Unlock()
}

func (f *clusterVMForwarder) SelfID() string {
	f.mu.RLock()
	id := f.selfID
	f.mu.RUnlock()
	return id
}

func (f *clusterVMForwarder) PeerTransport() http.RoundTripper {
	f.mu.RLock()
	rt := f.rt
	f.mu.RUnlock()
	return rt
}

// Peers lists the other nodes that may hold VMs or remote devices: never this
// node, and with the cluster directory known never a witness (witnesses hold no
// workloads and serve no VM or remote device routes) or a removed node.
// Ephemeral non-voters stay: an unreachable one must fail closed, since a
// timeout cannot tell sleep from a partition.
func (f *clusterVMForwarder) Peers() []string {
	f.mu.RLock()
	pool := f.pool
	fsm := f.fsm
	selfID := f.selfID
	f.mu.RUnlock()
	if pool == nil {
		return nil
	}
	all := pool.Peers()
	out := make([]string, 0, len(all))
	for _, peer := range all {
		if peer == "" || peer == selfID {
			continue
		}
		if fsm != nil {
			if rec, ok, err := fsm.Node(peer); err == nil && ok && (rec.Role == consensus.RoleWitness || rec.Removed) {
				continue
			}
		}
		out = append(out, peer)
	}
	return out
}

// ResolveVMOwner reports the replicated placement of vmRef: its canonical VM
// ID and owner node, when the cluster directory records it.
func (f *clusterVMForwarder) ResolveVMOwner(vmRef string) (canonicalID, ownerNodeID string, ok bool) {
	f.mu.RLock()
	fsm := f.fsm
	f.mu.RUnlock()
	if fsm == nil {
		return "", "", false
	}
	rec, found, err := fsm.ResolveVM(vmRef)
	if err != nil || !found || rec.ID == "" || rec.Owner() == "" {
		return "", "", false
	}
	return rec.ID, rec.Owner(), true
}

func (f *clusterVMForwarder) FetchPeerVMs(ctx context.Context, peer, rawQuery string) ([]byte, int, error) {
	f.mu.RLock()
	selfID := f.selfID
	pool := f.pool
	rt := f.rt
	f.mu.RUnlock()
	if pool == nil {
		return nil, 0, fmt.Errorf("peer pool not initialized")
	}

	path := "/v1/vms"
	if rawQuery != "" {
		path += "?" + rawQuery
	}
	client := &http.Client{
		Transport: &forwardedByTransport{base: rt, from: selfID},
		Timeout:   vmPeerProbeTimeout,
	}
	resp, _, err := pool.Do(ctx, client, peer, http.MethodGet, path, nil, "")
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPeerVMListBytes))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}

// StreamPeerEvents opens peer's GET /v1/vms/events stream. The request is
// marked as forwarded, so the peer serves only its own events.
func (f *clusterVMForwarder) StreamPeerEvents(ctx context.Context, peer, rawQuery string) (io.ReadCloser, error) {
	f.mu.RLock()
	selfID := f.selfID
	pool := f.pool
	rt := f.rt
	f.mu.RUnlock()
	if pool == nil {
		return nil, fmt.Errorf("peer pool not initialized")
	}
	urls := pool.URLs(peer)
	if len(urls) == 0 {
		return nil, fmt.Errorf("peer %q has no configured endpoint", peer)
	}
	// Not pool.Do: its primary-probe timeout would cut a long-lived stream.
	// No client timeout either: the stream stays open until ctx ends.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pickReachableBaseURL(ctx, urls)+httpapi.PeerEventsPath(rawQuery), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	client := &http.Client{Transport: &forwardedByTransport{base: rt, from: selfID}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("peer %s events: status %d", peer, resp.StatusCode)
	}
	return resp.Body, nil
}

func (f *clusterVMForwarder) ResolveVMPeerURL(ctx context.Context, vmRef string) (string, error) {
	f.mu.RLock()
	selfID := f.selfID
	fsm := f.fsm
	pool := f.pool
	rt := f.rt
	f.mu.RUnlock()

	if fsm != nil {
		if rec, ok, err := fsm.ResolveVM(vmRef); err == nil && ok && rec.Owner() != "" {
			if rec.Owner() == selfID {
				return "", nil
			}
			urls := pool.URLs(rec.Owner())
			if len(urls) == 0 {
				return "", fmt.Errorf("owner node %q has no configured endpoint", rec.Owner())
			}
			return pickReachableBaseURL(ctx, urls), nil
		}
	}

	if pool == nil {
		return "", nil
	}
	var candidates []string
	for _, peer := range pool.Peers() {
		if peer == "" || peer == selfID {
			continue
		}
		candidates = append(candidates, peer)
	}
	if len(candidates) == 0 {
		return "", nil
	}

	probeCtx, cancel := context.WithTimeout(ctx, vmPeerProbeTimeout)
	defer cancel()

	client := &http.Client{
		Transport: &forwardedByTransport{base: rt, from: selfID},
		Timeout:   vmPeerProbeTimeout,
	}
	path := "/v1/vms/" + url.PathEscape(vmRef)

	type probeHit struct {
		baseURL string
	}
	hits := make(chan probeHit, len(candidates))
	var wg sync.WaitGroup
	for _, peer := range candidates {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			resp, baseURL, err := pool.Do(probeCtx, client, p, http.MethodGet, path, nil, "")
			if err != nil {
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && baseURL != "" {
				hits <- probeHit{baseURL: baseURL}
			}
		}(peer)
	}
	go func() {
		wg.Wait()
		close(hits)
	}()

	for hit := range hits {
		return hit.baseURL, nil
	}
	return "", nil
}

func pickReachableBaseURL(ctx context.Context, urls []string) string {
	if len(urls) == 1 {
		return urls[0]
	}
	for _, raw := range urls {
		addr := hostPortForURL(raw)
		if addr == "" {
			continue
		}
		dCtx, cancel := context.WithTimeout(ctx, vmDialProbeTimeout)
		var d net.Dialer
		conn, err := d.DialContext(dCtx, "tcp", addr)
		cancel()
		if err == nil {
			_ = conn.Close()
			return raw
		}
	}
	return urls[0]
}

func hostPortForURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	if strings.Contains(u.Host, ":") {
		return u.Host
	}
	if u.Scheme == "https" {
		return net.JoinHostPort(u.Host, "443")
	}
	return net.JoinHostPort(u.Host, "80")
}

type forwardedByTransport struct {
	base http.RoundTripper
	from string
}

func (t *forwardedByTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	from := strings.TrimSpace(t.from)
	if from == "" {
		from = "nexus"
	}
	clone := req.Clone(req.Context())
	clone.Header.Set(httpapi.HeaderForwardedBy, from)
	return base.RoundTrip(clone)
}

// CallPeer sends body (ProtoJSON) with method to peer's path over the authenticated peer
// transport and returns the answer's body and status. It serves the peer-only
// /v1/peer/remote-devices routes.
func (f *clusterVMForwarder) CallPeer(ctx context.Context, peer, method, path string, body []byte) ([]byte, int, error) {
	f.mu.RLock()
	selfID := f.selfID
	pool := f.pool
	rt := f.rt
	f.mu.RUnlock()
	if pool == nil {
		return nil, 0, fmt.Errorf("peer pool not initialized")
	}
	client := &http.Client{
		Transport: &forwardedByTransport{base: rt, from: selfID},
		Timeout:   vmPeerProbeTimeout,
	}
	resp, _, err := pool.Do(ctx, client, peer, method, path, body, "application/json")
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxPeerVMListBytes))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return b, resp.StatusCode, nil
}

// DialPeerWebSocket opens a WebSocket to peer's path over the peer transport's
// TLS configuration (which reloads certificates on every handshake) and peer
// token, trying the peer's endpoints in failover order. It serves the
// lease-bound remote device streams.
func (f *clusterVMForwarder) DialPeerWebSocket(ctx context.Context, peer, path string) (*websocket.Conn, error) {
	f.mu.RLock()
	selfID := f.selfID
	pool := f.pool
	rt := f.rt
	f.mu.RUnlock()
	if pool == nil {
		return nil, fmt.Errorf("peer pool not initialized")
	}
	header := http.Header{}
	header.Set(httpapi.HeaderForwardedBy, selfID)
	dialer := websocket.Dialer{HandshakeTimeout: vmPeerProbeTimeout, Proxy: nil}
	for cur := rt; cur != nil; {
		if a, ok := cur.(interface{ ApplyPeerAuth(http.Header) }); ok {
			a.ApplyPeerAuth(header)
		}
		if t, ok := cur.(*http.Transport); ok {
			if t.TLSClientConfig != nil {
				dialer.TLSClientConfig = t.TLSClientConfig.Clone()
			}
			break
		}
		u, ok := cur.(interface{ Unwrap() http.RoundTripper })
		if !ok {
			break
		}
		cur = u.Unwrap()
	}
	var lastErr error
	for _, base := range pool.URLs(peer) {
		u, err := url.Parse(strings.TrimRight(base, "/") + path)
		if err != nil {
			lastErr = err
			continue
		}
		switch u.Scheme {
		case "https":
			u.Scheme = "wss"
		case "http":
			u.Scheme = "ws"
		}
		ws, resp, err := dialer.DialContext(ctx, u.String(), header)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err == nil {
			return ws, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("peer %s has no endpoints", peer)
	}
	return nil, lastErr
}

// remoteDeviceReadTimeout bounds the linearizable read behind remote-device routing.
const remoteDeviceReadTimeout = 3 * time.Second

// ActiveRemoteDeviceRows implements httpapi.RemoteDeviceOwnerDirectory: once the remote-device
// cutover is active it returns every ownership row after a linearizable read, failing closed
// (503) on quorum loss; before that it reports inactive so the legacy fan-out stays.
func (f *clusterVMForwarder) ActiveRemoteDeviceRows(ctx context.Context) ([]consensus.ClusterRemoteDevice, bool, error) {
	f.mu.RLock()
	fsm, rn := f.fsm, f.rn
	f.mu.RUnlock()
	if fsm == nil || rn == nil {
		return nil, false, nil
	}
	c, err := fsm.RemoteDeviceCutoverState()
	if err != nil {
		return nil, false, err
	}
	if c.State != consensus.RemoteDeviceCutoverActive {
		return nil, false, nil
	}
	if _, err := rn.LinearizableRead(ctx, remoteDeviceReadTimeout); err != nil {
		return nil, true, err
	}
	rows, err := fsm.RemoteDevices()
	return rows, true, err
}
