// Package peerclient is the adapter for the head's side of a lease: HTTP calls to the
// peripheral's daemon (POST /v1/worker/leases and the rest), over its configured URL, the
// control path. It forwards to the addresses of the configuration only.
package peerclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/internal/infra/transport"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Client implements domain.WorkerPeers and domain.ClusterPeers using an EndpointPool so
// calls automatically fail over to configured fallback URLs when primary links drop.
type Client struct {
	pool *transport.EndpointPool
	http *http.Client
	// long is for the calls that read big files on the peer (sums): the caller's context is the limit.
	long *http.Client
}

var _ domain.WorkerPeers = (*Client)(nil)
var _ domain.TierPeers = (*Client)(nil)

// New returns a client for the peers: name -> the base URL of its daemon. A nil transport is
// the default one without a proxy.
func New(peers map[string]string, rt http.RoundTripper) *Client {
	endpoints := make(map[string][]string, len(peers))
	for n, u := range peers {
		endpoints[n] = []string{u}
	}
	return NewWithPool(transport.NewEndpointPool(endpoints), rt)
}

// NewWithPool returns a peer client backed by an existing multi-endpoint EndpointPool.
func NewWithPool(pool *transport.EndpointPool, rt http.RoundTripper) *Client {
	if pool == nil {
		pool = transport.NewEndpointPool(nil)
	}
	if rt == nil {
		rt = &http.Transport{Proxy: nil, MaxIdleConns: 2, IdleConnTimeout: 30 * time.Second}
	}
	return &Client{pool: pool, http: &http.Client{Transport: rt, Timeout: 15 * time.Second}, long: &http.Client{Transport: rt}}
}

// Known reports whether the name is a peer.
func (c *Client) Known(peer string) bool { return c != nil && c.pool.Known(peer) }

// Pool returns the underlying endpoint pool.
func (c *Client) Pool() *transport.EndpointPool {
	if c == nil {
		return nil
	}
	return c.pool
}

func (c *Client) do(ctx context.Context, peer, method, path string, body []byte) ([]byte, int, error) {
	return c.doWith(c.http, ctx, peer, method, path, body, 2<<20)
}

func (c *Client) doWith(hc *http.Client, ctx context.Context, peer, method, path string, body []byte, limit int64) ([]byte, int, error) {
	if c == nil || !c.pool.Known(peer) {
		return nil, 0, fmt.Errorf("%w: %q is not a peer of the configuration", domain.ErrPeerRefused, peer)
	}
	ct := ""
	if body != nil {
		ct = "application/json"
	}
	resp, _, err := c.pool.Do(ctx, hc, peer, method, path, body, ct)
	if err != nil {
		unwrapped := errors.Unwrap(err)
		if unwrapped == nil {
			unwrapped = err
		}
		return nil, 0, fmt.Errorf("%w: %v", domain.ErrPeerUnreachable, unwrapped)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", domain.ErrPeerUnreachable, err)
	}
	return b, resp.StatusCode, nil
}

// verdict turns a status into the port's errors: nil for 2xx, ErrNotFound for 404, a
// PeerRefusal for another 4xx, ErrPeerUnreachable for a server error.
func verdict(b []byte, code int) error {
	switch {
	case code >= 200 && code < 300:
		return nil
	case code == http.StatusNotFound:
		return domain.ErrNotFound
	case code >= 500:
		return fmt.Errorf("%w: status %d", domain.ErrPeerUnreachable, code)
	}
	var p struct {
		Title, Detail string
	}
	_ = json.Unmarshal(b, &p)
	msg := strings.TrimSpace(p.Title + ": " + p.Detail)
	if msg == ":" || msg == "" {
		msg = strings.TrimSpace(string(b))
	}
	if len(msg) > 400 {
		msg = msg[:400]
	}
	return &domain.PeerRefusal{Status: code, Message: msg}
}

func (c *Client) status(ctx context.Context, peer, method, path string, body []byte) (domain.LeaseStatus, error) {
	b, code, err := c.do(ctx, peer, method, path, body)
	if err != nil {
		return domain.LeaseStatus{}, err
	}
	if err := verdict(b, code); err != nil {
		return domain.LeaseStatus{}, err
	}
	var st domain.LeaseStatus
	if err := json.Unmarshal(b, &st); err != nil {
		return domain.LeaseStatus{}, fmt.Errorf("%w: the answer is not a lease status", domain.ErrPeerUnreachable)
	}
	return st, nil
}

// RequestLease asks the peer for a lease.
func (c *Client) RequestLease(ctx context.Context, peer string, doc json.RawMessage) (domain.LeaseStatus, error) {
	return c.status(ctx, peer, http.MethodPost, "/v1/worker/leases", doc)
}

// Lease reads a lease's status.
func (c *Client) Lease(ctx context.Context, peer, id string) (domain.LeaseStatus, error) {
	return c.status(ctx, peer, http.MethodGet, "/v1/worker/leases/"+url.PathEscape(id), nil)
}

// Heartbeat renews a lease.
func (c *Client) Heartbeat(ctx context.Context, peer, id string) (domain.LeaseStatus, error) {
	return c.status(ctx, peer, http.MethodPost, "/v1/worker/leases/"+url.PathEscape(id)+"/heartbeat", []byte("{}"))
}

// Release ends a lease; a lease the peer does not know is released already.
func (c *Client) Release(ctx context.Context, peer, id string) error {
	_, err := c.status(ctx, peer, http.MethodDelete, "/v1/worker/leases/"+url.PathEscape(id), nil)
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	return err
}

// Journal reads the worker's saved journal.
func (c *Client) Journal(ctx context.Context, peer, id string) (string, error) {
	b, code, err := c.do(ctx, peer, http.MethodGet, "/v1/worker/leases/"+url.PathEscape(id)+"/journal", nil)
	if err != nil {
		return "", err
	}
	if err := verdict(b, code); err != nil {
		return "", err
	}
	return string(b), nil
}

// Labels reads the peer's own machine.labels from its queue.
func (c *Client) Labels(ctx context.Context, peer string) (map[string]string, error) {
	b, code, err := c.do(ctx, peer, http.MethodGet, "/v1/queue", nil)
	if err != nil {
		return nil, err
	}
	if err := verdict(b, code); err != nil {
		return nil, err
	}
	var q struct {
		Labels map[string]string `json:"labels"`
	}
	if err := json.Unmarshal(b, &q); err != nil {
		return nil, fmt.Errorf("%w: the answer is not a queue", domain.ErrPeerUnreachable)
	}
	return q.Labels, nil
}
