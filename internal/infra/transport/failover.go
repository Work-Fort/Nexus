// SPDX-License-Identifier: Apache-2.0

// Package transport provides multi-endpoint peer failover (for example, wired dock link
// with fast Wi-Fi/VPN fallback) and network interface carrier monitoring.
package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultProbeTimeout    = time.Second
	defaultDegradeCooldown = 5 * time.Second
)

// ErrUnknownPeer indicates a peer name has no configured endpoints.
var ErrUnknownPeer = errors.New("unknown peer")

// PoolOption customizes an EndpointPool.
type PoolOption func(*EndpointPool)

// WithProbeTimeout sets how long the pool waits for a primary endpoint when fallback endpoints
// exist before failing over immediately.
func WithProbeTimeout(d time.Duration) PoolOption {
	return func(p *EndpointPool) {
		if d > 0 {
			p.probeTimeout = d
		}
	}
}

// WithDegradeCooldown sets how long an unreachable primary endpoint is deprioritized after
// a transport failure before probing it again.
func WithDegradeCooldown(d time.Duration) PoolOption {
	return func(p *EndpointPool) {
		if d > 0 {
			p.degradeCooldown = d
		}
	}
}

// EndpointPool manages ordered [primary, fallback...] HTTP base URLs per peer and provides
// fast, automatic or carrier-forced failover.
type EndpointPool struct {
	mu              sync.RWMutex
	endpoints       map[string][]string
	degradedUntil   map[string]time.Time
	forcedFallback  atomic.Bool
	probeTimeout    time.Duration
	degradeCooldown time.Duration
	now             func() time.Time
}

// NewEndpointPool creates an EndpointPool from a map of peer name -> ordered base URLs.
func NewEndpointPool(endpoints map[string][]string, opts ...PoolOption) *EndpointPool {
	p := &EndpointPool{
		endpoints:       make(map[string][]string, len(endpoints)),
		degradedUntil:   make(map[string]time.Time),
		probeTimeout:    defaultProbeTimeout,
		degradeCooldown: defaultDegradeCooldown,
		now:             time.Now,
	}
	for _, opt := range opts {
		opt(p)
	}
	for name, list := range endpoints {
		p.setLocked(name, list)
	}
	return p
}

func normalizeURLs(urls []string) []string {
	seen := make(map[string]bool, len(urls))
	out := make([]string, 0, len(urls))
	for _, raw := range urls {
		u := strings.TrimRight(strings.TrimSpace(raw), "/")
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	return out
}

func (p *EndpointPool) setLocked(name string, urls []string) {
	norm := normalizeURLs(urls)
	if len(norm) == 0 {
		delete(p.endpoints, name)
		delete(p.degradedUntil, name)
		return
	}
	p.endpoints[name] = norm
}

// SetPeer registers or updates the primary URL and optional fallback URLs for peer.
func (p *EndpointPool) SetPeer(name, primary string, fallbacks ...string) {
	all := make([]string, 0, 1+len(fallbacks))
	all = append(all, primary)
	all = append(all, fallbacks...)
	p.mu.Lock()
	p.setLocked(name, all)
	delete(p.degradedUntil, name)
	p.mu.Unlock()
}

// Known reports whether peer has at least one configured endpoint URL.
func (p *EndpointPool) Known(peer string) bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	_, ok := p.endpoints[peer]
	p.mu.RUnlock()
	return ok
}

// Peers returns sorted peer names currently registered in the pool.
func (p *EndpointPool) Peers() []string {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	out := make([]string, 0, len(p.endpoints))
	for name := range p.endpoints {
		out = append(out, name)
	}
	p.mu.RUnlock()
	sort.Strings(out)
	return out
}

// ForceFallback toggles explicit fallback routing (for example when a dock link is lost).
// Clearing it also resets degraded primary cooldowns so primary endpoints are preferred again.
func (p *EndpointPool) ForceFallback(on bool) {
	if p == nil {
		return
	}
	p.forcedFallback.Store(on)
	if !on {
		p.MarkAllPrimaryHealthy()
	}
}

// ForcedFallback reports whether fallback routing is explicitly forced.
func (p *EndpointPool) ForcedFallback() bool {
	if p == nil {
		return false
	}
	return p.forcedFallback.Load()
}

// MarkPrimaryHealthy clears any degraded cooldown for peer.
func (p *EndpointPool) MarkPrimaryHealthy(peer string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	delete(p.degradedUntil, peer)
	p.mu.Unlock()
}

// MarkAllPrimaryHealthy clears degraded cooldowns for all peers.
func (p *EndpointPool) MarkAllPrimaryHealthy() {
	if p == nil {
		return
	}
	p.mu.Lock()
	clear(p.degradedUntil)
	p.mu.Unlock()
}

type orderedEndpoint struct {
	url       string
	isPrimary bool
}

// URLs returns the active ordered base URLs for peer.
func (p *EndpointPool) URLs(peer string) []string {
	ordered := p.ordered(peer)
	out := make([]string, len(ordered))
	for i, ep := range ordered {
		out[i] = ep.url
	}
	return out
}

func (p *EndpointPool) ordered(peer string) []orderedEndpoint {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	raw := append([]string(nil), p.endpoints[peer]...)
	degradedUntil := p.degradedUntil[peer]
	p.mu.RUnlock()

	if len(raw) == 0 {
		return nil
	}
	if len(raw) == 1 {
		return []orderedEndpoint{{url: raw[0], isPrimary: true}}
	}

	useFallbackFirst := p.forcedFallback.Load() || (!degradedUntil.IsZero() && p.now().Before(degradedUntil))
	out := make([]orderedEndpoint, 0, len(raw))
	if useFallbackFirst {
		for _, fb := range raw[1:] {
			out = append(out, orderedEndpoint{url: fb, isPrimary: false})
		}
		out = append(out, orderedEndpoint{url: raw[0], isPrimary: true})
		return out
	}
	out = append(out, orderedEndpoint{url: raw[0], isPrimary: true})
	for _, fb := range raw[1:] {
		out = append(out, orderedEndpoint{url: fb, isPrimary: false})
	}
	return out
}

// Do executes an HTTP request against peer with automatic failover across configured endpoints.
func (p *EndpointPool) Do(ctx context.Context, client *http.Client, peer, method, path string, body []byte, contentType string) (*http.Response, string, error) {
	var newBody func() (io.Reader, error)
	if body != nil {
		newBody = func() (io.Reader, error) {
			return bytes.NewReader(body), nil
		}
	}
	return p.DoStream(ctx, client, peer, method, path, newBody, contentType)
}

// DoStream executes an HTTP request whose body can be rebuilt on failover retries.
func (p *EndpointPool) DoStream(ctx context.Context, client *http.Client, peer, method, path string, newBody func() (io.Reader, error), contentType string) (*http.Response, string, error) {
	ordered := p.ordered(peer)
	if len(ordered) == 0 {
		return nil, "", fmt.Errorf("%w: %q", ErrUnknownPeer, peer)
	}
	if client == nil {
		client = http.DefaultClient
	}

	var lastErr error
	hasMultiple := len(ordered) > 1
	forced := p.forcedFallback.Load()

	for i, ep := range ordered {
		if ctx.Err() != nil {
			if lastErr != nil {
				return nil, "", lastErr
			}
			return nil, "", ctx.Err()
		}
		var rd io.Reader
		if newBody != nil {
			var err error
			rd, err = newBody()
			if err != nil {
				return nil, "", err
			}
		}

		reqCtx := ctx
		var cancel context.CancelFunc
		// Bound primary probe timeout only when fallback endpoints remain and primary isn't the last option.
		if ep.isPrimary && hasMultiple && i < len(ordered)-1 && !forced && p.probeTimeout > 0 {
			reqCtx, cancel = context.WithTimeout(ctx, p.probeTimeout)
		}
		req, err := http.NewRequestWithContext(reqCtx, method, ep.url+path, rd)
		if err != nil {
			if cancel != nil {
				cancel()
			}
			return nil, "", err
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := client.Do(req)
		if err == nil {
			// NOTE: caller reads resp.Body before closing; if probeTimeout wrapped ctx, cancel only
			// after body isn't bound OR don't cancel prematurely? Wait: cancelling request context
			// immediately aborts reading resp.Body! Wrap Body with cancel on Close instead.
			if cancel != nil {
				resp.Body = &cancelReadCloser{ReadCloser: resp.Body, cancel: cancel}
			}
			if ep.isPrimary {
				p.MarkPrimaryHealthy(peer)
			}
			return resp, ep.url, nil
		}
		if cancel != nil {
			cancel()
		}
		lastErr = err
		if ep.isPrimary && hasMultiple && !forced && ctx.Err() == nil {
			p.mu.Lock()
			p.degradedUntil[peer] = p.now().Add(p.degradeCooldown)
			p.mu.Unlock()
		}
	}
	return nil, "", lastErr
}

type cancelReadCloser struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelReadCloser) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}
