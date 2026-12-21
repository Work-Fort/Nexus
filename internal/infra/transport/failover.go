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
	// afterFunc runs f after d unless the returned stop is called first; tests
	// replace it to fire the probe themselves.
	afterFunc func(d time.Duration, f func()) (stop func() bool)
}

// NewEndpointPool creates an EndpointPool from a map of peer name -> ordered base URLs.
func NewEndpointPool(endpoints map[string][]string, opts ...PoolOption) *EndpointPool {
	p := &EndpointPool{
		endpoints:       make(map[string][]string, len(endpoints)),
		degradedUntil:   make(map[string]time.Time),
		probeTimeout:    defaultProbeTimeout,
		degradeCooldown: defaultDegradeCooldown,
		now:             time.Now,
		afterFunc: func(d time.Duration, f func()) func() bool {
			return time.AfterFunc(d, f).Stop
		},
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
	return p.do(ctx, client, peer, method, path, newBody, false, contentType)
}

// DoOnce executes an HTTP request whose body can be read only once, such as a
// pipe. It fails over to the next endpoint only while nothing of the body has
// been read; once the upload has started, a failure is returned rather than
// sending the rest of the body somewhere else. The caller closes body, if it
// needs closing, once the request has ended.
func (p *EndpointPool) DoOnce(ctx context.Context, client *http.Client, peer, method, path string, body io.Reader, contentType string) (*http.Response, string, error) {
	var newBody func() (io.Reader, error)
	if body != nil {
		newBody = func() (io.Reader, error) { return body, nil }
	}
	return p.do(ctx, client, peer, method, path, newBody, true, contentType)
}

// ErrBodyStarted marks a failed request whose single-use body had already
// been partly read, so it was not sent to another endpoint.
var ErrBodyStarted = errors.New("request body already partly sent")

// errProbeTimeout ends a request whose primary endpoint did not start taking
// the body, or answer, within the probe timeout.
var errProbeTimeout = errors.New("primary endpoint probe timed out")

func (p *EndpointPool) do(ctx context.Context, client *http.Client, peer, method, path string, newBody func() (io.Reader, error), once bool, contentType string) (*http.Response, string, error) {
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

		reqCtx, cancel := context.WithCancelCause(ctx)
		// The probe timeout applies only while fallback endpoints remain, and
		// only until the endpoint starts taking the body or answers: an upload
		// that has started runs as long as it needs.
		var probe *probeTimer
		if ep.isPrimary && hasMultiple && i < len(ordered)-1 && !forced && p.probeTimeout > 0 {
			probe = startProbe(p.afterFunc, p.probeTimeout, func() { cancel(errProbeTimeout) })
		}

		var body *trackedBody
		var rd io.Reader
		if newBody != nil {
			r, err := newBody()
			if err != nil {
				probe.stop()
				cancel(nil)
				return nil, "", err
			}
			if r != nil {
				body = &trackedBody{r: r, probe: probe}
				rd = body
			}
		}
		req, err := http.NewRequestWithContext(reqCtx, method, ep.url+path, rd)
		if err != nil {
			probe.stop()
			cancel(nil)
			return nil, "", err
		}
		if body != nil {
			// Keep the length of a body that knows it, as a bare reader would.
			if lr, ok := body.r.(interface{ Len() int }); ok {
				if req.ContentLength = int64(lr.Len()); req.ContentLength == 0 {
					req.Body = http.NoBody
				}
			}
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := client.Do(req)
		if err == nil && !probe.stop() {
			// The probe fired as the answer arrived; the request is cancelled.
			_ = resp.Body.Close()
			err = errProbeTimeout
		}
		if err == nil {
			// Cancelling the request's context would cut the response body,
			// so that happens when the caller closes it.
			resp.Body = &cancelReadCloser{ReadCloser: resp.Body, cancel: func() { cancel(nil) }}
			if ep.isPrimary {
				p.MarkPrimaryHealthy(peer)
			}
			return resp, ep.url, nil
		}
		if context.Cause(reqCtx) == errProbeTimeout {
			err = fmt.Errorf("%s: %w", ep.url, errProbeTimeout)
		}
		cancel(nil)
		lastErr = err
		if ep.isPrimary && hasMultiple && !forced && ctx.Err() == nil {
			p.mu.Lock()
			p.degradedUntil[peer] = p.now().Add(p.degradeCooldown)
			p.mu.Unlock()
		}
		if once && body != nil && body.started() {
			return nil, "", fmt.Errorf("send to %s: %w: %w", ep.url, ErrBodyStarted, err)
		}
	}
	return nil, "", lastErr
}

// probeTimer runs fire after a timeout unless stopped first. A nil
// probeTimer never fires.
type probeTimer struct {
	mu     sync.Mutex
	stopFn func() bool
	done   bool // stopped or fired
	fired  bool
}

func startProbe(afterFunc func(time.Duration, func()) func() bool, d time.Duration, fire func()) *probeTimer {
	pt := &probeTimer{}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	pt.stopFn = afterFunc(d, func() {
		pt.mu.Lock()
		if pt.done {
			pt.mu.Unlock()
			return
		}
		pt.done, pt.fired = true, true
		pt.mu.Unlock()
		fire()
	})
	return pt
}

// stop stops the timer and reports whether it had not fired.
func (pt *probeTimer) stop() bool {
	if pt == nil {
		return true
	}
	pt.mu.Lock()
	defer pt.mu.Unlock()
	if !pt.done {
		pt.done = true
		pt.stopFn()
	}
	return !pt.fired
}

// trackedBody is a request body that ends the probe when the transport first
// reads it, and remembers whether it was read. It has no Close, so the
// transport, which closes a body after a failed attempt, leaves an unread
// single-use body intact for the next endpoint.
type trackedBody struct {
	r     io.Reader
	probe *probeTimer
	read  atomic.Bool
}

func (b *trackedBody) Read(p []byte) (int, error) {
	if !b.read.Load() {
		if !b.probe.stop() {
			return 0, errProbeTimeout
		}
		b.read.Store(true)
	}
	return b.r.Read(p)
}

func (b *trackedBody) started() bool { return b.read.Load() }

type cancelReadCloser struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelReadCloser) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}
