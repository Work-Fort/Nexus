// SPDX-License-Identifier: Apache-2.0

// Package vsockinference is the host side of the KATA_INFERENCE single-endpoint AF_VSOCK
// channel: raw HTTP/1.1 from the guest, one exact POST route per grant, Host vsock.local only,
// model/token/budget/concurrency/byte/timeout enforcement, an explicit header allowlist, a
// pinned upstream origin and CA with redirects disabled, and host-side credential injection.
// Every accepted stream is bound to the expected guest CID, and every connection and request is
// checked against the durable grant, which refuses use until the release fence committed for the
// exact sandbox generation. Revoke closes the listener, cancels upstream work and closes every
// tracked stream, and must run before the sandbox task is killed.
package vsockinference

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Grant is the durable grant of one (member_job_id, sandbox_generation, attempt).
type Grant interface {
	// Check returns the grant if it is active and the release fence committed for its generation.
	Check(ctx context.Context) (domain.ChannelGrant, error)
	// Consume charges one request and its declared token cap.
	Consume(ctx context.Context, tokens int) error
	// Revoke durably revokes the grant.
	Revoke(ctx context.Context, reason string) error
}

// StoreGrant adapts a domain.ChannelGrantStore to one grant key.
type StoreGrant struct {
	Store       domain.ChannelGrantStore
	MemberJobID string
	Generation  string
	Attempt     int
}

func (g StoreGrant) Check(ctx context.Context) (domain.ChannelGrant, error) {
	return g.Store.CheckChannelGrant(ctx, g.MemberJobID, g.Generation, g.Attempt, true)
}
func (g StoreGrant) Consume(ctx context.Context, tokens int) error {
	return g.Store.ConsumeChannelGrant(ctx, g.MemberJobID, g.Generation, g.Attempt, tokens)
}
func (g StoreGrant) Revoke(ctx context.Context, reason string) error {
	return g.Store.RevokeChannelGrant(ctx, g.MemberJobID, g.Generation, g.Attempt, reason)
}

// PeerConn is an accepted stream that knows the peer's vsock CID.
type PeerConn interface {
	net.Conn
	PeerCID() uint32
}

// Config configures one channel.
type Config struct {
	Ceiling     domain.InferenceCeiling
	Grant       Grant
	ExpectedCID uint32       // the live sandbox's guest CID; any other peer is refused
	Upstream    *http.Client // from NewUpstreamClient
	// UpstreamAuth is the host-side Authorization header value; it never enters the guest.
	UpstreamAuth string
}

// Errors.
var ErrForeignPeer = errors.New("vsock inference: foreign peer")

// Server is one prepared channel.
type Server struct {
	cfg    Config
	srv    *http.Server
	ln     net.Listener
	ctx    context.Context
	cancel context.CancelFunc
	sem    chan struct{}

	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	revoked bool
}

// NewUpstreamClient pins the upstream CA (system roots are not used) and refuses redirects.
func NewUpstreamClient(caPEM []byte, c domain.InferenceCeiling) (*http.Client, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("%w: endpoint %q: no CA certificates", domain.ErrChannelRefused, c.Name)
	}
	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		Proxy:                 nil, // never an environment proxy
		ForceAttemptHTTP2:     false,
		ResponseHeaderTimeout: c.IdleTimeout,
		MaxIdleConnsPerHost:   c.MaxConcurrency,
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("vsock inference: upstream redirects are refused")
		},
	}, nil
}

// New prepares a channel on ln (already bound inside child netns C before sandbox launch). It
// serves nothing until Serve, and every request is denied until the grant reports the release.
func New(cfg Config, ln net.Listener) (*Server, error) {
	if err := cfg.Ceiling.Validate(); err != nil {
		return nil, err
	}
	if cfg.Grant == nil || cfg.Upstream == nil || cfg.UpstreamAuth == "" || cfg.ExpectedCID <= domain.VsockHostCID {
		return nil, fmt.Errorf("%w: incomplete channel config", domain.ErrChannelRefused)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{cfg: cfg, ln: ln, ctx: ctx, cancel: cancel, conns: map[net.Conn]struct{}{},
		sem: make(chan struct{}, cfg.Ceiling.MaxConcurrency)}
	s.srv = &http.Server{
		Handler:           http.HandlerFunc(s.handle),
		ReadHeaderTimeout: cfg.Ceiling.IdleTimeout,
		IdleTimeout:       cfg.Ceiling.IdleTimeout,
		MaxHeaderBytes:    16 << 10,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ConnState:         s.connState,
		// no TLSNextProto: HTTP/1.1 only
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ErrorLog:     nil,
	}
	s.srv.SetKeepAlivesEnabled(true)
	return s, nil
}

// Serve accepts until Revoke. It returns nil after a revocation.
func (s *Server) Serve() error {
	err := s.srv.Serve(&peerListener{Listener: s.ln, s: s})
	s.mu.Lock()
	revoked := s.revoked
	s.mu.Unlock()
	if errors.Is(err, http.ErrServerClosed) || revoked {
		return nil
	}
	return err
}

// Revoke durably revokes the grant, closes the listener, cancels in-flight upstream contexts and
// closes every tracked stream. Call it before killing the sandbox task. Idempotent.
func (s *Server) Revoke(ctx context.Context, reason string) error {
	err := s.cfg.Grant.Revoke(ctx, reason)
	s.mu.Lock()
	s.revoked = true
	s.mu.Unlock()
	_ = s.ln.Close()
	s.cancel()
	_ = s.srv.Close()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	return err
}

// ActiveConns reports the tracked open streams.
func (s *Server) ActiveConns() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

func (s *Server) connState(c net.Conn, st http.ConnState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch st {
	case http.StateNew:
		if s.revoked {
			_ = c.Close()
			return
		}
		s.conns[c] = struct{}{}
	case http.StateClosed, http.StateHijacked:
		delete(s.conns, c)
	}
}

// peerListener binds every accepted stream to the expected guest CID and the live grant.
type peerListener struct {
	net.Listener
	s *Server
}

func (l *peerListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		pc, ok := c.(PeerConn)
		if !ok || pc.PeerCID() != l.s.cfg.ExpectedCID {
			_ = c.Close()
			continue
		}
		if _, err := l.s.cfg.Grant.Check(l.s.ctx); err != nil {
			_ = c.Close()
			continue
		}
		return c, nil
	}
}

var tokenFields = []string{"max_tokens", "max_completion_tokens", "max_output_tokens"}

func deny(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Connection", "close")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, msg+"\n")
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	g, err := s.cfg.Grant.Check(r.Context())
	if err != nil {
		deny(w, http.StatusForbidden, "channel not authorized")
		return
	}
	// exact origin-form route, POST only, synthetic host only
	if r.ProtoMajor != 1 || r.ProtoMinor != 1 || r.Method != http.MethodPost || r.Host != domain.InferenceHost ||
		r.RequestURI != g.Route || r.URL.Path != g.Route || r.URL.RawQuery != "" || r.URL.IsAbs() ||
		!slices.Contains(s.cfg.Ceiling.Routes, g.Route) {
		deny(w, http.StatusForbidden, "route not allowed")
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		deny(w, http.StatusTooManyRequests, "concurrency limit")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.Ceiling.MaxRequestBytes))
	if err != nil {
		deny(w, http.StatusRequestEntityTooLarge, "request too large")
		return
	}
	var req map[string]json.RawMessage
	if err := json.Unmarshal(body, &req); err != nil {
		deny(w, http.StatusBadRequest, "body must be a JSON object")
		return
	}
	var model string
	if err := json.Unmarshal(req["model"], &model); err != nil || !slices.Contains(g.Models, model) ||
		!slices.Contains(s.cfg.Ceiling.Models, model) {
		deny(w, http.StatusForbidden, "model not allowed")
		return
	}
	tokens := 0
	for _, f := range tokenFields {
		raw, ok := req[f]
		if !ok {
			continue
		}
		var n int
		if err := json.Unmarshal(raw, &n); err != nil || n <= 0 {
			deny(w, http.StatusBadRequest, f+" must be a positive integer")
			return
		}
		tokens = max(tokens, n)
	}
	limit := min(g.MaxTokens, s.cfg.Ceiling.MaxTokens)
	if tokens == 0 || tokens > limit {
		deny(w, http.StatusForbidden, "a token cap within "+strconv.Itoa(limit)+" is required")
		return
	}
	if err := s.cfg.Grant.Consume(r.Context(), tokens); err != nil {
		if errors.Is(err, domain.ErrChannelBudgetExhausted) {
			go func() { _ = s.Revoke(context.Background(), "exhausted") }()
		}
		deny(w, http.StatusForbidden, "budget exhausted or grant revoked")
		return
	}
	s.forward(w, r.Context(), r.Header, g.Route, body)
}

// forward builds a fresh upstream request with only allowlisted headers plus host-side auth.
func (s *Server) forward(w http.ResponseWriter, parent context.Context, in http.Header, route string, body []byte) {
	ctx, cancel := context.WithTimeout(parent, s.cfg.Ceiling.TotalTimeout)
	defer cancel()
	up, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.Ceiling.Origin+route, bytes.NewReader(body))
	if err != nil {
		deny(w, http.StatusBadGateway, "upstream")
		return
	}
	up.Header = http.Header{}
	for _, h := range domain.InferenceHeaderAllowlist {
		if v := in.Get(h); v != "" {
			up.Header.Set(h, v)
		}
	}
	up.Header.Set("Authorization", s.cfg.UpstreamAuth)
	resp, err := s.cfg.Upstream.Do(up)
	if err != nil {
		deny(w, http.StatusBadGateway, "upstream unavailable")
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		deny(w, http.StatusBadGateway, "upstream redirect refused")
		return
	}
	for _, h := range []string{"Content-Type", "Cache-Control"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	fl, _ := w.(http.Flusher)
	idle := time.AfterFunc(s.cfg.Ceiling.IdleTimeout, cancel)
	defer idle.Stop()
	buf := make([]byte, 32<<10)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			idle.Reset(s.cfg.Ceiling.IdleTimeout)
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
		}
		if rerr != nil {
			return
		}
	}
}
