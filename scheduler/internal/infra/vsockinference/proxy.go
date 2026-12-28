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
	// ExpectedCID is the live sandbox's guest CID; any other peer is refused. Zero means
	// unbound: every connection and request is denied until BindLiveTarget.
	ExpectedCID uint32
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

	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	revoked  bool
	inflight int
	cid      uint32
	vmmAlive func() bool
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
	if cfg.Grant == nil || cfg.Upstream == nil || cfg.UpstreamAuth == "" ||
		(cfg.ExpectedCID != 0 && cfg.ExpectedCID <= domain.VsockHostCID) {
		return nil, fmt.Errorf("%w: incomplete channel config", domain.ErrChannelRefused)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{cfg: cfg, ln: ln, ctx: ctx, cancel: cancel, conns: map[net.Conn]struct{}{},
		cid: cfg.ExpectedCID}
	s.srv = &http.Server{
		Handler:           http.HandlerFunc(s.handle),
		ReadHeaderTimeout: cfg.Ceiling.IdleTimeout,
		IdleTimeout:       cfg.Ceiling.IdleTimeout,
		MaxHeaderBytes:    16 << 10,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ConnState:         s.connState,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if pc, ok := c.(PeerConn); ok {
				return context.WithValue(ctx, peerKey{}, pc.PeerCID())
			}
			return ctx
		},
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

// ErrAlreadyBound is returned when BindLiveTarget runs twice or with an invalid CID.
var ErrAlreadyBound = errors.New("vsock inference: live target already bound or invalid")

// BindLiveTarget binds the prepared (pre-launch) channel to the guest CID and live VMM observed
// during verification, before the release fence. It may run once; until then every connection
// and request is denied. vmmAlive, when set, is consulted on every connection and request.
func (s *Server) BindLiveTarget(expectedCID uint32, vmmAlive func() bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked || s.cid != 0 || expectedCID <= domain.VsockHostCID {
		return ErrAlreadyBound
	}
	s.cid, s.vmmAlive = expectedCID, vmmAlive
	return nil
}

// liveTarget reports whether peer is the bound live guest CID with a live VMM.
func (s *Server) liveTarget(peer uint32) bool {
	s.mu.Lock()
	cid, alive, revoked := s.cid, s.vmmAlive, s.revoked
	s.mu.Unlock()
	if revoked || cid == 0 || peer != cid {
		return false
	}
	return alive == nil || alive()
}

// Revoke durably revokes the grant, closes the listener, cancels in-flight upstream contexts and
// closes every tracked stream. Call it before killing the sandbox task. Idempotent. It returns
// the grant revocation and listener close errors joined.
func (s *Server) Revoke(ctx context.Context, reason string) error {
	grantErr := s.cfg.Grant.Revoke(ctx, reason)
	s.mu.Lock()
	first := !s.revoked
	s.revoked = true
	s.mu.Unlock()
	var lnErr error
	if first {
		if err := s.ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			lnErr = err
		}
	}
	s.cancel()
	_ = s.srv.Close()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
		delete(s.conns, c) // closed now; never counted as live again
	}
	s.mu.Unlock()
	return errors.Join(grantErr, lnErr)
}

// Revoked reports whether Revoke ran.
func (s *Server) Revoked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revoked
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
		if s.revoked || s.cid == 0 {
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
		if !ok || !l.s.liveTarget(pc.PeerCID()) {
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

// routeTokenFields are the token cap fields each route honours; every other token cap field is
// refused on that route so the upstream can never read a cap we did not validate.
var routeTokenFields = map[string][]string{
	"/v1/chat/completions": {"max_tokens", "max_completion_tokens"},
	"/v1/responses":        {"max_output_tokens"},
}

var allTokenFields = []string{"max_tokens", "max_completion_tokens", "max_output_tokens"}

// errDuplicateKey and errTrailing reject JSON smuggling.
var (
	errDuplicateKey = errors.New("duplicate JSON object key")
	errTrailing     = errors.New("trailing bytes after the JSON object")
)

// strictJSONObject parses body as exactly one JSON object, rejecting duplicate keys at any
// level and any trailing bytes, and returns the decoded object (numbers kept exact) together
// with its canonical re-encoding, which is what is forwarded upstream.
func strictJSONObject(body []byte) (map[string]any, []byte, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := checkValue(dec); err != nil {
		return nil, nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, nil, errTrailing
	}
	var obj map[string]any
	d2 := json.NewDecoder(bytes.NewReader(body))
	d2.UseNumber()
	if err := d2.Decode(&obj); err != nil || obj == nil {
		return nil, nil, errors.New("body must be a JSON object")
	}
	canon, err := json.Marshal(obj)
	if err != nil {
		return nil, nil, err
	}
	return obj, canon, nil
}

// checkValue walks one JSON value with the token stream and rejects duplicate keys. The
// top-level value must be an object.
func checkValue(dec *json.Decoder) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return errors.New("body must be a JSON object")
	}
	return walkObject(dec)
}

func walkObject(dec *json.Decoder) error {
	seen := map[string]struct{}{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		k, ok := t.(string)
		if !ok {
			return errors.New("bad object key")
		}
		if _, dup := seen[k]; dup {
			return errDuplicateKey
		}
		seen[k] = struct{}{}
		if err := walkAny(dec); err != nil {
			return err
		}
	}
	_, err := dec.Token() // '}'
	return err
}

func walkAny(dec *json.Decoder) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		return walkObject(dec)
	case '[':
		for dec.More() {
			if err := walkAny(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token() // ']'
		return err
	}
	return errors.New("unexpected delimiter")
}

// positiveInt parses an exact positive integer JSON number.
func positiveInt(v any) (int, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := strconv.ParseInt(n.String(), 10, 32)
	if err != nil || i <= 0 {
		return 0, false
	}
	return int(i), true
}

func deny(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Connection", "close")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, msg+"\n")
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if !s.liveTarget(peerOf(r)) {
		deny(w, http.StatusForbidden, "channel not bound to this live sandbox")
		return
	}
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
	limitConc := min(g.MaxConcurrency, s.cfg.Ceiling.MaxConcurrency)
	if !s.acquire(limitConc) {
		deny(w, http.StatusTooManyRequests, "concurrency limit")
		return
	}
	defer s.release()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.Ceiling.MaxRequestBytes))
	if err != nil {
		deny(w, http.StatusRequestEntityTooLarge, "request too large")
		return
	}
	req, canon, err := strictJSONObject(body)
	if err != nil {
		deny(w, http.StatusBadRequest, "body must be exactly one JSON object without duplicate keys")
		return
	}
	model, _ := req["model"].(string)
	if !slices.Contains(g.Models, model) || !slices.Contains(s.cfg.Ceiling.Models, model) {
		deny(w, http.StatusForbidden, "model not allowed")
		return
	}
	allowed := routeTokenFields[g.Route]
	tokens := 0
	for _, f := range allTokenFields {
		v, ok := req[f]
		if !ok {
			continue
		}
		if !slices.Contains(allowed, f) {
			deny(w, http.StatusBadRequest, f+" is not a token cap for this route")
			return
		}
		n, ok := positiveInt(v)
		if !ok {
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
	s.forward(w, r.Context(), r.Header, g.Route, canon)
}

// acquire takes a concurrency slot under the live limit min(grant, ceiling).
func (s *Server) acquire(limit int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inflight >= limit {
		return false
	}
	s.inflight++
	return true
}

func (s *Server) release() {
	s.mu.Lock()
	s.inflight--
	s.mu.Unlock()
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

type peerKey struct{}

// peerOf returns the vsock peer CID recorded for the request's connection (0 if unknown).
func peerOf(r *http.Request) uint32 {
	cid, _ := r.Context().Value(peerKey{}).(uint32)
	return cid
}
