// SPDX-License-Identifier: Apache-2.0

// Package vsockinference is the host side of the KATA_INFERENCE single-endpoint AF_VSOCK
// channel: raw HTTP/1.1 from the guest, one exact POST route per grant, Host vsock.local only,
// model/token/budget/concurrency/byte/timeout enforcement, a positive per-route allowlist of
// body fields at every nesting level, an explicit header allowlist, a
// pinned upstream origin and CA with redirects disabled, and host-side credential injection.
// Every accepted stream is bound to the expected guest CID, and every connection and request is
// checked against the durable grant, which refuses use until the release fence committed for the
// exact sandbox generation. Accepted connections are bounded, guest IO is bounded by idle and
// total deadlines, and Revoke closes the listener, cancels upstream work, closes every tracked
// stream and drains the handlers; it must run before the sandbox task is killed.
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
	"log/slog"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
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
	Ceiling domain.InferenceCeiling
	Grant   Grant
	// ExpectedCID is the live sandbox's guest CID; any other peer is refused. Zero means
	// unbound: every connection and request is denied until BindLiveTarget.
	ExpectedCID uint32
	Upstream    *http.Client // from NewUpstreamClient
	// UpstreamAuth is the host-side Authorization header value; it never enters the guest.
	UpstreamAuth string
	// JobID, Generation and Attempt name the channel in refusal logs.
	JobID      string
	Generation string
	Attempt    int
	// Log receives one metadata-only line per refusal; nil means slog.Default.
	Log *slog.Logger
}

// Errors.
var ErrForeignPeer = errors.New("vsock inference: foreign peer")

// Server is one prepared channel.
type Server struct {
	cfg Config
	srv *http.Server
	ln  net.Listener
	// closeLn closes ln once; every caller returns only when it is closed.
	closeLn func() error
	ctx     context.Context
	cancel  context.CancelFunc

	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	revoked  bool
	inflight int // concurrency slots held
	handlers int // running handlers, each counted in wg
	wg       sync.WaitGroup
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
	s.closeLn = sync.OnceValue(func() error {
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			return err
		}
		return nil
	})
	s.srv = &http.Server{
		Handler:           http.HandlerFunc(s.handle),
		ReadHeaderTimeout: cfg.Ceiling.IdleTimeout,
		IdleTimeout:       cfg.Ceiling.IdleTimeout,
		MaxHeaderBytes:    16 << 10,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ConnState:         s.connState,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			ctx = context.WithValue(ctx, connKey{}, c)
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

// Revoke durably revokes the grant, closes the listener, cancels in-flight upstream contexts,
// closes every tracked stream and idle upstream connection, and waits, bounded by ctx, for the
// handlers to return. Call it before killing the sandbox task. Idempotent. It returns the grant
// revocation, listener close and drain errors joined.
func (s *Server) Revoke(ctx context.Context, reason string) error {
	grantErr := s.cfg.Grant.Revoke(ctx, reason)
	s.mu.Lock()
	s.revoked = true // from here no handler is added to wg
	s.mu.Unlock()
	// Not only the first call: a concurrent one must not return, and let its caller kill the
	// task, while the listener is still open.
	lnErr := s.closeLn()
	s.cancel()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
		delete(s.conns, c) // closed now; never counted as live again
	}
	s.mu.Unlock()
	_ = s.srv.Close()
	s.cfg.Upstream.CloseIdleConnections()
	drainErr := s.drain(ctx)
	// a handler that finished while draining may have returned its connection to the pool
	s.cfg.Upstream.CloseIdleConnections()
	return errors.Join(grantErr, lnErr, drainErr)
}

func (s *Server) drain(ctx context.Context) error {
	if s.InFlight() == 0 {
		return nil
	}
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("vsock inference: handlers still in flight: %w", ctx.Err())
	}
}

// InFlight reports the running handlers.
func (s *Server) InFlight() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handlers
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

// maxConns bounds the simultaneously accepted connections.
func (s *Server) maxConns() int {
	n := s.cfg.Ceiling.MaxConcurrency
	return max(n*2, n+2)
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
		// ConnState(StateNew) runs on this goroutine before the next Accept, so the count is exact
		if !ok || !l.s.liveTarget(pc.PeerCID()) || l.s.ActiveConns() >= l.s.maxConns() {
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

// A check validates one decoded JSON value; path names it in the refusal.
type check func(path string, v any) error

// field is one allowed object key.
type field struct {
	check    check
	required bool
}

type fields map[string]field

func req(c check) field { return field{check: c, required: true} }
func opt(c check) field { return field{check: c} }

func invalid(path, what string) error { return fmt.Errorf("%s %s", path, what) }

// object rejects every key not listed in fs and every missing required key.
func (fs fields) object(path string, v any) error {
	m, ok := v.(map[string]any)
	if !ok {
		return invalid(path, "must be an object")
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		f, ok := fs[k]
		if !ok {
			return invalid(path+"."+strconv.Quote(k), "is not allowed")
		}
		if err := f.check(path+"."+k, m[k]); err != nil {
			return err
		}
	}
	for k, f := range fs {
		if _, ok := m[k]; f.required && !ok {
			return invalid(path+"."+k, "is required")
		}
	}
	return nil
}

func isString(path string, v any) error {
	if _, ok := v.(string); !ok {
		return invalid(path, "must be a string")
	}
	return nil
}

func isBool(path string, v any) error {
	if _, ok := v.(bool); !ok {
		return invalid(path, "must be a boolean")
	}
	return nil
}

func isNumber(path string, v any) error {
	if _, ok := v.(json.Number); !ok {
		return invalid(path, "must be a number")
	}
	return nil
}

// isObject admits an opaque object (a JSON schema).
func isObject(path string, v any) error {
	if _, ok := v.(map[string]any); !ok {
		return invalid(path, "must be an object")
	}
	return nil
}

func isPositive(path string, v any) error {
	if _, ok := positiveInt(v); !ok {
		return invalid(path, "must be a positive integer")
	}
	return nil
}

func isIndex(path string, v any) error {
	n, ok := v.(json.Number)
	if _, err := strconv.ParseUint(n.String(), 10, 31); !ok || err != nil {
		return invalid(path, "must be a non-negative integer")
	}
	return nil
}

func isDataImage(path string, v any) error {
	if u, ok := v.(string); !ok || !strings.HasPrefix(u, "data:image/") {
		return invalid(path, "must be a data:image/ URL")
	}
	return nil
}

func isEmptyArray(path string, v any) error {
	if a, ok := v.([]any); !ok || len(a) != 0 {
		return invalid(path, "must be an empty array")
	}
	return nil
}

func oneOf(values ...string) check {
	return func(path string, v any) error {
		if s, ok := v.(string); !ok || !slices.Contains(values, s) {
			return invalid(path, "must be one of "+strings.Join(values, ", "))
		}
		return nil
	}
}

func nullOr(c check) check {
	return func(path string, v any) error {
		if v == nil {
			return nil
		}
		return c(path, v)
	}
}

func arrayOf(c check) check {
	return func(path string, v any) error {
		a, ok := v.([]any)
		if !ok {
			return invalid(path, "must be an array")
		}
		for i, e := range a {
			if err := c(path+"["+strconv.Itoa(i)+"]", e); err != nil {
				return err
			}
		}
		return nil
	}
}

func stringOr(c check) check {
	return func(path string, v any) error {
		if _, ok := v.(string); ok {
			return nil
		}
		return c(path, v)
	}
}

// byType dispatches an object on its "type"; def, when set, applies if "type" is absent.
func byType(def string, variants map[string]fields) check {
	return func(path string, v any) error {
		m, ok := v.(map[string]any)
		if !ok {
			return invalid(path, "must be an object")
		}
		t, present := m["type"]
		name, _ := t.(string)
		if !present {
			name = def
		}
		fs, ok := variants[name]
		if !ok {
			return invalid(path+".type", "is not allowed")
		}
		return fs.object(path, v)
	}
}

var (
	typeField = opt(isString) // byType has already matched the value

	chatContent = stringOr(arrayOf(byType("", map[string]fields{
		"text":      {"type": typeField, "text": req(isString)},
		"image_url": {"type": typeField, "image_url": req(fields{"url": req(isDataImage), "detail": opt(isString)}.object)},
	})))
	chatToolCall = fields{
		"index": opt(isIndex), "id": req(isString), "type": req(oneOf("function")),
		"function": req(fields{"name": req(isString), "arguments": req(isString)}.object),
	}.object
	chatFields = fields{
		"role": req(oneOf("system", "developer", "user", "assistant", "tool")), "content": opt(nullOr(chatContent)), "reasoning_content": opt(isString),
		"tool_calls": opt(arrayOf(chatToolCall)), "tool_call_id": opt(isString), "name": opt(isString),
	}
)

// chatMessage allows absent or null content on assistant messages only.
func chatMessage(path string, v any) error {
	if err := chatFields.object(path, v); err != nil {
		return err
	}
	if m, _ := v.(map[string]any); m["content"] == nil && m["role"] != "assistant" {
		return invalid(path+".content", "is required")
	}
	return nil
}

var (
	inputText  = fields{"type": typeField, "text": req(isString)}
	outputText = fields{"type": typeField, "text": req(isString), "annotations": opt(isEmptyArray)}
	inputImage = fields{"type": typeField, "image_url": req(isDataImage), "detail": opt(isString)}

	responsesContent = stringOr(arrayOf(byType("", map[string]fields{
		"input_text": outputText, "output_text": outputText, "text": outputText, "input_image": inputImage,
	})))
	responsesItem = byType("message", map[string]fields{
		"message": {"type": typeField, "status": opt(isString),
			"role": req(oneOf("developer", "system", "user", "assistant")), "content": req(responsesContent)},
		"function_call": {"type": typeField, "status": opt(isString),
			"call_id": req(isString), "name": req(isString), "arguments": req(isString)},
		"function_call_output": {"type": typeField, "call_id": req(isString),
			"output": req(stringOr(arrayOf(byType("", map[string]fields{"input_text": inputText, "input_image": inputImage}))))},
		"reasoning": {"type": typeField,
			"summary": opt(arrayOf(byType("", map[string]fields{"summary_text": inputText}))),
			"content": opt(arrayOf(byType("", map[string]fields{"reasoning_text": inputText})))},
	})
)

// toolChoice allows the three modes or one named function described by named.
func toolChoice(named fields) check {
	mode := oneOf("auto", "none", "required")
	return func(path string, v any) error {
		if _, ok := v.(string); ok {
			return mode(path, v)
		}
		return named.object(path, v)
	}
}

// routeSchema is the positive allowlist of one route and the token cap fields it honours.
type routeSchema struct {
	body fields
	caps []string
}

var routeSchemas = map[string]routeSchema{
	"/v1/chat/completions": {caps: []string{"max_tokens", "max_completion_tokens"}, body: fields{
		"model": req(isString), "messages": req(arrayOf(chatMessage)),
		"tools": opt(arrayOf(fields{"type": req(oneOf("function")), "function": req(fields{
			"name": req(isString), "description": opt(isString), "parameters": opt(isObject), "strict": opt(isBool),
		}.object)}.object)),
		"tool_choice": opt(toolChoice(fields{"type": req(oneOf("function")),
			"function": req(fields{"name": req(isString)}.object)})),
		"stream": opt(isBool), "stream_options": opt(fields{"include_usage": opt(isBool)}.object),
		"max_tokens": opt(isPositive), "max_completion_tokens": opt(isPositive),
		"n": opt(func(path string, v any) error {
			if n, ok := positiveInt(v); !ok || n != 1 {
				return invalid(path, "must be 1")
			}
			return nil
		}),
		"temperature": opt(isNumber), "top_p": opt(isNumber),
		"reasoning_effort": opt(isString), "reasoning_budget_tokens": opt(isPositive),
	}},
	"/v1/responses": {caps: []string{"max_output_tokens"}, body: fields{
		"model": req(isString), "input": req(stringOr(arrayOf(responsesItem))), "instructions": opt(isString),
		"tools": opt(arrayOf(fields{"type": req(oneOf("function")), "name": req(isString),
			"description": opt(isString), "parameters": opt(isObject), "strict": opt(isBool)}.object)),
		"tool_choice": opt(toolChoice(fields{"type": req(oneOf("function")), "name": req(isString)})),
		"stream":      opt(isBool),
		// store must be present and literally false so nothing is kept upstream.
		"store": req(func(path string, v any) error {
			if v != false {
				return invalid(path, "must be false")
			}
			return nil
		}),
		"max_output_tokens": opt(isPositive), "temperature": opt(isNumber), "top_p": opt(isNumber),
		"reasoning": opt(fields{"effort": opt(isString), "summary": opt(isString)}.object),
	}},
}

// logRefusal logs one refusal. Everything logged is host-side metadata: route is the configured
// route, never the requested one, and reason must not hold request, response or header content.
func (s *Server) logRefusal(status int, reason string) {
	log := s.cfg.Log
	if log == nil {
		log = slog.Default()
	}
	log.Warn("isolated inference request refused", "job_id", s.cfg.JobID, "generation", s.cfg.Generation,
		"attempt", s.cfg.Attempt, "route", s.cfg.Ceiling.Route, "status", status, "reason", reason)
}

// deny refuses the request, logging reason and sending it to the guest.
func (s *Server) deny(w http.ResponseWriter, code int, reason string) {
	s.denyDetail(w, code, reason, reason)
}

// denyDetail is deny for a guest message that may hold caller-supplied text: only reason is logged.
func (s *Server) denyDetail(w http.ResponseWriter, code int, reason, guestMsg string) {
	s.logRefusal(code, reason)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Connection", "close")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, guestMsg+"\n")
}

// enter registers a running handler unless the channel is revoked.
func (s *Server) enter() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked {
		return false
	}
	s.handlers++
	s.wg.Add(1)
	return true
}

func (s *Server) leave() {
	s.mu.Lock()
	s.handlers--
	s.mu.Unlock()
	s.wg.Done()
}

// guestDeadline is the deadline of one guest IO operation: idle from now, never past total.
func (s *Server) guestDeadline(total time.Time) time.Time {
	if d := time.Now().Add(s.cfg.Ceiling.IdleTimeout); d.Before(total) {
		return d
	}
	return total
}

// deadlineBody re-arms the guest read deadline before every body read.
type deadlineBody struct {
	io.ReadCloser
	arm func() error
}

func (b deadlineBody) Read(p []byte) (int, error) {
	if err := b.arm(); err != nil {
		return 0, err
	}
	return b.ReadCloser.Read(p)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if !s.enter() {
		s.deny(w, http.StatusForbidden, "channel revoked")
		return
	}
	defer s.leave()
	// the total timeout covers the whole exchange, starting before the body is read
	total := time.Now().Add(s.cfg.Ceiling.TotalTimeout)
	ctx, cancel := context.WithDeadline(r.Context(), total)
	defer cancel()
	rc := http.NewResponseController(w)
	armRead := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return rc.SetReadDeadline(s.guestDeadline(total))
	}
	// also bounds the server's own discard of an unread body after a refusal
	if r.ContentLength != 0 {
		_ = armRead()
	}
	_ = rc.SetWriteDeadline(s.guestDeadline(total))
	defer func() { // bounds the server's final flush
		if ctx.Err() == nil {
			_ = rc.SetWriteDeadline(s.guestDeadline(total))
		}
	}()
	// cancellation (total timeout, Revoke, lost peer) aborts blocked guest IO; this is stopped
	// before the deferred cancel above runs
	if c, ok := r.Context().Value(connKey{}).(net.Conn); ok {
		stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
		defer stop()
	}

	if !s.liveTarget(peerOf(r)) {
		s.deny(w, http.StatusForbidden, "channel not bound to this live sandbox")
		return
	}
	g, err := s.cfg.Grant.Check(ctx)
	if err != nil {
		s.deny(w, http.StatusForbidden, "channel not authorized")
		return
	}
	// exact origin-form route, POST only, synthetic host only
	schema, known := routeSchemas[g.Route]
	if !known || r.ProtoMajor != 1 || r.ProtoMinor != 1 || r.Method != http.MethodPost || r.Host != domain.InferenceHost ||
		r.RequestURI != g.Route || r.URL.Path != g.Route || r.URL.RawQuery != "" || r.URL.IsAbs() ||
		g.Route != s.cfg.Ceiling.Route {
		s.deny(w, http.StatusForbidden, "route not allowed")
		return
	}
	limitConc := min(g.MaxConcurrency, s.cfg.Ceiling.MaxConcurrency)
	if !s.acquire(limitConc) {
		s.deny(w, http.StatusTooManyRequests, "concurrency limit")
		return
	}
	defer s.release()
	body, err := io.ReadAll(http.MaxBytesReader(w, deadlineBody{ReadCloser: r.Body, arm: armRead},
		s.cfg.Ceiling.MaxRequestBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			s.deny(w, http.StatusRequestEntityTooLarge, "request too large")
		} else {
			s.deny(w, http.StatusRequestTimeout, "request body not received")
		}
		return
	}
	// the idle limit applies to reads of the body, not to the wait for the upstream
	_ = rc.SetReadDeadline(time.Time{})
	obj, canon, err := strictJSONObject(body)
	if err != nil {
		s.deny(w, http.StatusBadRequest, "body must be exactly one JSON object without duplicate keys")
		return
	}
	model, _ := obj["model"].(string)
	if !slices.Contains(g.Models, model) || !slices.Contains(s.cfg.Ceiling.Models, model) {
		s.deny(w, http.StatusForbidden, "model not allowed")
		return
	}
	if err := schema.body.object("body", obj); err != nil {
		// err can quote a caller-supplied key: the guest sees it, the log does not
		s.denyDetail(w, http.StatusBadRequest, "body does not match the route schema", err.Error())
		return
	}
	tokens, caps := 0, 0
	for _, f := range schema.caps {
		if v, ok := obj[f]; ok {
			tokens, _ = positiveInt(v)
			caps++
		}
	}
	if caps > 1 {
		s.deny(w, http.StatusBadRequest, "exactly one token cap is allowed")
		return
	}
	limit := min(g.MaxTokens, s.cfg.Ceiling.MaxTokens)
	budget, _ := positiveInt(obj["reasoning_budget_tokens"]) // 0 when absent
	if tokens == 0 || tokens > limit || budget > limit {
		s.deny(w, http.StatusForbidden, "a token cap within "+strconv.Itoa(limit)+" is required")
		return
	}
	if err := s.cfg.Grant.Consume(ctx, tokens); err != nil {
		if errors.Is(err, domain.ErrChannelBudgetExhausted) {
			go func() {
				rctx, done := context.WithTimeout(context.Background(), s.cfg.Ceiling.TotalTimeout)
				defer done()
				_ = s.Revoke(rctx, "exhausted")
			}()
		}
		s.deny(w, http.StatusForbidden, "budget exhausted or grant revoked")
		return
	}
	s.forward(w, ctx, r.Header, g.Route, canon, total)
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
func (s *Server) forward(w http.ResponseWriter, parent context.Context, in http.Header, route string, body []byte, total time.Time) {
	ctx, cancel := context.WithCancel(parent) // cancelled alone when the upstream goes idle
	defer cancel()
	up, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.Ceiling.Origin+route, bytes.NewReader(body))
	if err != nil {
		s.deny(w, http.StatusBadGateway, "upstream")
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
		s.deny(w, http.StatusBadGateway, "upstream unavailable")
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		s.deny(w, http.StatusBadGateway, "upstream redirect refused")
		return
	}
	if resp.StatusCode >= 400 { // relayed to the guest below
		s.logRefusal(resp.StatusCode, "upstream rejected the request")
	}
	for _, h := range []string{"Content-Type", "Cache-Control"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	rc := http.NewResponseController(w)
	// arm bounds the next guest write; it never re-arms an exchange that was cancelled
	arm := func() bool { return parent.Err() == nil && rc.SetWriteDeadline(s.guestDeadline(total)) == nil }
	if !arm() {
		return
	}
	w.WriteHeader(resp.StatusCode)
	idle := time.AfterFunc(s.cfg.Ceiling.IdleTimeout, cancel)
	defer idle.Stop()
	buf := make([]byte, 32<<10)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			idle.Reset(s.cfg.Ceiling.IdleTimeout)
			if !arm() {
				return
			}
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if ferr := rc.Flush(); ferr != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

type (
	peerKey struct{}
	connKey struct{}
)

// peerOf returns the vsock peer CID recorded for the request's connection (0 if unknown).
func peerOf(r *http.Request) uint32 {
	cid, _ := r.Context().Value(peerKey{}).(uint32)
	return cid
}
