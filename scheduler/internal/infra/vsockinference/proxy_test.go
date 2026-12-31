// SPDX-License-Identifier: Apache-2.0

package vsockinference

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const guestCID = 7

// fakeGrant mirrors the durable grant semantics: denied until released, budgets, revocation.
type fakeGrant struct {
	mu       sync.Mutex
	g        domain.ChannelGrant
	released bool
	revoked  string
}

func (f *fakeGrant) Check(context.Context) (domain.ChannelGrant, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.revoked != "":
		return f.g, domain.ErrChannelGrantRevoked
	case !f.released:
		return f.g, domain.ErrChannelNotReleased
	}
	return f.g, nil
}

func (f *fakeGrant) Consume(_ context.Context, tokens int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.revoked != "" {
		return domain.ErrChannelGrantRevoked
	}
	if f.g.RequestsUsed+1 > f.g.RequestBudget || f.g.TokensUsed+tokens > f.g.TokenBudget {
		f.revoked = "exhausted"
		return domain.ErrChannelBudgetExhausted
	}
	f.g.RequestsUsed++
	f.g.TokensUsed += tokens
	return nil
}

func (f *fakeGrant) Revoke(_ context.Context, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.revoked == "" {
		f.revoked = reason
	}
	return nil
}

func (f *fakeGrant) state() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.revoked
}

// cidListener stands in for the AF_VSOCK listener: every accepted stream reports peerCID.
type cidListener struct {
	net.Listener
	cid atomic.Uint32
}

type cidConn struct {
	net.Conn
	cid uint32
}

func (c cidConn) PeerCID() uint32 { return c.cid }

func (l *cidListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return cidConn{Conn: c, cid: l.cid.Load()}, nil
}

type upstream struct {
	*httptest.Server
	hits    atomic.Int32
	mu      sync.Mutex
	headers http.Header
	handler http.HandlerFunc
}

func newUpstream(t *testing.T, h http.HandlerFunc) *upstream {
	u := &upstream{handler: h}
	u.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		u.mu.Lock()
		u.headers = r.Header.Clone()
		u.mu.Unlock()
		u.handler(w, r)
	}))
	t.Cleanup(u.Close)
	return u
}

type fixture struct {
	srv   *Server
	grant *fakeGrant
	up    *upstream
	ln    *cidListener
	addr  string
}

func ceiling(origin string) domain.InferenceCeiling {
	return domain.InferenceCeiling{Name: "local", Origin: origin, CAFile: "/ca.pem", AuthEnv: "UP_KEY",
		Route: "/v1/chat/completions", Models: []string{"m1", "m2"}, MaxTokens: 100,
		MaxRequests: 10, MaxTokenBudget: 1000, MaxConcurrency: 1, MaxRequestBytes: 1024,
		IdleTimeout: 5 * time.Second, TotalTimeout: 10 * time.Second}
}

func newFixture(t *testing.T, h http.HandlerFunc) *fixture {
	t.Helper()
	return newFixtureWith(t, h, nil)
}

func newFixtureWith(t *testing.T, h http.HandlerFunc, mod func(*Config, *fakeGrant)) *fixture {
	t.Helper()
	up := newUpstream(t, h)
	c := ceiling(up.URL)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw})
	client, err := NewUpstreamClient(caPEM, c)
	if err != nil {
		t.Fatal(err)
	}
	g := &fakeGrant{released: true, g: domain.ChannelGrant{MemberJobID: "j", SandboxGeneration: "g1", Attempt: 1,
		Endpoint: "local", Route: "/v1/chat/completions", Models: []string{"m1"}, MaxTokens: 50,
		RequestBudget: 3, TokenBudget: 120, MaxConcurrency: 1, State: domain.ChannelGrantActive}}
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &cidListener{Listener: tl}
	ln.cid.Store(guestCID)
	cfg := Config{Ceiling: c, Grant: g, ExpectedCID: guestCID, Upstream: client, UpstreamAuth: "Bearer host-secret"}
	if mod != nil {
		mod(&cfg, g)
	}
	s, err := New(cfg, ln)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve() }()
	t.Cleanup(func() {
		_ = s.Revoke(context.Background(), "test-cleanup")
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("serve did not stop")
		}
	})
	return &fixture{srv: s, grant: g, up: up, ln: ln, addr: tl.Addr().String()}
}

// raw sends one raw HTTP/1.1 request and returns the status (0 if the stream was closed).
// The server untracks a closed stream asynchronously, so raw returns only once there is room
// for another one: back-to-back calls would otherwise hit the connection bound.
func (f *fixture) raw(t *testing.T, req string) int {
	t.Helper()
	c, err := net.DialTimeout("tcp", f.addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = c.Close()
		waitFor(t, "a free connection slot", func() bool { return f.srv.ActiveConns() < f.srv.maxConns() })
	}()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, req); err != nil {
		return 0
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func post(path, host, body string, extra ...string) string {
	h := strings.Join(extra, "")
	return fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\n%sContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		path, host, h, len(body), body)
}

const okBody = `{"model":"m1","max_tokens":40,"messages":[]}`

func okUpstream(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Set-Cookie", "leak=1")
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func TestPreReleaseRequestsDenied(t *testing.T) {
	f := newFixture(t, okUpstream)
	f.grant.mu.Lock()
	f.grant.released = false
	f.grant.mu.Unlock()
	if code := f.raw(t, post("/v1/chat/completions", "vsock.local", okBody)); code == http.StatusOK {
		t.Fatalf("pre-release request served: %d", code)
	}
	if f.up.hits.Load() != 0 {
		t.Fatal("pre-release request reached upstream")
	}
	f.grant.mu.Lock()
	f.grant.released = true
	f.grant.mu.Unlock()
	if code := f.raw(t, post("/v1/chat/completions", "vsock.local", okBody)); code != http.StatusOK {
		t.Fatalf("released request: %d", code)
	}
}

func TestHeaderAllowlistAndHostSideAuth(t *testing.T) {
	f := newFixture(t, okUpstream)
	code := f.raw(t, post("/v1/chat/completions", "vsock.local", okBody,
		"Authorization: Bearer guest\r\n", "Proxy-Authorization: x\r\n", "X-Forwarded-For: 1.2.3.4\r\n",
		"Cookie: a=b\r\n", "X-Custom: y\r\n", "Accept: text/event-stream\r\n", "Upgrade: h2c\r\n"))
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	f.up.mu.Lock()
	h := f.up.headers
	f.up.mu.Unlock()
	if h.Get("Authorization") != "Bearer host-secret" {
		t.Fatalf("auth not injected host-side: %q", h.Get("Authorization"))
	}
	for _, k := range []string{"Proxy-Authorization", "X-Forwarded-For", "Cookie", "X-Custom", "Upgrade"} {
		if h.Get(k) != "" {
			t.Fatalf("non-allowlisted header %s forwarded", k)
		}
	}
	if h.Get("Accept") != "text/event-stream" || h.Get("Content-Type") != "application/json" {
		t.Fatalf("allowlisted headers dropped: %v", h)
	}
}

func TestExactRouteOnly(t *testing.T) {
	f := newFixture(t, okUpstream)
	cases := map[string]string{
		"GET models":        "GET /v1/models HTTP/1.1\r\nHost: vsock.local\r\nConnection: close\r\n\r\n",
		"completions":       post("/v1/completions", "vsock.local", okBody),
		"alternate route":   post("/v1/responses", "vsock.local", okBody),
		"trailing slash":    post("/v1/chat/completions/", "vsock.local", okBody),
		"query":             post("/v1/chat/completions?x=1", "vsock.local", okBody),
		"traversal":         post("/v1/x/../chat/completions", "vsock.local", okBody),
		"encoded":           post("/v1/chat%2Fcompletions", "vsock.local", okBody),
		"double slash":      post("//v1/chat/completions", "vsock.local", okBody),
		"prefix":            post("/v1/chat/completionsX", "vsock.local", okBody),
		"absolute form":     post("http://vsock.local/v1/chat/completions", "vsock.local", okBody),
		"connect":           "CONNECT upstream:443 HTTP/1.1\r\nHost: upstream:443\r\n\r\n",
		"other host":        post("/v1/chat/completions", "api.example", okBody),
		"host with port":    post("/v1/chat/completions", "vsock.local:80", okBody),
		"socks":             "\x05\x01\x00",
		"http/1.0":          strings.Replace(post("/v1/chat/completions", "vsock.local", okBody), "HTTP/1.1", "HTTP/1.0", 1),
		"put":               strings.Replace(post("/v1/chat/completions", "vsock.local", okBody), "POST", "PUT", 1),
		"model not allowed": post("/v1/chat/completions", "vsock.local", `{"model":"m2","max_tokens":10,"messages":[]}`),
		"model unknown":     post("/v1/chat/completions", "vsock.local", `{"model":"zz","max_tokens":10,"messages":[]}`),
		"no token cap":      post("/v1/chat/completions", "vsock.local", `{"model":"m1","messages":[]}`),
		"over token cap":    post("/v1/chat/completions", "vsock.local", `{"model":"m1","max_completion_tokens":51,"messages":[]}`),
		"bad token cap":     post("/v1/chat/completions", "vsock.local", `{"model":"m1","max_tokens":-1,"messages":[]}`),
		"one cap over":      post("/v1/chat/completions", "vsock.local", `{"model":"m1","max_tokens":1,"max_output_tokens":99,"messages":[]}`),
		"not json":          post("/v1/chat/completions", "vsock.local", `nope`),
		"too large":         post("/v1/chat/completions", "vsock.local", `{"model":"m1","max_tokens":1,"p":"`+strings.Repeat("a", 2000)+`"}`),
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			if code := f.raw(t, req); code == http.StatusOK {
				t.Fatalf("%s served", name)
			}
		})
	}
	if n := f.up.hits.Load(); n != 0 {
		t.Fatalf("%d refused requests reached upstream", n)
	}
}

func TestForeignCIDRefused(t *testing.T) {
	f := newFixture(t, okUpstream)
	f.ln.cid.Store(guestCID + 1)
	if code := f.raw(t, post("/v1/chat/completions", "vsock.local", okBody)); code != 0 {
		t.Fatalf("foreign CID got a response: %d", code)
	}
	f.ln.cid.Store(domain.VsockHostCID)
	if code := f.raw(t, post("/v1/chat/completions", "vsock.local", okBody)); code != 0 {
		t.Fatalf("host CID got a response: %d", code)
	}
	if f.up.hits.Load() != 0 {
		t.Fatal("foreign peer reached upstream")
	}
}

func TestUpstreamRedirectRefused(t *testing.T) {
	var target atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { target.Add(1) }))
	defer other.Close()
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	})
	if code := f.raw(t, post("/v1/chat/completions", "vsock.local", okBody)); code != http.StatusBadGateway {
		t.Fatalf("redirect: %d", code)
	}
	if target.Load() != 0 {
		t.Fatal("redirect followed")
	}
}

func TestUntrustedUpstreamCARefused(t *testing.T) {
	up := newUpstream(t, okUpstream)
	caPEM := selfSignedPEM(t)
	client, err := NewUpstreamClient(caPEM, ceiling(up.URL))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Post(up.URL+"/v1/chat/completions", "application/json", strings.NewReader("{}")); err == nil {
		t.Fatal("upstream with an unpinned CA accepted")
	}
	if _, err := NewUpstreamClient([]byte("junk"), ceiling(up.URL)); err == nil {
		t.Fatal("empty CA pool accepted")
	}
}

func TestBudgetExhaustionRevokes(t *testing.T) {
	f := newFixture(t, okUpstream)
	for i := range 3 {
		code := f.raw(t, post("/v1/chat/completions", "vsock.local", okBody))
		if want := map[bool]int{true: http.StatusOK, false: http.StatusForbidden}[i < 3 && (i+1)*40 <= 120]; code != want {
			t.Fatalf("request %d: %d want %d", i, code, want)
		}
	}
	if code := f.raw(t, post("/v1/chat/completions", "vsock.local", okBody)); code == http.StatusOK {
		t.Fatal("over budget served")
	}
	deadline := time.Now().Add(5 * time.Second)
	for f.grant.state() != "exhausted" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if f.grant.state() != "exhausted" {
		t.Fatalf("grant not revoked: %q", f.grant.state())
	}
}

// An open streaming response is cut on revocation (cancel/exit/grant loss) before the sandbox is
// killed: upstream context cancelled, guest stream closed, listener closed.
func TestRevokeClosesOpenStreams(t *testing.T) {
	upCancelled := make(chan struct{})
	started := make(chan struct{})
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: 1\n\n")
		w.(http.Flusher).Flush()
		close(started)
		<-r.Context().Done()
		close(upCancelled)
	})
	c, err := net.Dial("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, post("/v1/chat/completions", "vsock.local", okBody))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("stream: %v", err)
	}
	<-started
	// concurrency limit 1: a second request while streaming is refused
	if code := f.raw(t, post("/v1/chat/completions", "vsock.local", okBody)); code != http.StatusTooManyRequests {
		t.Fatalf("concurrency: %d", code)
	}
	if err := f.srv.Revoke(context.Background(), "cancel"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, resp.Body); err == nil {
		// a clean EOF is acceptable only if the stream actually ended now
		t.Log("stream ended")
	}
	select {
	case <-upCancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream context not cancelled on revoke")
	}
	if f.grant.state() != "cancel" {
		t.Fatalf("grant state %q", f.grant.state())
	}
	if _, err := net.DialTimeout("tcp", f.addr, time.Second); err == nil {
		t.Fatal("listener still accepting after revoke")
	}
	if n := f.srv.ActiveConns(); n != 0 {
		t.Fatalf("%d streams still tracked", n)
	}
}

func TestRevokedGrantRefusesNewConnections(t *testing.T) {
	f := newFixture(t, okUpstream)
	_ = f.grant.Revoke(context.Background(), "lost")
	if code := f.raw(t, post("/v1/chat/completions", "vsock.local", okBody)); code == http.StatusOK {
		t.Fatal("revoked grant served")
	}
	if f.up.hits.Load() != 0 {
		t.Fatal("revoked grant reached upstream")
	}
}

func TestNewRefusesIncompleteConfig(t *testing.T) {
	c := ceiling("https://up.example")
	for name, cfg := range map[string]Config{
		"no grant":    {Ceiling: c, ExpectedCID: guestCID, Upstream: http.DefaultClient, UpstreamAuth: "x"},
		"no auth":     {Ceiling: c, Grant: &fakeGrant{}, ExpectedCID: guestCID, Upstream: http.DefaultClient},
		"host cid":    {Ceiling: c, Grant: &fakeGrant{}, ExpectedCID: 2, Upstream: http.DefaultClient, UpstreamAuth: "x"},
		"bad ceiling": {Ceiling: domain.InferenceCeiling{Name: "x"}, Grant: &fakeGrant{}, ExpectedCID: guestCID, Upstream: http.DefaultClient, UpstreamAuth: "x"},
		"no upstream": {Ceiling: c, Grant: &fakeGrant{}, ExpectedCID: guestCID, UpstreamAuth: "x"},
	} {
		if _, err := New(cfg, nil); !errors.Is(err, domain.ErrChannelRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestListenRefusesControlPort(t *testing.T) {
	for _, p := range []uint32{0, 80, 1023, domain.KataControlPort} {
		if _, err := ListenInNetNS(nil, p); !errors.Is(err, domain.ErrChannelRefused) {
			t.Errorf("port %d: %v", p, err)
		}
	}
}

// selfSignedPEM is an unrelated CA (httptest servers all share one certificate).
func selfSignedPEM(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// The grant's MaxConcurrency is enforced even when the ceiling allows more.
func TestGrantConcurrencyBelowCeiling(t *testing.T) {
	started := make(chan struct{}, 4)
	hold := make(chan struct{})
	f := newFixtureWith(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: 1\n\n")
		w.(http.Flusher).Flush()
		started <- struct{}{}
		select {
		case <-hold:
		case <-r.Context().Done():
		}
	}, func(c *Config, g *fakeGrant) {
		c.Ceiling.MaxConcurrency = 4
		g.g.MaxConcurrency = 1
	})
	defer close(hold)
	c, err := net.Dial("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, post("/v1/chat/completions", "vsock.local", okBody))
	if resp, err := http.ReadResponse(bufio.NewReader(c), nil); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("first stream: %v", err)
	}
	<-started
	if code := f.raw(t, post("/v1/chat/completions", "vsock.local", okBody)); code != http.StatusTooManyRequests {
		t.Fatalf("grant concurrency 1 under ceiling 4: %d", code)
	}
}

// Token caps are route specific, and JSON smuggling (duplicate keys at any level, trailing
// bytes) is refused; the upstream receives the canonical re-encoding.
func TestRouteTokenCapsAndStrictJSON(t *testing.T) {
	var got atomic.Value
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.Store(string(b))
		okUpstream(w, r)
	})
	cases := []struct {
		name, body string
		want       int
	}{
		{"max_output_tokens on chat", `{"model":"m1","max_output_tokens":10}`, http.StatusBadRequest},
		{"mixed caps on chat", `{"model":"m1","max_tokens":10,"max_output_tokens":10}`, http.StatusBadRequest},
		{"duplicate model", `{"model":"m1","model":"evil","max_tokens":10}`, http.StatusBadRequest},
		{"duplicate cap", `{"model":"m1","max_tokens":10,"max_tokens":100000}`, http.StatusBadRequest},
		{"nested duplicate", `{"model":"m1","max_tokens":10,"messages":[{"a":1,"a":2}]}`, http.StatusBadRequest},
		{"trailing object", `{"model":"m1","max_tokens":10}{"model":"evil"}`, http.StatusBadRequest},
		{"trailing garbage", `{"model":"m1","max_tokens":10} x`, http.StatusBadRequest},
		{"not an object", `["m1"]`, http.StatusBadRequest},
		{"fractional cap", `{"model":"m1","max_tokens":10.5}`, http.StatusBadRequest},
		{"no cap", `{"model":"m1","messages":[]}`, http.StatusForbidden},
		{"max_completion_tokens ok", `{"model":"m1",  "max_completion_tokens":10, "messages":[]}`, http.StatusOK},
	}
	for _, c := range cases {
		if code := f.raw(t, post("/v1/chat/completions", "vsock.local", c.body)); code != c.want {
			t.Errorf("%s: %d, want %d", c.name, code, c.want)
		}
	}
	if b, _ := got.Load().(string); b != `{"max_completion_tokens":10,"messages":[],"model":"m1"}` {
		t.Fatalf("upstream body not canonical: %q", b)
	}
	if f.up.hits.Load() != 1 {
		t.Fatalf("refused requests reached upstream: %d", f.up.hits.Load())
	}
}

func TestResponsesRouteTokenCap(t *testing.T) {
	f := newFixtureWith(t, okUpstream, func(c *Config, g *fakeGrant) { g.g.Route = "/v1/responses"; c.Ceiling.Route = "/v1/responses" })
	for body, want := range map[string]int{
		`{"model":"m1","max_tokens":10,"store":false,"input":"x"}`:            http.StatusBadRequest,
		`{"model":"m1","max_completion_tokens":10,"store":false,"input":"x"}`: http.StatusBadRequest,
		`{"model":"m1","max_output_tokens":10,"store":false,"input":"x"}`:     http.StatusOK,
	} {
		if code := f.raw(t, post("/v1/responses", "vsock.local", body)); code != want {
			t.Errorf("%s: %d, want %d", body, code, want)
		}
	}
}

// A channel prepared before launch is unbound and denies everything until BindLiveTarget, and
// a dead VMM denies use even for the right CID.
func TestUnboundDeniesUntilLiveTargetBound(t *testing.T) {
	var alive atomic.Bool
	alive.Store(true)
	f := newFixtureWith(t, okUpstream, func(c *Config, _ *fakeGrant) { c.ExpectedCID = 0 })
	if code := f.raw(t, post("/v1/chat/completions", "vsock.local", okBody)); code == http.StatusOK {
		t.Fatalf("unbound channel served: %d", code)
	}
	if err := f.srv.BindLiveTarget(1, nil); !errors.Is(err, ErrAlreadyBound) {
		t.Fatalf("host CID accepted as target: %v", err)
	}
	if err := f.srv.BindLiveTarget(guestCID, alive.Load); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.BindLiveTarget(guestCID+1, nil); !errors.Is(err, ErrAlreadyBound) {
		t.Fatalf("rebind: %v", err)
	}
	if code := f.raw(t, post("/v1/chat/completions", "vsock.local", okBody)); code != http.StatusOK {
		t.Fatalf("bound channel: %d", code)
	}
	alive.Store(false)
	if code := f.raw(t, post("/v1/chat/completions", "vsock.local", okBody)); code == http.StatusOK {
		t.Fatalf("dead VMM served: %d", code)
	}
	if f.up.hits.Load() != 1 {
		t.Fatalf("upstream hits %d", f.up.hits.Load())
	}
	if f.srv.Revoked() {
		t.Fatal("revoked early")
	}
	if err := f.srv.Revoke(context.Background(), "exit"); err != nil {
		t.Fatal(err)
	}
	if !f.srv.Revoked() || f.srv.ActiveConns() != 0 {
		t.Fatal("revoke state")
	}
}

// Revoke reports both the grant revocation and listener close errors.
func TestRevokeJoinsErrors(t *testing.T) {
	gerr, lerr := errors.New("grant store down"), errors.New("close failed")
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Ceiling: ceiling("https://up.invalid"), Grant: errGrant{Grant: &fakeGrant{}, err: gerr},
		Upstream: &http.Client{}, UpstreamAuth: "Bearer x"}, errCloseListener{Listener: tl, err: lerr})
	if err != nil {
		t.Fatal(err)
	}
	err = s.Revoke(context.Background(), "cancel")
	if !errors.Is(err, gerr) || !errors.Is(err, lerr) || !s.Revoked() {
		t.Fatalf("joined errors: %v", err)
	}
}

type errGrant struct {
	Grant
	err error
}

func (g errGrant) Revoke(context.Context, string) error { return g.err }

type errCloseListener struct {
	net.Listener
	err error
}

func (l errCloseListener) Close() error { _ = l.Listener.Close(); return l.err }

// A guest that stalls its request body is cut by the idle and total limits and frees its slot.
func TestStalledRequestBodyFreesSlot(t *testing.T) {
	f := newFixtureWith(t, okUpstream, func(c *Config, _ *fakeGrant) {
		c.Ceiling.IdleTimeout, c.Ceiling.TotalTimeout = 75*time.Millisecond, 150*time.Millisecond
	})
	c, err := net.Dial("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	_, _ = io.WriteString(c, "POST /v1/chat/completions HTTP/1.1\r\nHost: vsock.local\r\nContent-Length: 500\r\n\r\n{\"model\"")
	// the handler exit frees the slot; net/http closes the socket itself somewhat later
	waitFor(t, "handler entry", func() bool { return f.srv.InFlight() == 1 })
	waitFor(t, "handler exit", func() bool { return f.srv.InFlight() == 0 })
	if d := time.Since(start); d >= 350*time.Millisecond {
		t.Fatalf("stalled request held its slot for %v", d)
	}
	if code := f.raw(t, post("/v1/chat/completions", "vsock.local", okBody)); code != http.StatusOK {
		t.Fatalf("slot not freed: %d", code)
	}
	if _, err := io.Copy(io.Discard, c); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("stalled connection not closed")
	}
}

// Revoke aborts a write blocked on a guest that stopped reading, and drains the handler.
func TestRevokeAbortsBlockedGuestReader(t *testing.T) {
	var sent atomic.Int64
	f := newFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		chunk := []byte(strings.Repeat("a", 32<<10))
		for range 4096 { // 128 MiB at most
			n, err := w.Write(chunk)
			if err != nil {
				return
			}
			sent.Add(int64(n))
		}
	})
	c, err := net.Dial("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.(*net.TCPConn).SetReadBuffer(4 << 10)
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, post("/v1/chat/completions", "vsock.local", okBody))
	var last int64
	waitFor(t, "stream to stall", func() bool {
		time.Sleep(100 * time.Millisecond)
		prev := last
		last = sent.Load()
		return last > 0 && last == prev
	})
	if n := f.srv.InFlight(); n != 1 {
		t.Fatalf("in flight %d", n)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := f.srv.Revoke(ctx, "cancel"); err != nil {
		t.Fatal(err)
	}
	if n := f.srv.InFlight(); n != 0 {
		t.Fatalf("%d handlers after revoke", n)
	}
}

type countedConn struct {
	net.Conn
	open *atomic.Int32
	once sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(func() { c.open.Add(-1) })
	return c.Conn.Close()
}

func TestRevokeClosesIdleUpstreamConnections(t *testing.T) {
	var open atomic.Int32
	f := newFixtureWith(t, okUpstream, func(c *Config, _ *fakeGrant) {
		c.Upstream.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			open.Add(1)
			return &countedConn{Conn: conn, open: &open}, nil
		}
	})
	if code := f.raw(t, post("/v1/chat/completions", "vsock.local", okBody)); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if n := open.Load(); n != 1 {
		t.Fatalf("pooled upstream connections %d", n)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := f.srv.Revoke(ctx, "exit"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "idle upstream close", func() bool { return open.Load() == 0 })
	if n := f.srv.InFlight(); n != 0 {
		t.Fatalf("%d handlers after revoke", n)
	}
}

// Connections beyond max(2n, n+2) are closed before the HTTP server sees them.
func TestAcceptedConnectionsBounded(t *testing.T) {
	f := newFixture(t, okUpstream)
	dial := func() net.Conn {
		c, err := net.Dial("tcp", f.addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		return c
	}
	for range 3 {
		dial()
	}
	waitFor(t, "tracked connections", func() bool { return f.srv.ActiveConns() == 3 })
	if _, err := dial().Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("excess connection not closed: %v", err)
	}
	if n := f.srv.ActiveConns(); n != 3 {
		t.Fatalf("tracked %d", n)
	}
}

// Revoke reports a drain that does not finish within its context.
func TestRevokeDrainBoundedByContext(t *testing.T) {
	entered, hold := make(chan struct{}), make(chan struct{})
	f := newFixtureWith(t, okUpstream, func(c *Config, g *fakeGrant) {
		c.Grant = slowGrant{Grant: g, entered: entered, hold: hold}
	})
	defer close(hold)
	c, err := net.Dial("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = io.WriteString(c, post("/v1/chat/completions", "vsock.local", okBody))
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := f.srv.Revoke(ctx, "cancel"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("drain: %v", err)
	}
}

// slowGrant blocks Consume and ignores cancellation.
type slowGrant struct {
	Grant
	entered, hold chan struct{}
}

func (g slowGrant) Consume(context.Context, int) error {
	close(g.entered)
	<-g.hold
	return domain.ErrChannelGrantRevoked
}

// waitFor polls cond for at most 5 seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// slowCloseListener blocks in Close until told to go on.
type slowCloseListener struct {
	net.Listener
	closing, proceed chan struct{}
	closed           atomic.Bool
}

func (l *slowCloseListener) Close() error {
	close(l.closing)
	<-l.proceed
	defer l.closed.Store(true)
	return l.Listener.Close()
}

// Every Revoke, also one that overlaps another, returns only once the listener is closed: its
// caller kills the task next.
func TestConcurrentRevokeWaitsForListenerClose(t *testing.T) {
	f := newFixture(t, func(http.ResponseWriter, *http.Request) {})
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &slowCloseListener{Listener: tl, closing: make(chan struct{}), proceed: make(chan struct{})}
	s, err := New(f.srv.cfg, ln)
	if err != nil {
		t.Fatal(err)
	}
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { first <- s.Revoke(context.Background(), "cancel") }()
	<-ln.closing
	go func() { second <- s.Revoke(context.Background(), "killed") }()
	select {
	case <-second:
		t.Fatal("the second Revoke returned with the listener open")
	case <-time.After(50 * time.Millisecond):
	}
	close(ln.proceed)
	for _, c := range []chan error{first, second} {
		if err := <-c; err != nil || !ln.closed.Load() {
			t.Fatalf("revoke: %v, listener closed %t", err, ln.closed.Load())
		}
	}
}
