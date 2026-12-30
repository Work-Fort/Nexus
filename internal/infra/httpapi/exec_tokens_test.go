// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

// lead launches and runs commands in its own VMs, tagger in any that carries
// the tag team, and mate may do so in lead's VMs too. mixed covers the tag only
// with vm:launch.
const tokenPolicy = `{"nexus": [
	{"principals": ["lead"], "capabilities": ["vm:launch", "vm:exec", "vm:delete"], "vm_scope": {"owner": "self"}},
	{"principals": ["mate", "tagger"], "capabilities": ["vm:launch", "vm:exec", "vm:delete"], "vm_scope": {"tags": ["team"]}},
	{"principals": ["mixed"], "capabilities": ["vm:launch"], "vm_scope": {"tags": ["team"]}},
	{"principals": ["mixed"], "capabilities": ["vm:exec"], "vm_scope": {"owner": "self"}},
	{"principals": ["launcher"], "capabilities": ["vm:launch"]},
	{"principals": ["root", "group:cluster:peers"], "capabilities": ["*"]}
]}`

// leadLostExec is tokenPolicy after lead lost vm:exec.
var leadLostExec = strings.Replace(tokenPolicy, `["lead"], "capabilities": ["vm:launch", "vm:exec", "vm:delete"]`,
	`["lead"], "capabilities": ["vm:launch", "vm:delete"]`, 1)

// tokenRuntime runs "wait" until it is killed and reports exits on demand.
type tokenRuntime struct {
	*mockRuntime
	mu    sync.Mutex
	exits func(domain.ExitEvent)
	// waits counts the "wait" commands that were started.
	waits atomic.Int32
	ready chan struct{}
}

func (r *tokenRuntime) Create(ctx context.Context, id, image, runtime string, opts ...domain.CreateOpt) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.mockRuntime.Create(ctx, id, image, runtime, opts...)
}

func (r *tokenRuntime) Start(ctx context.Context, id string, opts ...domain.CreateOpt) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.mockRuntime.Start(ctx, id, opts...)
}

func (r *tokenRuntime) Stop(ctx context.Context, id string, opts ...domain.StopOpt) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.mockRuntime.Stop(ctx, id, opts...)
}

func (r *tokenRuntime) Delete(ctx context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.mockRuntime.Delete(ctx, id)
}

func (r *tokenRuntime) TaskRunning(ctx context.Context, id string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.mockRuntime.TaskRunning(ctx, id)
}

func (r *tokenRuntime) ExecStream(ctx context.Context, _ string, cmd []string, stdout, _ io.Writer) (int, error) {
	io.WriteString(stdout, "ok\n") //nolint:errcheck
	if cmd[0] == "flood" {
		defer r.waits.Add(1)
		for ctx.Err() == nil {
			if _, err := stdout.Write(make([]byte, 64<<10)); err != nil {
				return -1, err
			}
		}
		return -1, ctx.Err()
	}
	if cmd[0] == "wait" {
		r.waits.Add(1)
		<-ctx.Done()
		return -1, ctx.Err()
	}
	return 0, nil
}

func (r *tokenRuntime) ExecStreamWithOptions(ctx context.Context, id string, opts domain.ExecStreamOptions, stdout, stderr io.Writer) (domain.ExecStreamResult, error) {
	code, err := r.ExecStream(ctx, id, opts.Cmd, stdout, stderr)
	return domain.ExecStreamResult{ExitCode: code}, err
}

func (r *tokenRuntime) WatchExits(ctx context.Context, fn func(domain.ExitEvent)) error {
	r.exits = fn
	close(r.ready)
	<-ctx.Done()
	return ctx.Err()
}

// tokenNode is a host with authentication and exec tokens.
type tokenNode struct {
	*scopeNode
	sql    infra.Store
	rt     *tokenRuntime
	policy atomic.Pointer[auth.PolicyEngine]
}

func parsePolicy(t *testing.T, policy string) *auth.PolicyEngine {
	t.Helper()
	pe, err := auth.ParsePolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	return pe
}

func newTokenNode(t *testing.T, fwd httpapi.VMPeerResolver) *tokenNode {
	t.Helper()
	store, err := sqlite.Open(filepath.Join(t.TempDir(), "nexus.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return newTokenNodeOn(t, store, &tokenRuntime{mockRuntime: newMockRuntime(), ready: make(chan struct{})}, fwd)
}

// newTokenNodeOn is a daemon on a store and VMs that may be there already.
func newTokenNodeOn(t *testing.T, store infra.Store, rt *tokenRuntime, fwd httpapi.VMPeerResolver) *tokenNode {
	t.Helper()
	n := &tokenNode{scopeNode: &scopeNode{store: store}, sql: store, rt: rt}
	n.policy.Store(parsePolicy(t, tokenPolicy))
	n.svc = app.NewVMService(store, rt, &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{DefaultImage: "alpine", DefaultRuntime: "runc"}),
		app.WithKeyedStore(store), app.WithExecTokenStore(store))
	n.svc.SetPolicyProvider(auth.AppPolicyProvider(n.policy.Load))
	health := app.NewHealthService()
	t.Cleanup(health.Stop)
	mux := http.NewServeMux()
	httpapi.RegisterVMRoutesWithForwarder(mux, n.svc, health, fwd)
	mux.HandleFunc("/mcp", func(http.ResponseWriter, *http.Request) {})
	n.srv = httptest.NewServer(httpapi.ExecTokenGate(
		withTestCert(auth.Middleware(auth.MiddlewareConfig{APIKeys: keyIsSubject{}, PolicyProvider: n.policy.Load, RequireAuth: true,
			MTLS: auth.MTLSConfig{Enabled: true, SANSuffix: "agents.example.net"}}, mux)), mux, n.svc, fwd))
	t.Cleanup(n.srv.Close)
	return n
}

// tokenPeer is a host without VMs whose peer is host.
func tokenPeer(t *testing.T, host *tokenNode) *tokenNode {
	return newTokenNode(t, peerHost{host.srv.URL, certTransport{cn: "node-a", base: host.srv.Client().Transport}})
}

// peerHost has every VM that isn't here.
type peerHost struct {
	url       string
	transport http.RoundTripper
}

func (p peerHost) ResolveVMPeerURL(context.Context, string) (string, error) { return p.url, nil }
func (p peerHost) SelfID() string                                           { return "node-a" }
func (p peerHost) PeerTransport() http.RoundTripper                         { return p.transport }

type tokenGrant struct {
	ID        string    `json:"id"`
	VMID      string    `json:"vm_id"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

type createdVM struct {
	VM struct {
		ID string `json:"id"`
	} `json:"vm"`
	Revision  string      `json:"revision"`
	ExecToken *tokenGrant `json:"exec_token"`
}

func decode[T any](t *testing.T, body string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("decode %q: %v", body, err)
	}
	return v
}

func (n *tokenNode) want(t *testing.T, status int, as, method, path, body string) string {
	t.Helper()
	code, out := request(t, n.scopeNode, as, method, path, body)
	if code != status {
		t.Errorf("%s %s %s as %s = %d %s, want %d", method, path, body, as, code, out, status)
	}
	return out
}

// create makes a VM with a keyed create.
func (n *tokenNode) create(t *testing.T, as, name, fields string) string {
	t.Helper()
	out := n.want(t, 201, as, "POST", "/v1/keyed/vms", `{"name":"`+name+`","idempotency_key":"`+name+`"`+fields+`}`)
	return decode[createdVM](t, out).VM.ID
}

func (n *tokenNode) start(t *testing.T, id string) {
	t.Helper()
	if err := n.svc.StartVM(context.Background(), id); err != nil {
		t.Fatal(err)
	}
}

func (n *tokenNode) mint(t *testing.T, as, id, body string) tokenGrant {
	t.Helper()
	g := decode[tokenGrant](t, n.want(t, 201, as, "POST", "/v1/vms/"+id+"/exec-tokens", body))
	if g.VMID != id || !strings.HasPrefix(g.Token, "nxe_") || g.ID == "" || strings.Contains(g.Token, g.ID) {
		t.Fatalf("grant = %+v", g)
	}
	return g
}

// send makes a request with this Authorization header and nothing else.
func (n *tokenNode) send(t *testing.T, authorization, method, path string, hdr ...string) (int, string) {
	t.Helper()
	body := ""
	if method == "POST" {
		body = `{"cmd":["id"]}`
	}
	return request(t, n.scopeNode, "", method, path, body, append([]string{"Authorization", authorization}, hdr...)...)
}

// valid reports whether token runs a command in the VM.
func (n *tokenNode) valid(t *testing.T, id, token string) bool {
	t.Helper()
	code, out := n.send(t, "Bearer "+token, "POST", "/v1/vms/"+id+"/exec")
	if code != 200 && code != 401 {
		t.Fatalf("exec = %d %s", code, out)
	}
	return code == 200
}

func (n *tokenNode) dial(t *testing.T, id, authorization, query string) (*websocket.Conn, int) {
	t.Helper()
	hdr := http.Header{}
	if authorization != "" {
		hdr.Set("Authorization", authorization)
	}
	ws, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(n.srv.URL, "http")+"/v1/vms/"+id+"/exec/stream"+query, hdr)
	if err != nil {
		if resp == nil {
			t.Fatal(err)
		}
		return nil, resp.StatusCode
	}
	t.Cleanup(func() { ws.Close() })
	ws.SetReadDeadline(time.Now().Add(20 * time.Second)) //nolint:errcheck
	return ws, resp.StatusCode
}

func TestKeyedExecGrantOnce(t *testing.T) {
	t.Parallel()
	n := newTokenNode(t, nil)
	const body = `{"name":"tool","idempotency_key":"k","max_duration_sec":3600,"exec_token":true,"exec_token_ttl_sec":600}`

	// Concurrent creates with one key: one VM, and one of them gets the token.
	outs := make([]string, 6)
	var wg sync.WaitGroup
	for i := range outs {
		wg.Go(func() { _, outs[i] = request(t, n.scopeNode, "lead", "POST", "/v1/keyed/vms", body) })
	}
	wg.Wait()
	outs = append(outs, n.want(t, 201, "lead", "POST", "/v1/keyed/vms", body))
	var first createdVM
	grants := 0
	for _, out := range outs {
		c := decode[createdVM](t, out)
		if first.VM.ID == "" {
			first.VM.ID, first.Revision = c.VM.ID, c.Revision
		}
		if c.VM.ID != first.VM.ID || c.Revision != first.Revision || c.VM.ID == "" {
			t.Errorf("replay = %s", out)
		}
		if c.ExecToken != nil {
			grants++
			first.ExecToken = c.ExecToken
		} else if strings.Contains(out, "exec_token") || strings.Contains(out, "nxe_") {
			t.Errorf("a replay mentions the token: %s", out)
		}
	}
	if grants != 1 {
		t.Fatalf("%d grants, want 1", grants)
	}
	id := first.VM.ID

	// Whether a token was asked for and its lifetime are part of the request.
	for _, other := range []string{
		strings.Replace(body, `,"exec_token_ttl_sec":600`, "", 1),
		strings.Replace(body, `:600`, ":601", 1),
		strings.Replace(body, `,"exec_token":true,"exec_token_ttl_sec":600`, "", 1),
	} {
		n.want(t, 409, "lead", "POST", "/v1/keyed/vms", other)
	}
	for _, bad := range []string{`"exec_token":true,"exec_token_ttl_sec":0`, `"exec_token":true,"exec_token_ttl_sec":-1`, `"exec_token_ttl_sec":5`} {
		n.want(t, 400, "lead", "POST", "/v1/keyed/vms", `{"name":"bad","idempotency_key":"bad",`+bad+`}`)
	}
	for _, bad := range []string{`"exec_token":true`, `"exec_token_ttl_sec":5`, `"exec_token":true,"exec_token_ttl_sec":5`} {
		n.want(t, 400, "lead", "POST", "/v1/vms", `{"name":"bad",`+bad+`}`)
	}
	if out := n.want(t, 201, "lead", "POST", "/v1/vms", `{"name":"bare"}`); strings.Contains(out, "exec_token") {
		t.Errorf("unkeyed create = %s", out)
	}

	// Only the hash is stored.
	if tok, err := n.sql.ExecTokenByHash(context.Background(), domain.HashExecToken(first.ExecToken.Token)); err != nil || tok.ID != first.ExecToken.ID {
		t.Errorf("stored token = %+v, %v", tok, err)
	}

	// A token for a VM that has not started keeps its end over a late start.
	near := func(what string, got, want time.Time) {
		t.Helper()
		if d := got.Sub(want).Abs(); d > 5*time.Second {
			t.Errorf("%s ends at %v, want about %v", what, got, want)
		}
	}
	now := time.Now()
	near("the created token", first.ExecToken.ExpiresAt, now.Add(600*time.Second))
	near("a token cut before the start", n.mint(t, "lead", id, `{"ttl_sec":7200}`).ExpiresAt, now.Add(time.Hour))
	near("a token without a lifetime", n.mint(t, "lead", id, `{}`).ExpiresAt, now.Add(time.Hour))
	unbounded := n.create(t, "lead", "unbounded", "")
	near("the default", n.mint(t, "lead", unbounded, `{"ttl_sec":null}`).ExpiresAt, now.Add(900*time.Second))
	near("a long token of an unbounded VM", n.mint(t, "lead", unbounded, `{"ttl_sec":86400}`).ExpiresAt, now.Add(24*time.Hour))
	kept := func(what string, g tokenGrant) {
		t.Helper()
		tok, err := n.sql.ExecTokenByHash(context.Background(), domain.HashExecToken(g.Token))
		if err != nil || !tok.ExpiresAt.Equal(g.ExpiresAt) {
			t.Errorf("%s after the start = %+v, %v, want end %v", what, tok, err, g.ExpiresAt)
		}
		if !n.valid(t, id, g.Token) {
			t.Errorf("%s doesn't work after the start", what)
		}
	}
	if code, _ := n.send(t, "Bearer "+first.ExecToken.Token, "POST", "/v1/vms/"+id+"/exec"); code != 409 {
		t.Errorf("exec before the start = %d, want 409", code)
	}
	n.start(t, id)
	kept("the created token", *first.ExecToken)

	// Stopped after a run: for the next one.
	n.want(t, 204, "lead", "POST", "/v1/vms/"+id+"/stop", "")
	if n.valid(t, id, first.ExecToken.Token) {
		t.Error("the token outlived its run")
	}
	next := n.mint(t, "lead", id, `{}`)
	near("a token of the next run", next.ExpiresAt, now.Add(time.Hour))
	n.start(t, id)
	kept("a token of the next run", next)

	// While it runs: what is left of max_duration_sec, or nothing.
	setStart := func(at time.Time) {
		t.Helper()
		if err := n.sql.UpdateState(context.Background(), id, domain.VMStateRunning, at.UTC().Truncate(time.Millisecond)); err != nil {
			t.Fatal(err)
		}
	}
	setStart(now.Add(-50 * time.Minute))
	for _, body := range []string{`{}`, `{"ttl_sec":3600}`} {
		near("a token late in the run", n.mint(t, "lead", id, body).ExpiresAt, now.Add(10*time.Minute))
	}
	near("a shorter token", n.mint(t, "lead", id, `{"ttl_sec":60}`).ExpiresAt, now.Add(time.Minute))
	setStart(now.Add(-time.Hour))
	n.want(t, 409, "lead", "POST", "/v1/vms/"+id+"/exec-tokens", `{}`)
	n.want(t, 409, "lead", "POST", "/v1/vms/"+id+"/exec-tokens", `{"ttl_sec":60}`)
	for _, bad := range []string{`{"ttl_sec":0}`, `{"ttl_sec":-60}`} {
		n.want(t, 400, "lead", "POST", "/v1/vms/"+id+"/exec-tokens", bad)
	}
}

func TestLaunchOnlyCannotDelegateExec(t *testing.T) {
	t.Parallel()
	host := newTokenNode(t, nil)
	front := tokenPeer(t, host)
	const team = `,"tags":["team"]`

	// Refused before anything is created, and the key stays free.
	for as, fields := range map[string]string{
		"launcher": "", "mixed": `,"owner":"mixed","tags":["other"]`, "lead": `,"runs_as":"lead"`,
	} {
		body := `{"name":"no-` + as + `","idempotency_key":"k","exec_token":true` + fields + `}`
		host.want(t, 403, as, "POST", "/v1/keyed/vms", body)
	}
	if vms, err := host.svc.ListVMs(context.Background(), domain.VMFilter{}); err != nil || len(vms) != 0 {
		t.Fatalf("a refused create left %d VMs, %v", len(vms), err)
	}
	host.want(t, 201, "launcher", "POST", "/v1/keyed/vms", `{"name":"plain","idempotency_key":"k"}`)

	byLauncher := host.create(t, "launcher", "launcher-vm", "")
	byLead := host.create(t, "lead", "lead-vm", "")
	byMixed := host.create(t, "mixed", "mixed-vm", team)
	byTagger := host.create(t, "tagger", "tagger-vm", team)
	inVM := host.create(t, "tagger", "inside-vm", team+`,"runs_as":"tagger"`)
	unclaimed, err := host.svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "local-vm", Owner: "lead"})
	if err != nil {
		t.Fatal(err)
	}

	type rights struct {
		as, id       string
		mint, revoke bool
	}
	check := func(when string, all ...rights) {
		t.Helper()
		for _, r := range all {
			for where, n := range map[string]*tokenNode{"direct": host, "forwarded": front} {
				path := "/v1/vms/" + r.id + "/exec-tokens"
				for _, c := range []struct {
					method, path string
					ok           bool
					status       int
				}{{"POST", path, r.mint, 201}, {"DELETE", path + "/token-9", r.revoke, 204}, {"DELETE", path, r.revoke, 204}} {
					want := 403
					if c.ok {
						want = c.status
					}
					body := ""
					if c.method == "POST" {
						body = "{}"
					}
					if code, out := request(t, n.scopeNode, r.as, c.method, c.path, body); code != want {
						t.Errorf("%s, %s: %s %s as %s = %d %s, want %d", when, where, c.method, c.path, r.as, code, out, want)
					}
				}
			}
		}
	}
	check("as created",
		rights{"lead", byLead, true, true},
		rights{"launcher", byLauncher, false, true},
		rights{"mixed", byMixed, true, true},
		rights{"tagger", byTagger, true, true},
		rights{"mate", byTagger, false, false}, // the same rights, but not the creator
		rights{"root", byTagger, false, false},
		rights{"launcher", byLead, false, false},
		rights{"tagger", inVM, false, false}, // it runs in the VM
		rights{"lead", unclaimed.ID, false, false},
	)
	// The caller can't say who it is itself, neither here nor through a peer.
	for _, n := range []*tokenNode{host, front} {
		if code, out := request(t, n.scopeNode, "root", "DELETE", "/v1/vms/"+byTagger+"/exec-tokens", "",
			"X-Nexus-Exec-Token-Caller", `{"identity":"tagger","owner":"tagger","tags":["team"]}`); code != 403 {
			t.Errorf("a claimed identity = %d %s", code, out)
		}
	}
	// A name is not an ID.
	host.want(t, 404, "lead", "POST", "/v1/vms/lead-vm/exec-tokens", "{}")
	front.want(t, 404, "lead", "POST", "/v1/vms/lead-vm/exec-tokens", "{}")

	// A new owner ends the tokens. The creator keeps what its scope still covers.
	old := map[string]tokenGrant{byLead: host.mint(t, "lead", byLead, "{}"), byTagger: host.mint(t, "tagger", byTagger, "{}")}
	for id, creator := range map[string]string{byLead: "lead", byTagger: "tagger", byMixed: "mixed"} {
		host.want(t, 200, "root", "PUT", "/v1/vms/"+id+"/owner", `{"owner":"mate","expected_owner":"`+creator+`"}`)
	}
	for id, g := range old {
		host.start(t, id)
		if host.valid(t, id, g.Token) {
			t.Errorf("the token of VM %s survived the new owner", id)
		}
	}
	check("with a new owner",
		rights{"lead", byLead, false, false},
		rights{"tagger", byTagger, true, true},
		rights{"mixed", byMixed, false, true}, // vm:launch covers it, vm:exec doesn't
		rights{"mate", byTagger, false, false},
	)
	// Given back, the VM has no old token either.
	host.want(t, 204, "tagger", "POST", "/v1/vms/"+byTagger+"/stop", "")
	host.want(t, 200, "root", "PUT", "/v1/vms/"+byTagger+"/owner", `{"owner":"tagger","expected_owner":"mate"}`)
	host.start(t, byTagger)
	if host.valid(t, byTagger, old[byTagger].Token) {
		t.Error("a token came back with the owner")
	}

	// Without vm:exec the creator still ends what it delegated before.
	own := host.create(t, "lead", "lead-own", "")
	host.start(t, own)
	g := host.mint(t, "lead", own, "{}")
	for _, n := range []*tokenNode{host, front} {
		n.policy.Store(parsePolicy(t, leadLostExec))
	}
	check("without vm:exec", rights{"lead", own, false, true})
	if host.valid(t, own, g.Token) {
		t.Error("the token was not revoked")
	}
}

func TestExecTokenCrossAttemptAndPeerScope(t *testing.T) {
	t.Parallel()
	host := newTokenNode(t, nil)
	front := tokenPeer(t, host)
	id := host.create(t, "lead", "one", "")
	other := host.create(t, "lead", "two", "")
	host.start(t, id)
	host.start(t, other)
	good := host.mint(t, "lead", id, "{}").Token
	revoked := host.mint(t, "lead", id, "{}")
	host.want(t, 204, "lead", "DELETE", "/v1/vms/"+id+"/exec-tokens/"+revoked.ID, "")
	short := host.mint(t, "lead", id, `{"ttl_sec":1}`)
	time.Sleep(time.Until(short.ExpiresAt) + 10*time.Millisecond)

	vm := "/v1/vms/" + id
	for where, n := range map[string]*tokenNode{"direct": host, "forwarded": front} {
		t.Run(where, func(t *testing.T) {
			for _, path := range []string{vm + "/exec", vm + "/exec/stream"} {
				if code, out := n.send(t, "Bearer "+good, "POST", path); code != 200 || !strings.Contains(out, "ok") {
					t.Errorf("POST %s = %d %s", path, code, out)
				}
			}
			ws, code := n.dial(t, id, "Bearer "+good, "")
			if code != 101 {
				t.Fatalf("upgrade = %d", code)
			}
			sendRaw(t, ws, startMsg(t, &nexusv1.ExecStreamStart{Cmd: []string{"id"}}))
			if r := receive(t, ws); r.exit == nil || r.exit.GetExitCode() != 0 {
				t.Errorf("stream = %+v", r)
			}

			// The caller's certificate names an operator: it must not help.
			as := []string{testCertHeader, "root.agents.example.net"}
			refused := func(want int, authorization, method, path string) {
				t.Helper()
				for _, hdr := range [][]string{nil, as} {
					if code, out := n.send(t, authorization, method, path, hdr...); code != want || strings.Contains(out, "nxe_") {
						t.Errorf("%s %s with %q = %d %s, want %d", method, path, authorization, code, out, want)
					}
				}
			}
			for _, bad := range []string{
				"Bearer " + revoked.Token, "Bearer " + short.Token, "Bearer nxe_", "Bearer nxe_" + strings.Repeat("A", 43), "Bearer nxe_unknown",
				good, "Basic " + good, "Bearer x, Bearer " + good, "Bearer  " + good + " x",
			} {
				refused(401, bad, "POST", vm+"/exec")
				refused(401, bad, "POST", vm+"/exec/stream")
				refused(401, bad, "GET", vm+"/exec/stream")
				refused(401, bad, "GET", vm+"/console")
				refused(401, bad, "DELETE", vm)
				if _, code := n.dial(t, id, bad, ""); code != 401 {
					t.Errorf("upgrade with %q = %d, want 401", bad, code)
				}
			}
			for _, q := range []string{"?token=" + good, "?access_token=" + good, "?a=1&x=nxe%5F" + strings.TrimPrefix(good, "nxe_")} {
				if _, code := n.dial(t, id, "", q); code != 401 {
					t.Errorf("token in the URL = %d, want 401", code)
				}
				refused(401, "Bearer "+auth.KeyPrefix+"root", "GET", vm+"/exec/stream"+q)
			}

			for _, r := range [][2]string{
				{"POST", "/v1/vms/" + other + "/exec"}, {"POST", "/v1/vms/" + other + "/exec/stream"}, {"GET", "/v1/vms/" + other + "/exec/stream"},
				{"POST", "/v1/vms/one/exec"}, // a name
				{"GET", vm}, {"DELETE", vm}, {"PATCH", vm}, {"POST", vm + "/stop"}, {"POST", vm + "/heartbeat"}, {"GET", vm + "/console"},
				{"GET", vm + "/logs"}, {"POST", vm + "/exec-tokens"}, {"DELETE", vm + "/exec-tokens"}, {"DELETE", vm + "/exec-tokens/x"},
			} {
				refused(403, "Bearer "+good, r[0], r[1])
			}
			if _, code := n.dial(t, other, "Bearer "+good, ""); code != 403 {
				t.Errorf("upgrade for another VM = %d, want 403", code)
			}
		})
	}
	for _, r := range [][2]string{{"GET", "/v1/vms"}, {"POST", "/v1/vms"}, {"POST", "/mcp"}, {"GET", "/v1/drives"}, {"GET", "/v1/peers/x/v1/vms/" + id}} {
		if code, _ := host.send(t, "Bearer "+good, r[0], r[1]); code != 403 {
			t.Errorf("%s %s = %d, want 403", r[0], r[1], code)
		}
		// Only the VM's own host knows the token.
		if code, _ := front.send(t, "Bearer "+good, r[0], r[1]); code != 401 {
			t.Errorf("%s %s on another host = %d, want 401", r[0], r[1], code)
		}
	}
	// The path between hosts is of no use without a token, whoever asks.
	if code, _ := request(t, host.scopeNode, "root", "POST", "/v1/peer/exec-token"+vm+"/exec", `{"cmd":["id"]}`); code != 401 {
		t.Errorf("peer path without a token = %d, want 401", code)
	}

	// A host that doesn't know exec tokens must not run the command as its peer.
	var ran atomic.Bool
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/vms/") {
			ran.Store(true)
		}
		w.WriteHeader(200)
	}))
	defer old.Close()
	mixed := newTokenNode(t, peerHost{old.URL, old.Client().Transport})
	if code, _ := mixed.send(t, "Bearer "+good, "POST", vm+"/exec"); code != 401 || ran.Load() {
		t.Errorf("through an older host = %d, ran %v", code, ran.Load())
	}
	// A host without VMs refuses every token.
	none := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/health", nil)
	req.Header.Set("Authorization", "Bearer "+good)
	httpapi.ExecTokenGate(http.NotFoundHandler(), http.NotFoundHandler(), nil, nil).ServeHTTP(none, req)
	if none.Code != 401 {
		t.Errorf("a host without VMs = %d, want 401", none.Code)
	}
}

func TestExecRevokeAllAfterLostResponse(t *testing.T) {
	t.Parallel()
	host := newTokenNode(t, nil)
	front := tokenPeer(t, host)
	for where, n := range map[string]*tokenNode{"direct": host, "forwarded": front} {
		t.Run(where, func(t *testing.T) {
			id := host.create(t, "lead", where, `,"exec_token":true`) // its answer is lost
			host.start(t, id)
			path := "/v1/vms/" + id + "/exec-tokens"
			lost, a, b := n.mint(t, "lead", id, "{}"), n.mint(t, "lead", id, "{}"), n.mint(t, "lead", id, "{}")
			for range 2 {
				n.want(t, 204, "lead", "DELETE", path+"/"+a.ID, "")
				n.want(t, 204, "lead", "DELETE", path+"/unknown", "")
			}
			if n.valid(t, id, a.Token) || !n.valid(t, id, b.Token) {
				t.Error("revoking one token must end that one only")
			}
			for range 2 {
				n.want(t, 204, "lead", "DELETE", path, "")
				if n.valid(t, id, b.Token) || n.valid(t, id, lost.Token) {
					t.Error("a token survived revoking all")
				}
			}
			if again := n.mint(t, "lead", id, "{}"); !n.valid(t, id, again.Token) {
				t.Error("a token minted afterwards doesn't work")
			}

			// Mints and revokes at the same time: each token is either ended
			// by a later revoke or stays, and a last revoke ends them all.
			var wg sync.WaitGroup
			var mu sync.Mutex
			var tokens []string
			for i := range 12 {
				wg.Go(func() {
					if i%3 == 0 {
						if code, out := request(t, n.scopeNode, "lead", "DELETE", path, ""); code != 204 {
							t.Errorf("revoke = %d %s", code, out)
						}
						return
					}
					code, out := request(t, n.scopeNode, "lead", "POST", path, "{}")
					if code != 201 {
						t.Errorf("mint = %d %s", code, out)
						return
					}
					var g tokenGrant
					if err := json.Unmarshal([]byte(out), &g); err != nil {
						t.Error(err)
					}
					mu.Lock()
					defer mu.Unlock()
					tokens = append(tokens, g.Token)
				})
			}
			wg.Wait()
			n.want(t, 204, "lead", "DELETE", path, "")
			for _, tok := range tokens {
				if n.valid(t, id, tok) {
					t.Error("a token survived the last revoke")
				}
			}
		})
	}
}

func TestExecTokenExpiryAndRevocationCloseStreams(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	type event struct {
		name string
		ttl  string
		end  func(t *testing.T, host, front *tokenNode, id string, g tokenGrant)
	}
	path := func(id string) string { return "/v1/vms/" + id + "/exec-tokens" }
	events := []event{
		{name: "stop", end: func(t *testing.T, host, _ *tokenNode, id string, _ tokenGrant) {
			host.want(t, 204, "lead", "POST", "/v1/vms/"+id+"/stop", "")
			host.start(t, id)
		}},
		{name: "delete", end: func(t *testing.T, host, _ *tokenNode, id string, _ tokenGrant) {
			host.want(t, 204, "lead", "DELETE", "/v1/vms/"+id, "")
		}},
		{name: "crash and automatic restart", end: func(t *testing.T, host, _ *tokenNode, id string, _ tokenGrant) {
			before, err := host.store.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			host.rt.Stop(ctx, id) //nolint:errcheck
			host.rt.exits(domain.ExitEvent{ContainerID: id, ExitCode: 1})
			for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				vm, err := host.store.Get(ctx, id)
				if err == nil && vm.State == domain.VMStateRunning && !vm.StartedAt.Equal(*before.StartedAt) {
					return
				}
				if time.Now().After(deadline) {
					t.Fatalf("the VM was not restarted: %+v, %v", vm, err)
				}
			}
		}},
		{name: "new owner", end: func(t *testing.T, host, _ *tokenNode, id string, _ tokenGrant) {
			host.want(t, 204, "lead", "POST", "/v1/vms/"+id+"/stop", "")
			host.want(t, 200, "root", "PUT", "/v1/vms/"+id+"/owner", `{"owner":"mate","expected_owner":"lead"}`)
			host.want(t, 200, "root", "PUT", "/v1/vms/"+id+"/owner", `{"owner":"lead","expected_owner":"mate"}`)
			host.start(t, id)
		}},
		{name: "expiry", ttl: `{"ttl_sec":4}`, end: func(*testing.T, *tokenNode, *tokenNode, string, tokenGrant) {}},
		{name: "revoke", end: func(t *testing.T, _, front *tokenNode, id string, g tokenGrant) {
			front.want(t, 204, "lead", "DELETE", path(id)+"/"+g.ID, "")
		}},
		{name: "revoke all", end: func(t *testing.T, host, _ *tokenNode, id string, _ tokenGrant) {
			host.want(t, 204, "lead", "DELETE", path(id), "")
		}},
	}
	for _, e := range events {
		t.Run(e.name, func(t *testing.T) {
			t.Parallel()
			host := newTokenNode(t, nil)
			front := tokenPeer(t, host)
			mctx, stop := context.WithCancel(ctx)
			t.Cleanup(stop)
			host.svc.StartCrashMonitor(mctx)
			<-host.rt.ready
			id := host.create(t, "lead", "tool", `,"restart_policy":"always","restart_strategy":"immediate"`)
			host.start(t, id)
			if e.ttl == "" {
				e.ttl = "{}"
			}
			g := host.mint(t, "lead", id, e.ttl)

			// One stream of each kind, here and through the peer, one of them
			// still without its start message.
			var wg sync.WaitGroup
			for _, n := range []*tokenNode{host, front} {
				for _, started := range []bool{true, false} {
					ws, code := n.dial(t, id, "Bearer "+g.Token, "")
					if code != 101 {
						t.Fatalf("upgrade = %d", code)
					}
					if started {
						sendRaw(t, ws, startMsg(t, &nexusv1.ExecStreamStart{Cmd: []string{"wait"}}))
						if _, _, err := ws.ReadMessage(); err != nil { // its first output
							t.Fatal(err)
						}
					}
					wg.Go(func() {
						if r := receive(t, ws); r.err == nil || r.err.GetCode() != "failed_precondition" {
							t.Errorf("stream, started %v, ended with %+v", started, r)
						}
					})
				}
				for _, route := range []string{"/exec", "/exec/stream"} {
					wg.Go(func() {
						code, out := request(t, n.scopeNode, "", "POST", "/v1/vms/"+id+route, `{"cmd":["wait"]}`, "Authorization", "Bearer "+g.Token)
						if ended := strings.Contains(out, "exec token"); !ended {
							t.Errorf("POST %s ended with %d %s", route, code, out)
						}
					})
				}
			}
			for deadline := time.Now().Add(15 * time.Second); host.rt.waits.Load() < 6; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("%d commands started, want 6", host.rt.waits.Load())
				}
			}
			e.end(t, host, front, id, g)
			done := make(chan struct{})
			go func() { wg.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(20 * time.Second):
				t.Fatal("a stream outlived the token")
			}
			for _, n := range []*tokenNode{host, front} {
				if _, code := n.dial(t, id, "Bearer "+g.Token, ""); code != 401 {
					t.Errorf("the ended token = %d, want 401", code)
				}
			}
		})
	}

	t.Run("caller that does not read", func(t *testing.T) {
		t.Parallel()
		host := newTokenNode(t, nil)
		id := host.create(t, "lead", "tool", "")
		host.start(t, id)
		g := host.mint(t, "lead", id, "{}")
		req, err := http.NewRequest("POST", host.srv.URL+"/v1/vms/"+id+"/exec/stream", strings.NewReader(`{"cmd":["flood"]}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+g.Token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := host.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		time.Sleep(500 * time.Millisecond) // the connection fills up
		host.want(t, 204, "lead", "DELETE", path(id), "")
		for deadline := time.Now().Add(20 * time.Second); host.rt.waits.Load() == 0; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the command outlived the token")
			}
		}
	})

	t.Run("daemon restart", func(t *testing.T) {
		t.Parallel()
		host := newTokenNode(t, nil)
		id, lost := host.create(t, "lead", "kept", ""), host.create(t, "lead", "lost", "")
		host.start(t, id)
		host.start(t, lost)
		g, r, l := host.mint(t, "lead", id, "{}"), host.mint(t, "lead", id, "{}"), host.mint(t, "lead", lost, "{}")
		host.want(t, 204, "lead", "DELETE", path(id)+"/"+r.ID, "")
		host.rt.Stop(ctx, lost) //nolint:errcheck // exits while no daemon is there
		again := newTokenNodeOn(t, host.sql, host.rt, nil)
		again.svc.RestoreVMs(ctx)
		if !again.valid(t, id, g.Token) {
			t.Error("the token didn't survive a restart of the daemon alone")
		}
		if again.valid(t, id, r.Token) {
			t.Error("a revoked token came back")
		}
		if again.valid(t, lost, l.Token) {
			t.Error("a token survived its run")
		}
	})
}
