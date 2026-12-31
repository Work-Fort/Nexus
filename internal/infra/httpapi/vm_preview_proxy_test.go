// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

const previewPolicy = `{
	"nexus": [
		{"principals": ["viewer"], "capabilities": ["vm:preview"], "vm_scope": {"tags": ["agent"]}},
		{"principals": ["allviewer"], "capabilities": ["vm:preview"]},
		{"principals": ["scraper"], "capabilities": ["vm:metrics"]},
		{"principals": ["launcher"], "capabilities": ["vm:launch", "vm:exec", "vm:delete", "vm:read"]},
		{"principals": ["operator"], "capabilities": ["node:admin"]},
		{"principals": ["pylon"], "capabilities": ["vm:preview"]},
		{"principals": ["oidc:super"], "capabilities": ["*"]},
		{"principals": ["oidc:admin"], "capabilities": ["node:admin"]},
		{"principals": ["oidc:person"], "capabilities": ["vm:preview"]}
	]
}`

// upstream is the server inside a VM. It records the last request it got.
type upstream struct {
	*httptest.Server
	reqs chan *http.Request
	// wsClosed gets a value whenever a WebSocket's connection ended.
	wsClosed chan struct{}
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{reqs: make(chan *http.Request, 32), wsClosed: make(chan struct{}, 4)}
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		u.reqs <- r
		switch {
		case websocket.IsWebSocketUpgrade(r):
			ws, err := up.Upgrade(w, r, http.Header{"Set-Cookie": {"a=b"}})
			if err != nil {
				return
			}
			defer ws.Close()
			for {
				mt, msg, err := ws.ReadMessage()
				if err != nil {
					u.wsClosed <- struct{}{}
					return
				}
				_ = ws.WriteMessage(mt, append([]byte("echo:"), msg...))
			}
		case r.URL.Path == "/redirect":
			http.Redirect(w, r, "http://203.0.113.1/elsewhere", http.StatusFound)
		case r.URL.Path == "/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: one\n\n")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		default:
			w.Header().Set("Set-Cookie", "a=b; Path=/")
			w.Header().Set("Service-Worker-Allowed", "/")
			w.Header().Set("X-App", "yes")
			w.Header().Add("Content-Security-Policy", "default-src * 'unsafe-inline' 'unsafe-eval'")
			w.Header().Add("Content-Security-Policy", "script-src *")
			w.Header().Set("Content-Security-Policy-Report-Only", "default-src *; report-uri /csp")
			w.WriteHeader(http.StatusTeapot)
			_, _ = io.WriteString(w, r.Method+":"+string(body))
		}
	}))
	t.Cleanup(u.Close)
	return u
}

func (u *upstream) port(t *testing.T) int {
	t.Helper()
	_, p, err := net.SplitHostPort(u.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return n
}

// addPreviewVM adds a running VM whose address is this host's, where u listens.
func addPreviewVM(t *testing.T, n *scopeNode, u *upstream, name string, tags ...string) *domain.VM {
	t.Helper()
	ctx := context.Background()
	port := u.port(t)
	vm, err := n.svc.CreateVM(ctx, domain.CreateVMParams{Name: name, Owner: "someone", Tags: tags, RootSize: 1 << 30,
		Endpoints: []domain.VMEndpoint{
			{Name: "app", Port: port, Protocol: "http", Roles: []string{"ui", "preview"}},
			{Name: "metrics", Port: port, Protocol: "http", Roles: []string{"metrics"}},
			{Name: "plain", Port: port, Protocol: "http"},
		}})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if err := n.store.UpdateNetwork(ctx, vm.ID, "127.0.0.1", "127.0.0.1", ""); err != nil {
		t.Fatal(err)
	}
	return vm
}

// previewNodes returns the node callers talk to and the node that runs the
// VMs: the same one, or, when remote, a front that forwards to it as a peer.
func previewNodes(t *testing.T, remote bool) (front, owner *scopeNode) {
	t.Helper()
	if !remote {
		n := newScopeNode(t, previewPolicy, nil)
		return n, n
	}
	owner = newScopeNode(t, "", nil)
	front = newScopeNode(t, previewPolicy, &stubForwarder{selfID: "node-a", transport: owner.srv.Client().Transport,
		resolveFn: func(context.Context, string) (string, error) { return owner.srv.URL, nil }})
	return front, owner
}

func eachPlace(t *testing.T, f func(t *testing.T, front, owner *scopeNode)) {
	for _, remote := range []bool{false, true} {
		name := "local"
		if remote {
			name = "forwarded"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			front, owner := previewNodes(t, remote)
			f(t, front, owner)
		})
	}
}

func TestPreviewRejectsForeignEndpointAndStripsFortCredentials(t *testing.T) {
	t.Parallel()
	eachPlace(t, func(t *testing.T, front, owner *scopeNode) {
		u := newUpstream(t)
		addPreviewVM(t, owner, u, "mine", "agent")
		addPreviewVM(t, owner, u, "foreign", "web")
		const base = "/v1/vms/mine/endpoints/app/proxy"
		upstreamHost := u.Listener.Addr().String()

		// Every method, path and query arrives as sent, without credentials.
		for _, c := range []struct{ method, path, uri string }{
			{"GET", "", "/"},
			{"GET", "/", "/"},
			{"GET", "/src/a%2Fb%20c.ts?import&t=1;x=%zz", "/src/a%2Fb%20c.ts?import&t=1;x=%zz"},
			{"GET", "/logs", "/logs"},
			{"GET", "/endpoints/metrics/metrics", "/endpoints/metrics/metrics"},
			{"HEAD", "/h", "/h"},
			{"POST", "/x/exec?q=1", "/x/exec?q=1"},
			{"PUT", "/owner", "/owner"},
			{"PATCH", "/p", "/p"},
			{"DELETE", "/d", "/d"},
			{"OPTIONS", "/o", "/o"},
		} {
			body := ""
			if c.method == "POST" || c.method == "PUT" || c.method == "PATCH" {
				body = "payload"
			}
			req, err := http.NewRequest(c.method, front.srv.URL+base+c.path, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "evil.example"
			for k, v := range map[string]string{
				"Authorization": "Bearer " + auth.KeyPrefix + "viewer", "Proxy-Authorization": "Basic x", "Cookie": "session=1",
				"X-Forwarded-User": "u", "X-Forwarded-Email": "e", "X-Forwarded-Groups": "g", "X-Forwarded-Host": "h",
				"X-Nexus-Admin-Tier": "super", "X-Nexus-Anything": "1", "Origin": "https://fort.example", "X-Custom": "kept",
			} {
				req.Header.Set(k, v)
			}
			resp, err := front.srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			out, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			want := c.method + ":" + body
			if c.method == "HEAD" {
				want = ""
			}
			if resp.StatusCode != http.StatusTeapot || string(out) != want || resp.Header.Get("X-App") != "yes" {
				t.Fatalf("%s %s = %d %q %v", c.method, c.path, resp.StatusCode, out, resp.Header)
			}
			if resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("Service-Worker-Allowed") != "" {
				t.Errorf("%s %s: origin-wide response headers passed on: %v", c.method, c.path, resp.Header)
			}
			got := <-u.reqs
			if got.RequestURI != c.uri || got.Method != c.method || got.Host != upstreamHost || got.Header.Get("X-Custom") != "kept" {
				t.Errorf("%s %s reached the VM as %s %s on %s (%v)", c.method, c.path, got.Method, got.RequestURI, got.Host, got.Header)
			}
			for name := range got.Header {
				l := strings.ToLower(name)
				if slices.Contains([]string{"authorization", "proxy-authorization", "cookie", "origin"}, l) ||
					strings.HasPrefix(l, "x-forwarded-") || strings.HasPrefix(l, "x-nexus-") {
					t.Errorf("%s %s: header %s reached the VM", c.method, c.path, name)
				}
			}
		}

		// A redirect is the caller's to follow.
		client := *front.srv.Client()
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		req, _ := http.NewRequest(http.MethodGet, front.srv.URL+base+"/redirect", nil)
		req.Header.Set("Authorization", "Bearer "+auth.KeyPrefix+"viewer")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "http://203.0.113.1/elsewhere" {
			t.Errorf("redirect = %d %q", resp.StatusCode, resp.Header.Get("Location"))
		}
		<-u.reqs

		for _, c := range []struct {
			as, method, path string
			want             int
		}{
			{"viewer", "GET", "/v1/vms/mine/endpoints/metrics/proxy/", 404},
			{"viewer", "GET", "/v1/vms/mine/endpoints/plain/proxy/", 404},
			{"viewer", "GET", "/v1/vms/mine/endpoints/nope/proxy/", 404},
			{"allviewer", "GET", "/v1/vms/nope/endpoints/app/proxy/", 0},
			{"viewer", "GET", "/v1/vms/foreign/endpoints/app/proxy/", 403},
			{"viewer", "POST", "/v1/vms/foreign/endpoints/app/proxy/x", 403},
			{"viewer", "GET", "/v1/vms/foreign/endpoints/app/proxy/%2e%2e/%2e%2e/%2e%2e/%2e%2e/mine", 403},
			{"scraper", "GET", "/v1/vms/mine/endpoints/app/proxy/", 403},
			{"launcher", "GET", "/v1/vms/mine/endpoints/app/proxy/logs", 403},
			{"launcher", "POST", "/v1/vms/mine/endpoints/app/proxy/x/exec", 403},
			{"viewer", "POST", "/v1/vms/mine/stop", 403},
			{"viewer", "GET", "/v1/vms/mine/endpoints/metrics/metrics", 403},
		} {
			code, body := request(t, front, c.as, c.method, c.path, "")
			// A VM no node has: the owner's 404, or, forwarded, the lookup's.
			if c.want == 0 {
				if code != http.StatusNotFound {
					t.Errorf("unknown VM: %d %s", code, body)
				}
				continue
			}
			if code != c.want {
				t.Errorf("%s %s %s = %d %s, want %d", c.as, c.method, c.path, code, body, c.want)
			}
		}
		if len(u.reqs) != 0 {
			t.Fatalf("%d refused requests reached the VM", len(u.reqs))
		}
		for _, as := range []string{"allviewer", "operator"} {
			if code, body := request(t, front, as, "GET", "/v1/vms/foreign/endpoints/app/proxy/", ""); code != http.StatusTeapot {
				t.Errorf("%s = %d %s", as, code, body)
			}
		}

		if err := owner.svc.StopVM(context.Background(), "mine"); err != nil {
			t.Fatal(err)
		}
		if code, body := request(t, front, "viewer", "GET", base+"/", ""); code != http.StatusServiceUnavailable {
			t.Errorf("stopped VM = %d %s, want 503", code, body)
		}
	})
}

func dialPreview(t *testing.T, n *scopeNode, as, vm string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	u, _ := url.Parse(n.srv.URL)
	d := websocket.Dialer{HandshakeTimeout: 10 * time.Second, Subprotocols: []string{"vite-hmr"}}
	return d.Dial("ws://"+u.Host+"/v1/vms/"+vm+"/endpoints/app/proxy/hmr?token=1",
		http.Header{"Authorization": {"Bearer " + auth.KeyPrefix + as}, "Origin": {"https://fort.example"}, "Cookie": {"s=1"}})
}

func TestPreviewWebSocket(t *testing.T) {
	t.Parallel()
	eachPlace(t, func(t *testing.T, front, owner *scopeNode) {
		u := newUpstream(t)
		addPreviewVM(t, owner, u, "mine", "agent")
		addPreviewVM(t, owner, u, "gone", "agent")
		addPreviewVM(t, owner, u, "foreign", "web")

		if _, resp, err := dialPreview(t, front, "viewer", "foreign"); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("foreign VM: %v %v, want 403", resp, err)
		}
		open := func(vm string) *websocket.Conn {
			t.Helper()
			ws, resp, err := dialPreview(t, front, "viewer", vm)
			if err != nil {
				t.Fatalf("dial %s: %v (%v)", vm, err, resp)
			}
			t.Cleanup(func() { ws.Close() })
			if resp.Header.Get("Set-Cookie") != "" {
				t.Error("the VM's cookie was passed on")
			}
			got := <-u.reqs
			if got.RequestURI != "/hmr?token=1" || got.Header.Get("Sec-WebSocket-Protocol") != "vite-hmr" ||
				got.Header.Get("Authorization") != "" || got.Header.Get("Cookie") != "" || got.Header.Get("Origin") != "" {
				t.Errorf("handshake reached the VM as %s %v", got.RequestURI, got.Header)
			}
			for _, msg := range []string{"one", "two"} {
				if err := ws.WriteMessage(websocket.TextMessage, []byte(msg)); err != nil {
					t.Fatal(err)
				}
				if _, out, err := ws.ReadMessage(); err != nil || string(out) != "echo:"+msg {
					t.Fatalf("echo = %q %v", out, err)
				}
			}
			return ws
		}
		ended := func(ws *websocket.Conn, why string) {
			t.Helper()
			_ = ws.SetReadDeadline(time.Now().Add(10 * time.Second))
			_, _, err := ws.ReadMessage()
			if ne, ok := err.(net.Error); err == nil || (ok && ne.Timeout()) {
				t.Errorf("%s: the WebSocket is still open (%v)", why, err)
			}
			wsClosed(t, u, why)
		}

		// The caller leaves.
		open("mine").UnderlyingConn().Close()
		wsClosed(t, u, "caller left")

		// The VM stops, or is deleted while it runs.
		ws := open("mine")
		if err := owner.svc.StopVM(context.Background(), "mine"); err != nil {
			t.Fatal(err)
		}
		ended(ws, "stopped")
		ws = open("gone")
		if err := owner.svc.DeleteVM(context.Background(), "gone"); err != nil {
			t.Fatal(err)
		}
		ended(ws, "deleted")
	})
}

func wsClosed(t *testing.T, u *upstream, why string) {
	t.Helper()
	select {
	case <-u.wsClosed:
	case <-time.After(10 * time.Second):
		t.Errorf("%s: the VM's side is still open", why)
	}
}

// A streamed response arrives as it is written and ends when the VM stops.
func TestPreviewStreamEndsWithVM(t *testing.T) {
	t.Parallel()
	eachPlace(t, func(t *testing.T, front, owner *scopeNode) {
		u := newUpstream(t)
		addPreviewVM(t, owner, u, "mine", "agent")
		// The server's own timeouts must not end it.
		resp, stop := openStream(t, front.srv.URL+"/v1/vms/mine/endpoints/app/proxy/stream",
			http.Header{"Authorization": {"Bearer " + auth.KeyPrefix + "viewer"}})
		defer stop()
		buf := make([]byte, len("data: one\n\n"))
		if _, err := io.ReadFull(resp.Body, buf); err != nil || string(buf) != "data: one\n\n" {
			t.Fatalf("first event %q: %v", buf, err)
		}
		if err := owner.svc.StopVM(context.Background(), "mine"); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { _, _ = io.Copy(io.Discard, resp.Body); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("the stream is still open after the VM stopped")
		}
	})
}

// A person's browser never runs a preview on the Nexus origin: OIDC callers are
// refused whatever they are granted, and what a service gets is sandboxed. The
// Sec-Fetch-* headers a gateway forwards from its browsers change nothing.
func TestNexusPreviewProxyRejectsDirectBrowserAndHumanCallers(t *testing.T) {
	t.Parallel()
	eachPlace(t, func(t *testing.T, front, owner *scopeNode) {
		u := newUpstream(t)
		addPreviewVM(t, owner, u, "mine", "agent")
		const path = "/v1/vms/mine/endpoints/app/proxy/"

		wsURL := "ws" + strings.TrimPrefix(front.srv.URL, "http") + path + "hmr"
		dialer := websocket.Dialer{HandshakeTimeout: 10 * time.Second}

		for _, person := range []string{"oidc:super", "oidc:admin", "oidc:person"} {
			for name, fetch := range map[string][]string{
				"plain":      nil,
				"navigation": {"Sec-Fetch-Dest", "document", "Sec-Fetch-Mode", "navigate"},
			} {
				for _, method := range []string{http.MethodGet, http.MethodPost} {
					code, body := request(t, front, person, method, path, "", fetch...)
					if code != http.StatusForbidden || !strings.Contains(body, domain.ErrPreviewServicesOnly.Error()) {
						t.Errorf("%s %s %s = %d %s, want 403", person, name, method, code, body)
					}
				}
				hdr := http.Header{"Authorization": {"Bearer " + auth.KeyPrefix + person}}
				for i := 0; i < len(fetch); i += 2 {
					hdr.Set(fetch[i], fetch[i+1])
				}
				ws, resp, err := dialer.Dial(wsURL, hdr)
				if err == nil {
					ws.Close()
				}
				if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
					t.Errorf("%s %s WebSocket: %v %v, want 403", person, name, resp, err)
				}
			}
		}
		if len(u.reqs) != 0 {
			t.Fatalf("%d refused requests reached the VM", len(u.reqs))
		}

		// A service with a client certificate, passing on its browser's headers.
		service := http.Header{testCertHeader: {"pylon.agents.example.net"},
			"Sec-Fetch-Dest": {"iframe"}, "Sec-Fetch-Mode": {"navigate"}, "Sec-Fetch-Site": {"cross-site"}}
		req, err := http.NewRequest(http.MethodGet, front.srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header = service.Clone()
		resp, err := front.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusTeapot || string(body) != "GET:" {
			t.Fatalf("service = %d %s", resp.StatusCode, body)
		}
		if csp := resp.Header.Values("Content-Security-Policy"); !slices.Equal(csp, []string{"sandbox"}) {
			t.Errorf("Content-Security-Policy = %q, want only sandbox", csp)
		}
		if ro := resp.Header.Values("Content-Security-Policy-Report-Only"); len(ro) != 0 {
			t.Errorf("Content-Security-Policy-Report-Only passed on: %q", ro)
		}
		if got := <-u.reqs; got.Header.Get("Sec-Fetch-Dest") != "iframe" {
			t.Errorf("Sec-Fetch-Dest reached the VM as %q", got.Header.Get("Sec-Fetch-Dest"))
		}

		ws, resp, err := dialer.Dial(wsURL, service)
		if err != nil {
			t.Fatalf("service WebSocket: %v (%v)", err, resp)
		}
		defer ws.Close()
		if err := ws.WriteMessage(websocket.TextMessage, []byte("hi")); err != nil {
			t.Fatal(err)
		}
		if _, out, err := ws.ReadMessage(); err != nil || string(out) != "echo:hi" {
			t.Errorf("echo = %q %v", out, err)
		}
	})
}
