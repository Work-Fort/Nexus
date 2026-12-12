// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
)

type stubForwarder struct {
	selfID    string
	transport http.RoundTripper
	resolveFn func(ctx context.Context, vmRef string) (string, error)
	calls     []string
}

func (f *stubForwarder) ResolveVMPeerURL(ctx context.Context, vmRef string) (string, error) {
	f.calls = append(f.calls, vmRef)
	if f.resolveFn != nil {
		return f.resolveFn(ctx, vmRef)
	}
	return "", nil
}

func (f *stubForwarder) SelfID() string { return f.selfID }
func (f *stubForwarder) PeerTransport() http.RoundTripper {
	return f.transport
}

func TestVMPeerForwardMiddleware(t *testing.T) {
	t.Parallel()

	localStore := newMockStore()
	localRT := newMockRuntime()
	localSvc := app.NewVMService(localStore, localRT, &cni.NoopNetwork{})
	localHealth := app.NewHealthService()
	defer localHealth.Stop()

	if _, err := localSvc.CreateVM(context.Background(), domain.CreateVMParams{Name: "local-vm"}); err != nil {
		t.Fatalf("create local vm: %v", err)
	}

	var gotForwardedBy string
	var remoteAuthHeader string
	remoteMux := http.NewServeMux()
	remoteMux.HandleFunc("GET /v1/vms/remote-vm", func(w http.ResponseWriter, r *http.Request) {
		gotForwardedBy = r.Header.Get(httpapi.HeaderForwardedBy)
		remoteAuthHeader = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "remote-vm", "node_id": "node-b"})
	})
	remoteMux.HandleFunc("POST /v1/vms/remote-vm/exec", func(w http.ResponseWriter, r *http.Request) {
		gotForwardedBy = r.Header.Get(httpapi.HeaderForwardedBy)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"exit_code": 0, "stdout": "from-remote\n"})
	})
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	remoteMux.HandleFunc("GET /v1/vms/remote-vm/console", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cols") != "120" {
			http.Error(w, "missing cols", http.StatusBadRequest)
			return
		}
		gotForwardedBy = r.Header.Get(httpapi.HeaderForwardedBy)
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		mt, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.WriteMessage(mt, append([]byte("echo:"), msg...))
	})
	remoteSrv := httptest.NewServer(remoteMux)
	defer remoteSrv.Close()

	fwd := &stubForwarder{
		selfID: "node-a",
		resolveFn: func(_ context.Context, vmRef string) (string, error) {
			switch vmRef {
			case "remote-vm":
				return remoteSrv.URL, nil
			case "down-vm":
				return "", errors.New("peer dial failed")
			default:
				return "", nil
			}
		},
	}

	mux := http.NewServeMux()
	httpapi.RegisterVMRoutesWithForwarder(mux, localSvc, localHealth, fwd)
	frontSrv := httptest.NewServer(mux)
	defer frontSrv.Close()

	// 1. Local VM serves directly without consulting forwarder.
	resp, err := http.Get(frontSrv.URL + "/v1/vms/local-vm")
	if err != nil {
		t.Fatalf("GET local-vm: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET local-vm status = %d, want 200", resp.StatusCode)
	}
	if len(fwd.calls) != 0 {
		t.Fatalf("local-vm unexpectedly invoked forwarder: %v", fwd.calls)
	}

	// 2. Remote VM GET proxies cleanly with forwarding headers.
	req, _ := http.NewRequest(http.MethodGet, frontSrv.URL+"/v1/vms/remote-vm", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET remote-vm: %v", err)
	}
	var gotBody map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&gotBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || gotBody["node_id"] != "node-b" {
		t.Fatalf("GET remote-vm = (%d, %+v)", resp.StatusCode, gotBody)
	}
	if gotForwardedBy != "node-a" || remoteAuthHeader != "Bearer test-token" {
		t.Fatalf("remote saw ForwardedBy=%q Auth=%q", gotForwardedBy, remoteAuthHeader)
	}
	if resp.Header.Get(httpapi.HeaderForwardedTo) != remoteSrv.URL {
		t.Fatalf("X-Nexus-Forwarded-To = %q, want %q", resp.Header.Get(httpapi.HeaderForwardedTo), remoteSrv.URL)
	}

	// 3. Remote VM POST sub-route proxies cleanly.
	resp, err = http.Post(frontSrv.URL+"/v1/vms/remote-vm/exec", "application/json", strings.NewReader(`{"cmd":["id"]}`))
	if err != nil {
		t.Fatalf("POST remote-vm/exec: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST remote-vm/exec status = %d, want 200", resp.StatusCode)
	}

	// 4. WebSocket console upgrade proxies across peers cleanly.
	wsURL := "ws" + strings.TrimPrefix(frontSrv.URL, "http") + "/v1/vms/remote-vm/console?cols=120&rows=40"
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("WS dial remote-vm/console: %v", err)
	}
	if err := wsConn.WriteMessage(websocket.BinaryMessage, []byte("uname")); err != nil {
		_ = wsConn.Close()
		t.Fatalf("WS write: %v", err)
	}
	_, echo, err := wsConn.ReadMessage()
	_ = wsConn.Close()
	if err != nil || string(echo) != "echo:uname" {
		t.Fatalf("WS read = (%q, %v), want echo:uname", string(echo), err)
	}

	// 5. Loop guard: requests carrying HeaderForwardedBy never forward again.
	fwd.calls = nil
	loopReq, _ := http.NewRequest(http.MethodGet, frontSrv.URL+"/v1/vms/remote-vm", nil)
	loopReq.Header.Set(httpapi.HeaderForwardedBy, "node-b")
	resp, err = http.DefaultClient.Do(loopReq)
	if err != nil {
		t.Fatalf("loop guarded request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("loop guarded status = %d, want 404", resp.StatusCode)
	}
	if len(fwd.calls) != 0 {
		t.Fatalf("loop guarded request invoked forwarder: %v", fwd.calls)
	}

	// 6. Unreachable owning peer returns 502 Bad Gateway.
	resp, err = http.Get(frontSrv.URL + "/v1/vms/down-vm")
	if err != nil {
		t.Fatalf("GET down-vm: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("down-vm status = %d, want 502", resp.StatusCode)
	}

	// 7. POST /v1/vms/import is never treated as VM ref "import".
	fwd.calls = nil
	resp, err = http.Post(frontSrv.URL+"/v1/vms/import", "application/zstd", strings.NewReader(""))
	if err != nil {
		t.Fatalf("POST import: %v", err)
	}
	_ = resp.Body.Close()
	if len(fwd.calls) != 0 {
		t.Fatalf("POST /v1/vms/import invoked forwarder: %v", fwd.calls)
	}
}
