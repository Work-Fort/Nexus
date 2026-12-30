// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
)

type stubForwarder struct {
	selfID string
	// transport reaches the peer. Parallel tests must set it: every
	// httptest.Server.Close closes the idle connections of http.DefaultTransport.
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
		selfID:    "node-a",
		transport: remoteSrv.Client().Transport,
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
	resp, err := frontSrv.Client().Get(frontSrv.URL + "/v1/vms/local-vm")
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
	resp, err = frontSrv.Client().Do(req)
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
	resp, err = frontSrv.Client().Post(frontSrv.URL+"/v1/vms/remote-vm/exec", "application/json", strings.NewReader(`{"cmd":["id"]}`))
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
	resp, err = frontSrv.Client().Do(loopReq)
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
	resp, err = frontSrv.Client().Get(frontSrv.URL + "/v1/vms/down-vm")
	if err != nil {
		t.Fatalf("GET down-vm: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("down-vm status = %d, want 502", resp.StatusCode)
	}

	// 7. POST /v1/vms/import is never treated as VM ref "import".
	fwd.calls = nil
	resp, err = frontSrv.Client().Post(frontSrv.URL+"/v1/vms/import", "application/zstd", strings.NewReader(""))
	if err != nil {
		t.Fatalf("POST import: %v", err)
	}
	_ = resp.Body.Close()
	if len(fwd.calls) != 0 {
		t.Fatalf("POST /v1/vms/import invoked forwarder: %v", fwd.calls)
	}
}

type stubListerForwarder struct {
	stubForwarder
	peers      []string
	mu         sync.Mutex
	fetchCalls []string
	fetchFn    func(ctx context.Context, peer, rawQuery string) ([]byte, int, error)
}

func (f *stubListerForwarder) Peers() []string {
	return append([]string(nil), f.peers...)
}

func (f *stubListerForwarder) FetchPeerVMs(ctx context.Context, peer, rawQuery string) ([]byte, int, error) {
	f.mu.Lock()
	f.fetchCalls = append(f.fetchCalls, peer+"?"+rawQuery)
	f.mu.Unlock()
	if f.fetchFn != nil {
		return f.fetchFn(ctx, peer, rawQuery)
	}
	return nil, http.StatusNotFound, nil
}

func (f *stubListerForwarder) resetFetchCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	prev := append([]string(nil), f.fetchCalls...)
	f.fetchCalls = nil
	return prev
}

func TestVMListAggregateMiddleware(t *testing.T) {
	t.Parallel()

	localStore := newMockStore()
	localRT := newMockRuntime()
	localSvc := app.NewVMService(localStore, localRT, &cni.NoopNetwork{}, app.WithConfig(app.VMServiceConfig{
		NodeID:       "node-a",
		DefaultImage: "alpine:latest",
	}))
	localHealth := app.NewHealthService()
	defer localHealth.Stop()

	localVM, err := localSvc.CreateVM(context.Background(), domain.CreateVMParams{Name: "alpha-local", Tags: []string{"prod"}})
	if err != nil {
		t.Fatalf("create local vm: %v", err)
	}
	localStore.mu.Lock()
	localStore.vms[localVM.ID].CreatedAt = time.Date(2026, 12, 13, 0, 10, 0, 0, time.UTC)
	localStore.mu.Unlock()

	fwd := &stubListerForwarder{
		stubForwarder: stubForwarder{selfID: "node-a"},
		peers:         []string{"node-a", "node-b", "node-c"},
		fetchFn: func(_ context.Context, peer, rawQuery string) ([]byte, int, error) {
			switch peer {
			case "node-b":
				items := []map[string]any{
					{
						"id":               "vm-remote-new",
						"name":             "beta-remote",
						"tags":             []string{"prod"},
						"state":            "running",
						"image":            "alpine:latest",
						"runtime":          "kata",
						"restart_policy":   "none",
						"restart_strategy": "none",
						"init":             false,
						"created_at":       "2026-12-13T00:15:00Z",
					},
					{
						"id":               localVM.ID,
						"node_id":          "node-a",
						"name":             "stale-duplicate",
						"tags":             []string{"prod"},
						"state":            "stopped",
						"image":            "alpine:latest",
						"runtime":          "kata",
						"restart_policy":   "none",
						"restart_strategy": "none",
						"init":             false,
						"created_at":       "2026-12-13T00:05:00Z",
					},
				}
				b, _ := json.Marshal(items)
				return b, http.StatusOK, nil
			case "node-c":
				return nil, 0, errors.New("connection refused")
			default:
				return nil, http.StatusNotFound, nil
			}
		},
	}

	mux := http.NewServeMux()
	httpapi.RegisterVMRoutesWithForwarder(mux, localSvc, localHealth, fwd)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// 1. Cluster-wide GET /v1/vms merges local + healthy peer, stamps empty peer node_id,
	// deduplicates by ID (local wins), sorts created_at DESC, and ignores offline node-c.
	resp, err := srv.Client().Get(srv.URL + "/v1/vms?tag=prod")
	if err != nil {
		t.Fatalf("GET /v1/vms: %v", err)
	}
	var got []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode /v1/vms: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/vms status = %d, want 200", resp.StatusCode)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 merged VMs, got %d: %+v", len(got), got)
	}
	if got[0]["id"] != "vm-remote-new" || got[0]["node_id"] != "node-b" {
		t.Errorf("first VM = %+v, want vm-remote-new with node_id=node-b", got[0])
	}
	if got[1]["id"] != localVM.ID || got[1]["node_id"] != "node-a" || got[1]["name"] != "alpha-local" {
		t.Errorf("second VM = %+v, want local alpha-local (dedup local wins)", got[1])
	}
	calls := fwd.resetFetchCalls()
	slices.Sort(calls)
	if !slices.Equal(calls, []string{"node-b?tag=prod", "node-c?tag=prod"}) {
		t.Errorf("unexpected peer fetch calls: %v", calls)
	}

	// 1b. ?hardware=true drops local VMs holding no hardware and passes the
	// filter to the peers, which filter their own.
	resp, err = srv.Client().Get(srv.URL + "/v1/vms?tag=prod&hardware=true")
	if err != nil {
		t.Fatalf("GET /v1/vms?hardware=true: %v", err)
	}
	got = nil
	_ = json.NewDecoder(resp.Body).Decode(&got)
	_ = resp.Body.Close()
	// (The stub peer ignores the query, so its entries come back as they are.)
	for _, vm := range got {
		if vm["name"] == "alpha-local" {
			t.Errorf("hardware=true listed the local VM without hardware: %+v", got)
		}
	}
	calls = fwd.resetFetchCalls()
	slices.Sort(calls)
	if !slices.Equal(calls, []string{"node-b?hardware=true&tag=prod", "node-c?hardware=true&tag=prod"}) {
		t.Errorf("hardware peer fetch calls: %v", calls)
	}

	// 2. ?node_id=node-b queries only node-b (stripping node_id on peer fetch).
	resp, err = srv.Client().Get(srv.URL + "/v1/vms?node_id=node-b&tag=prod")
	if err != nil {
		t.Fatalf("GET /v1/vms?node_id=node-b: %v", err)
	}
	got = nil
	_ = json.NewDecoder(resp.Body).Decode(&got)
	_ = resp.Body.Close()
	if len(got) != 1 || got[0]["id"] != "vm-remote-new" {
		t.Fatalf("expected only node-b VM, got %+v", got)
	}
	if calls := fwd.resetFetchCalls(); !slices.Equal(calls, []string{"node-b?tag=prod"}) {
		t.Errorf("unexpected node-b filtered fetch calls: %v", calls)
	}

	// 3. ?node_id=node-a (self) serves locally with zero peer fetches.
	resp, err = srv.Client().Get(srv.URL + "/v1/vms?node_id=node-a")
	if err != nil {
		t.Fatalf("GET /v1/vms?node_id=node-a: %v", err)
	}
	got = nil
	_ = json.NewDecoder(resp.Body).Decode(&got)
	_ = resp.Body.Close()
	if len(got) != 1 || got[0]["id"] != localVM.ID {
		t.Fatalf("expected only local VM, got %+v", got)
	}
	if calls := fwd.resetFetchCalls(); len(calls) != 0 {
		t.Errorf("self node_id filter made peer calls: %v", calls)
	}

	// 4. Loop guards (X-Nexus-Forwarded-By and X-Nexus-Via) serve local VMs with zero fan-out.
	for _, hdr := range []string{httpapi.HeaderForwardedBy, httpapi.HeaderVia} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/vms", nil)
		req.Header.Set(hdr, "node-b")
		resp, err = srv.Client().Do(req)
		if err != nil {
			t.Fatalf("loop-guarded GET (%s): %v", hdr, err)
		}
		got = nil
		_ = json.NewDecoder(resp.Body).Decode(&got)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(got) != 1 || got[0]["id"] != localVM.ID {
			t.Fatalf("loop-guarded (%s) unexpected response: %+v", hdr, got)
		}
		if calls := fwd.resetFetchCalls(); len(calls) != 0 {
			t.Errorf("loop-guarded (%s) made peer calls: %v", hdr, calls)
		}
	}

	// 5. POST /v1/vms passes through to local VM creation without peer fan-out.
	postResp, err := srv.Client().Post(srv.URL+"/v1/vms", "application/json", strings.NewReader(`{"name":"created-local"}`))
	if err != nil {
		t.Fatalf("POST /v1/vms: %v", err)
	}
	postBody, _ := io.ReadAll(postResp.Body)
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusCreated || !strings.Contains(string(postBody), "created-local") {
		t.Fatalf("POST /v1/vms = (%d, %s), want 201", postResp.StatusCode, string(postBody))
	}
	if calls := fwd.resetFetchCalls(); len(calls) != 0 {
		t.Errorf("POST /v1/vms made peer calls: %v", calls)
	}
}
