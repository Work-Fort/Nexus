// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

type rdevServer struct {
	t   *testing.T
	srv *httptest.Server
	mgr *remotedev.Manager
	svc *app.VMService
}

// newRDevServer serves the VM routes and the remote device routes; subject,
// when set, is the authenticated caller of every request.
func newRDevServer(t *testing.T, subject string) *rdevServer {
	t.Helper()
	return newRDevServerWith(t, rdevOptions{subject: subject})
}

type rdevOptions struct {
	subject string // the OIDC caller of every request without test headers
	authz   domain.RemoteDeviceAuthzChecker
	policy  *auth.PolicyEngine
}

// Test headers name the authenticated caller of one request.
const (
	hdrTestSubject = "X-Test-Subject"
	hdrTestMethod  = "X-Test-Auth-Method"
)

func newRDevServerWith(t *testing.T, o rdevOptions) *rdevServer {
	t.Helper()
	mgr := remotedev.New(remotedev.Options{Authz: o.authz, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{}, app.WithRemoteDevices(mgr))
	if o.policy != nil {
		svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return o.policy }))
	}
	health := app.NewHealthService()
	health.Start(context.Background())
	mux := http.NewServeMux()
	httpapi.RegisterVMRoutes(mux, svc, health)
	httpapi.RegisterRemoteDeviceRoutes(mux, mgr, svc.CallerPolicy)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subject, method := o.subject, "oidc"
		if sub := r.Header.Get(hdrTestSubject); sub != "" {
			subject, method = sub, r.Header.Get(hdrTestMethod)
		}
		if subject != "" {
			r = r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{Subject: subject, AuthMethod: method}))
		}
		mux.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(h)
	t.Cleanup(func() {
		mgr.Close()
		srv.Close()
	})
	return &rdevServer{t: t, srv: srv, mgr: mgr, svc: svc}
}

// connect registers serials over the tunnel and returns the connection.
func (s *rdevServer) connect(query string, serials ...string) *websocket.Conn {
	s.t.Helper()
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(s.srv.URL, "http")+"/v1/remote-devices/connect"+query, nil)
	if err != nil {
		s.t.Fatalf("dial: %v", err)
	}
	s.t.Cleanup(func() { _ = ws.Close() })
	devs := make([]map[string]string, 0, len(serials))
	for _, sn := range serials {
		devs = append(devs, map[string]string{"kind": "adb", "serial": sn, "label": "Pixel"})
	}
	if err := ws.WriteJSON(map[string]any{"type": "register", "devices": devs}); err != nil {
		s.t.Fatal(err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	var msg map[string]any
	if err := ws.ReadJSON(&msg); err != nil || msg["type"] != "registered" {
		s.t.Fatalf("registered: %v %v", msg, err)
	}
	return ws
}

func (s *rdevServer) do(method, path string, body any) (*http.Response, map[string]any) {
	s.t.Helper()
	return s.doAs(nil, method, path, body)
}

// doAs sends a request with the extra headers hdr.
func (s *rdevServer) doAs(hdr map[string]string, method, path string, body any) (*http.Response, map[string]any) {
	s.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, s.srv.URL+path, rd)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func TestRemoteDeviceRoutesListLeaseUnlease(t *testing.T) {
	s := newRDevServer(t, "")
	s.connect("?owner=alice", "SER1")

	resp, body := s.do(http.MethodGet, "/v1/remote-devices", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list: %d", resp.StatusCode)
	}
	devs := body["devices"].([]any)
	if len(devs) != 1 {
		t.Fatalf("devices = %v", devs)
	}
	dev := devs[0].(map[string]any)
	if dev["owner"] != "alice" || dev["serial"] != "SER1" || dev["kind"] != "adb" || dev["lease"] != nil || !strings.HasPrefix(dev["id"].(string), "rdev_") {
		t.Fatalf("device = %v", dev)
	}
	id := dev["id"].(string)

	resp, body = s.do(http.MethodPost, "/v1/remote-devices/"+id+"/lease", map[string]any{"ttl_sec": 600})
	if resp.StatusCode != http.StatusOK || body["device_id"] != id || !strings.HasPrefix(body["endpoint"].(string), "127.0.0.1:") || body["lease_id"] == "" || body["expires_at"] == nil {
		t.Fatalf("lease: %d %v", resp.StatusCode, body)
	}
	if resp, _ = s.do(http.MethodPost, "/v1/remote-devices/"+id+"/lease", nil); resp.StatusCode != http.StatusConflict {
		t.Fatalf("second lease: %d", resp.StatusCode)
	}
	_, body = s.do(http.MethodGet, "/v1/remote-devices", nil)
	if l := body["devices"].([]any)[0].(map[string]any)["lease"]; l == nil {
		t.Fatal("lease not listed")
	}
	if resp, _ = s.do(http.MethodDelete, "/v1/remote-devices/"+id+"/lease", nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("unlease: %d", resp.StatusCode)
	}
	if resp, _ = s.do(http.MethodDelete, "/v1/remote-devices/"+id+"/lease", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unlease again: %d", resp.StatusCode)
	}
	if resp, _ = s.do(http.MethodPost, "/v1/remote-devices/rdev_nope/lease", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("lease missing: %d", resp.StatusCode)
	}
	if resp, _ = s.do(http.MethodPost, "/v1/remote-devices/"+id+"/lease", map[string]any{"ttl_sec": -1}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("negative ttl: %d", resp.StatusCode)
	}
}

func TestRemoteDeviceOwnerComesFromIdentity(t *testing.T) {
	s := newRDevServer(t, "oidc-subject-1")
	s.connect("?owner=spoofed", "SER1")
	if devs := s.mgr.List(); len(devs) != 1 || devs[0].Owner != "oidc-subject-1" {
		t.Fatalf("devices = %+v", devs)
	}
	s2 := newRDevServer(t, "")
	s2.connect("", "SER2")
	if devs := s2.mgr.List(); devs[0].Owner != "local" {
		t.Fatalf("trusted-mode default owner = %q", devs[0].Owner)
	}
}

func TestCreateVMRemoteDeviceStatusCodes(t *testing.T) {
	s := newRDevServer(t, "")
	vm := func(name string) map[string]any {
		return map[string]any{"name": name, "image": "alpine:latest", "principal": "agent-1",
			"remote_devices": []map[string]string{{"kind": "adb", "owner": "alice"}}}
	}
	if resp, body := s.do(http.MethodPost, "/v1/vms", vm("vm-none")); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("no device: %d %v", resp.StatusCode, body)
	}
	s.connect("?owner=alice", "SER1")
	resp, body := s.do(http.MethodPost, "/v1/vms", vm("vm-one"))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %v", resp.StatusCode, body)
	}
	devs := s.mgr.List()
	if devs[0].Lease == nil || devs[0].Lease.Lessee != "agent-1" || devs[0].Lease.VMID != body["id"] {
		t.Fatalf("lease = %+v", devs[0].Lease)
	}
	if resp, _ := s.do(http.MethodPost, "/v1/vms", vm("vm-two")); resp.StatusCode != http.StatusConflict {
		t.Fatalf("taken device: %d", resp.StatusCode)
	}
	if resp, _ := s.do(http.MethodDelete, "/v1/vms/"+body["id"].(string), nil); resp.StatusCode >= 300 {
		t.Fatalf("delete: %d", resp.StatusCode)
	}
	if devs := s.mgr.List(); devs[0].Lease != nil {
		t.Fatal("lease kept after VM delete")
	}
}

func TestRemoteDeviceStatusMapping(t *testing.T) {
	for err, want := range map[error]int{
		domain.ErrRemoteDeviceNotFound:               http.StatusNotFound,
		domain.ErrRemoteDeviceLeased:                 http.StatusConflict,
		&domain.RemoteDeviceDeniedError{Reason: "x"}: http.StatusForbidden,
		domain.ErrValidation:                         http.StatusBadRequest,
		domain.ErrUnavailable:                        http.StatusServiceUnavailable,
		io.EOF:                                       http.StatusInternalServerError,
	} {
		if got := httpapi.RemoteDeviceStatus(err); got != want {
			t.Errorf("%v -> %d, want %d", err, got, want)
		}
	}
}

// recordingAuthz allows every lease and records what it was asked.
type recordingAuthz struct {
	mu   sync.Mutex
	reqs []domain.RemoteDeviceAuthzRequest
}

func (a *recordingAuthz) CheckDeviceUse(_ context.Context, req domain.RemoteDeviceAuthzRequest) (bool, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reqs = append(a.reqs, req)
	return true, "", nil
}

func (a *recordingAuthz) last(t *testing.T) domain.RemoteDeviceAuthzRequest {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.reqs) == 0 {
		t.Fatal("the authorizer was not asked")
	}
	return a.reqs[len(a.reqs)-1]
}

func mtlsCaller(subject string) map[string]string {
	return map[string]string{hdrTestSubject: subject, hdrTestMethod: "mtls"}
}

func deviceID(t *testing.T, s *rdevServer) string {
	t.Helper()
	devs := s.mgr.List()
	if len(devs) != 1 {
		t.Fatalf("devices = %+v", devs)
	}
	return devs[0].ID
}

// A caller authenticated with a client certificate is the principal the
// authorizer checks, never this daemon's own identity.
func TestStandaloneLeaseMTLSCallerIsThePrincipal(t *testing.T) {
	az := &recordingAuthz{}
	s := newRDevServerWith(t, rdevOptions{authz: az})
	s.connect("?owner=alice", "SER1")
	id := deviceID(t, s)
	hdr := mtlsCaller("agent-mtls")
	hdr["Authorization"] = "Bearer nxk_not-for-the-authorizer"
	resp, body := s.doAs(hdr, http.MethodPost, "/v1/remote-devices/"+id+"/lease", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lease: %d %v", resp.StatusCode, body)
	}
	if req := az.last(t); req.Principal != "agent-mtls" || req.CallerAuthorization != "" || req.Serial != "SER1" || req.Owner != "alice" {
		t.Fatalf("authz request = %+v", req)
	}
	if dev, _ := s.mgr.Get(id); dev.Lease == nil || dev.Lease.Lessee != "agent-mtls" {
		t.Fatalf("lease = %+v", dev.Lease)
	}
}

// A bearer caller is checked by the authorizer through its own Authorization
// header, with no principal.
func TestStandaloneLeaseBearerCallerForwardsAuthorization(t *testing.T) {
	az := &recordingAuthz{}
	s := newRDevServerWith(t, rdevOptions{authz: az})
	s.connect("?owner=alice", "SER1")
	id := deviceID(t, s)
	hdr := map[string]string{hdrTestSubject: "oidc-user", hdrTestMethod: "oidc", "Authorization": "Bearer oidc-token"}
	resp, body := s.doAs(hdr, http.MethodPost, "/v1/remote-devices/"+id+"/lease", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lease: %d %v", resp.StatusCode, body)
	}
	if req := az.last(t); req.Principal != "" || req.CallerAuthorization != "Bearer oidc-token" {
		t.Fatalf("authz request = %+v", req)
	}
}

func TestCreateVMMTLSCallerIsThePrincipal(t *testing.T) {
	az := &recordingAuthz{}
	s := newRDevServerWith(t, rdevOptions{authz: az})
	s.connect("?owner=alice", "SER1")
	resp, body := s.doAs(mtlsCaller("agent-mtls"), http.MethodPost, "/v1/vms", map[string]any{
		"name": "phone", "image": "alpine:latest",
		"remote_devices": []map[string]string{{"kind": "adb", "owner": "alice"}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %v", resp.StatusCode, body)
	}
	if req := az.last(t); req.Principal != "agent-mtls" || req.Serial != "SER1" {
		t.Fatalf("authz request = %+v", req)
	}
}

func TestUnleaseNeedsOwnerLesseeOrAdmin(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["alice", "agent-a", "mallory"], "capabilities": ["device:use"]},
		{"principals": ["admin"], "capabilities": ["device:attach"]},
		{"principals": ["root"], "capabilities": ["node:admin"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	s := newRDevServerWith(t, rdevOptions{policy: pe})
	s.connect("?owner=alice", "SER1")
	id := deviceID(t, s)
	path := "/v1/remote-devices/" + id + "/lease"
	lease := func() {
		t.Helper()
		if resp, body := s.doAs(mtlsCaller("agent-a"), http.MethodPost, path, nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("lease: %d %v", resp.StatusCode, body)
		}
	}

	lease()
	if resp, body := s.doAs(mtlsCaller("mallory"), http.MethodDelete, path, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unrelated caller: %d %v", resp.StatusCode, body)
	}
	if dev, _ := s.mgr.Get(id); dev.Lease == nil {
		t.Fatal("a refused unlease ended the lease")
	}
	for _, who := range []string{"agent-a", "alice", "admin", "root"} {
		if who != "agent-a" {
			lease()
		}
		if resp, body := s.doAs(mtlsCaller(who), http.MethodDelete, path, nil); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("%s: %d %v", who, resp.StatusCode, body)
		}
		if dev, _ := s.mgr.Get(id); dev.Lease != nil {
			t.Fatalf("%s: lease not ended", who)
		}
	}

	// Without authentication, or over loopback, any caller may end a lease.
	lease()
	if resp, _ := s.doAs(map[string]string{hdrTestSubject: "loopback", hdrTestMethod: "loopback"}, http.MethodDelete, path, nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("loopback: %d", resp.StatusCode)
	}
	lease()
	if resp, _ := s.do(http.MethodDelete, path, nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("no auth: %d", resp.StatusCode)
	}
}

func TestRemoteDeviceBusyAndLastStreamCloseListed(t *testing.T) {
	s := newRDevServer(t, "")
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(s.srv.URL, "http")+"/v1/remote-devices/connect?owner=alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ws.Close() })
	read := func(typ string) map[string]any {
		t.Helper()
		_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			var msg map[string]any
			if err := ws.ReadJSON(&msg); err != nil {
				t.Fatalf("waiting for %s: %v", typ, err)
			}
			if msg["type"] == typ {
				return msg
			}
		}
	}
	if err := ws.WriteJSON(map[string]any{"type": "register", "devices": []map[string]any{{"kind": "adb", "serial": "SER1", "busy": true}}}); err != nil {
		t.Fatal(err)
	}
	read("registered")
	list := func() map[string]any {
		t.Helper()
		_, body := s.do(http.MethodGet, "/v1/remote-devices", nil)
		return body["devices"].([]any)[0].(map[string]any)
	}
	dev := list()
	if dev["busy"] != true {
		t.Fatalf("busy not listed: %v", dev)
	}
	id := dev["id"].(string)
	resp, lease := s.do(http.MethodPost, "/v1/remote-devices/"+id+"/lease", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lease of busy device: %d %v", resp.StatusCode, lease)
	}
	tcp, err := net.Dial("tcp", lease["endpoint"].(string))
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	open := read("stream_open")
	if err := ws.WriteJSON(map[string]any{"type": "stream_close", "stream_id": open["stream_id"], "reason": "busy"}); err != nil {
		t.Fatal(err)
	}
	var lc map[string]any
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if l, _ := list()["lease"].(map[string]any); l != nil {
			if lc, _ = l["last_stream_close"].(map[string]any); lc != nil {
				break
			}
		}
	}
	if lc == nil || lc["reason"] != "busy" || lc["side"] != "client" || lc["closed_at"] == nil {
		t.Fatalf("last_stream_close = %v", lc)
	}

	tcp2, err := net.Dial("tcp", lease["endpoint"].(string))
	if err != nil {
		t.Fatal(err)
	}
	defer tcp2.Close()
	open = read("stream_open")
	if err := ws.WriteJSON(map[string]any{"type": "stream_ready", "stream_id": open["stream_id"]}); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		dev = list()
		l, _ := dev["lease"].(map[string]any)
		_, hasBusy := dev["busy"]
		if l != nil && l["last_stream_close"] == nil && !hasBusy {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not cleared after stream_ready: %v", dev)
		}
	}
}
