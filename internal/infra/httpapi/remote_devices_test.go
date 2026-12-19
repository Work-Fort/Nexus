// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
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
	mgr := remotedev.New(remotedev.Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{}, app.WithRemoteDevices(mgr))
	health := app.NewHealthService()
	health.Start(context.Background())
	mux := http.NewServeMux()
	httpapi.RegisterVMRoutes(mux, svc, health)
	httpapi.RegisterRemoteDeviceRoutes(mux, mgr)
	var h http.Handler = mux
	if subject != "" {
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mux.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{Subject: subject, AuthMethod: "oidc"})))
		})
	}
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
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, s.srv.URL+path, rd)
	req.Header.Set("Content-Type", "application/json")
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
