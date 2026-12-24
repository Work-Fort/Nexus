// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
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

	"github.com/Work-Fort/Nexus/internal/domain"
)

const waitFor = 5 * time.Second

type fakeFirewall struct {
	mu      sync.Mutex
	allowed map[string]domain.RemoteDeviceForward
	allows  int
	revokes int
	fail    error
}

func newFakeFirewall() *fakeFirewall {
	return &fakeFirewall{allowed: map[string]domain.RemoteDeviceForward{}}
}

func (f *fakeFirewall) AllowRemoteDeviceForward(_ context.Context, fwd domain.RemoteDeviceForward) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	f.allows++
	f.allowed[fwd.LeaseID] = fwd
	return nil
}

func (f *fakeFirewall) RevokeRemoteDeviceForward(_ context.Context, fwd domain.RemoteDeviceForward) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revokes++
	delete(f.allowed, fwd.LeaseID)
	return nil
}

func (f *fakeFirewall) snapshot() (map[string]domain.RemoteDeviceForward, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]domain.RemoteDeviceForward, len(f.allowed))
	for k, v := range f.allowed {
		out[k] = v
	}
	return out, f.allows, f.revokes
}

type fakeAuthz struct {
	mu    sync.Mutex
	reqs  []domain.RemoteDeviceAuthzRequest
	allow func(domain.RemoteDeviceAuthzRequest) (bool, string)
}

func (a *fakeAuthz) CheckDeviceUse(_ context.Context, req domain.RemoteDeviceAuthzRequest) (bool, string, error) {
	a.mu.Lock()
	a.reqs = append(a.reqs, req)
	a.mu.Unlock()
	ok, reason := a.allow(req)
	return ok, reason, nil
}

func (a *fakeAuthz) requests() []domain.RemoteDeviceAuthzRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]domain.RemoteDeviceAuthzRequest(nil), a.reqs...)
}

type testEnv struct {
	t   *testing.T
	m   *Manager
	srv *httptest.Server
	fw  *fakeFirewall
}

func newEnv(t *testing.T, mutate func(*Options)) *testEnv {
	t.Helper()
	fw := newFakeFirewall()
	opts := Options{Firewall: fw, ReadyTimeout: 2 * time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if mutate != nil {
		mutate(&opts)
	}
	m := New(opts)
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		owner := r.URL.Query().Get("owner")
		if owner == "" {
			owner = "local"
		}
		m.Serve(ws, owner)
	}))
	t.Cleanup(func() {
		m.Close()
		srv.Close()
	})
	return &testEnv{t: t, m: m, srv: srv, fw: fw}
}

// client is a fake desktop app on the other end of the tunnel.
type client struct {
	t    *testing.T
	ws   *websocket.Conn
	wmu  sync.Mutex
	text chan map[string]any
	bin  chan []byte
	// raw receives every text frame as sent, while it has room.
	raw  chan []byte
	done chan struct{}
}

func (e *testEnv) dial(owner string) *client {
	e.t.Helper()
	u := "ws" + strings.TrimPrefix(e.srv.URL, "http") + "/?owner=" + owner
	ws, _, err := websocket.DefaultDialer.Dial(u, nil)
	if err != nil {
		e.t.Fatalf("dial: %v", err)
	}
	c := &client{t: e.t, ws: ws, text: make(chan map[string]any, 64), raw: make(chan []byte, 64), bin: make(chan []byte, 64), done: make(chan struct{})}
	go func() {
		defer close(c.done)
		for {
			typ, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if typ == websocket.TextMessage {
				var m map[string]any
				_ = json.Unmarshal(data, &m)
				select {
				case c.raw <- data:
				default:
				}
				c.text <- m
			} else {
				c.bin <- data
			}
		}
	}()
	e.t.Cleanup(func() { _ = ws.Close() })
	return c
}

func (c *client) send(v any) {
	c.t.Helper()
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := c.ws.WriteJSON(v); err != nil {
		c.t.Fatalf("client write: %v", err)
	}
}

func (c *client) sendData(id uint32, payload []byte) {
	c.t.Helper()
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame, id)
	copy(frame[4:], payload)
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := c.ws.WriteMessage(websocket.BinaryMessage, frame); err != nil {
		c.t.Fatalf("client write: %v", err)
	}
}

// expect returns the next control frame of type typ, skipping lease_updated
// frames unless typ is lease_updated.
func (c *client) expect(typ string) map[string]any {
	c.t.Helper()
	deadline := time.After(waitFor)
	for {
		select {
		case m := <-c.text:
			if m["type"] == typ {
				return m
			}
			if m["type"] == msgLeaseUpdated || m["type"] == msgRegistered {
				continue
			}
			c.t.Fatalf("expected %s, got %v", typ, m)
		case <-deadline:
			c.t.Fatalf("timed out waiting for %s", typ)
		}
	}
}

func (c *client) register(devs ...RegisteredDevice) []registeredEntry {
	c.t.Helper()
	c.send(map[string]any{"type": msgRegister, "devices": devs})
	m := c.expect(msgRegistered)
	raw, _ := json.Marshal(m["devices"])
	var out []registeredEntry
	_ = json.Unmarshal(raw, &out)
	return out
}

// registeredEntry is one device of a registered frame.
type registeredEntry struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Serial  string `json:"serial"`
	LocalID string `json:"local_id,omitempty"`
}

func adb(serial string) RegisteredDevice {
	return RegisteredDevice{Kind: "adb", Serial: serial, Label: "Phone " + serial, LocalID: "usb-" + serial}
}

func eventually(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(waitFor)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out: %s", what)
}

func TestRegisterSnapshotAddRemovePreservesLease(t *testing.T) {
	e := newEnv(t, nil)
	c := e.dial("alice")
	reg := c.register(adb("A"), adb("B"))
	if len(reg) != 2 || reg[0].ID == "" || reg[0].LocalID != "usb-A" {
		t.Fatalf("registered = %+v", reg)
	}
	idA, idB := reg[0].ID, reg[1].ID
	if devs := e.m.List(); len(devs) != 2 || devs[0].Owner != "alice" {
		t.Fatalf("list = %+v", devs)
	}

	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: idA})
	if err != nil {
		t.Fatalf("lease: %v", err)
	}
	upd := c.expect(msgLeaseUpdated)
	if upd["device_id"] != idA || upd["lease"] == nil {
		t.Fatalf("lease_updated = %v", upd)
	}

	// Re-register A and C, dropping B: A keeps its id and lease.
	reg = c.register(adb("A"), adb("C"))
	if reg[0].ID != idA {
		t.Fatalf("A changed id: %s -> %s", idA, reg[0].ID)
	}
	if _, ok := e.m.Get(idB); ok {
		t.Fatal("B still registered")
	}
	d, ok := e.m.Get(idA)
	if !ok || d.Lease == nil || d.Lease.LeaseID != l.LeaseID {
		t.Fatalf("A lost its lease: %+v", d)
	}

	// Dropping A revokes its lease and closes the listener.
	c.register(adb("C"))
	if _, ok := e.m.Get(idA); ok {
		t.Fatal("A still registered")
	}
	if _, err := net.DialTimeout("tcp", l.Endpoint, time.Second); err == nil {
		t.Fatal("listener of a dropped device still accepts")
	}
}

func TestRegisterRejectsBadDevices(t *testing.T) {
	e := newEnv(t, nil)
	c := e.dial("alice")
	c.send(map[string]any{"type": msgRegister, "devices": []RegisteredDevice{{Kind: "ADB!", Serial: "x"}, {Kind: "adb"}, adb("ok")}})
	if m := c.expect(msgError); m["code"] != "bad_device" {
		t.Fatalf("error = %v", m)
	}
	if m := c.expect(msgError); m["code"] != "bad_device" {
		t.Fatalf("error = %v", m)
	}
	m := c.expect(msgRegistered)
	if devs := m["devices"].([]any); len(devs) != 1 {
		t.Fatalf("registered = %v", m)
	}
}

func TestDisconnectRevokesLeasesAndClosesListeners(t *testing.T) {
	e := newEnv(t, nil)
	c := e.dial("alice")
	c.register(adb("A"))
	env, err := e.m.Attach(context.Background(), domain.RemoteDeviceAttachRequest{VMID: "vm1", Selectors: []domain.RemoteDeviceSelector{{Kind: "adb", Owner: "alice"}},
		BindIP: "127.0.0.1", ClientIP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("attach: %v", err)
	}
	ep := env["NEXUS_DEVICE_ADB"]
	if ep == "" {
		t.Fatalf("env = %v", env)
	}
	if fw, allows, _ := e.fw.snapshot(); len(fw) != 1 || allows != 1 {
		t.Fatalf("firewall = %v", fw)
	}
	_ = c.ws.Close()

	eventually(t, func() bool { return len(e.m.List()) == 0 }, "devices unregistered")
	eventually(t, func() bool { return len(e.m.EnvForVM("vm1")) == 0 }, "lease revoked")
	eventually(t, func() bool { fw, _, _ := e.fw.snapshot(); return len(fw) == 0 }, "firewall rule removed")
	if _, err := net.DialTimeout("tcp", ep, time.Second); err == nil {
		t.Fatal("listener still accepts after disconnect")
	}
}

func TestLeaseErrors(t *testing.T) {
	e := newEnv(t, nil)
	ctx := context.Background()
	sel := []domain.RemoteDeviceSelector{{Kind: "adb", Owner: "alice"}}
	if _, err := e.m.Attach(ctx, domain.RemoteDeviceAttachRequest{VMID: "vm1", Selectors: sel}); !errors.Is(err, domain.ErrRemoteDeviceNotFound) {
		t.Fatalf("no device: %v", err)
	}
	c := e.dial("alice")
	c.register(adb("A"))
	if _, err := e.m.Attach(ctx, domain.RemoteDeviceAttachRequest{VMID: "vm1", Selectors: sel}); err != nil {
		t.Fatalf("attach: %v", err)
	}
	if _, err := e.m.Attach(ctx, domain.RemoteDeviceAttachRequest{VMID: "vm2", Selectors: sel}); !errors.Is(err, domain.ErrRemoteDeviceLeased) {
		t.Fatalf("second attach: %v", err)
	}
	if _, err := e.m.Attach(ctx, domain.RemoteDeviceAttachRequest{VMID: "vm2", Selectors: []domain.RemoteDeviceSelector{{Kind: "adb", Owner: "bob"}}}); !errors.Is(err, domain.ErrRemoteDeviceNotFound) {
		t.Fatalf("other owner: %v", err)
	}
	if _, err := e.m.Attach(ctx, domain.RemoteDeviceAttachRequest{VMID: "vm2", Selectors: []domain.RemoteDeviceSelector{{Kind: "adb"}, {Kind: "adb"}}}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("duplicate kind: %v", err)
	}
	// Releasing the VM frees the device for the next one.
	e.m.ReleaseVM(ctx, "vm1")
	if _, err := e.m.Attach(ctx, domain.RemoteDeviceAttachRequest{VMID: "vm2", Selectors: sel}); err != nil {
		t.Fatalf("attach after release: %v", err)
	}
	if err := e.m.Unlease(ctx, "rdev_missing"); !errors.Is(err, domain.ErrRemoteDeviceNotFound) {
		t.Fatalf("unlease missing: %v", err)
	}
}

func TestAttachRollsBackOnPartialFailure(t *testing.T) {
	e := newEnv(t, nil)
	c := e.dial("alice")
	c.register(adb("A"))
	_, err := e.m.Attach(context.Background(), domain.RemoteDeviceAttachRequest{JobID: "j1", Selectors: []domain.RemoteDeviceSelector{{Kind: "adb"}, {Kind: "usbmuxd"}}})
	if !errors.Is(err, domain.ErrRemoteDeviceNotFound) {
		t.Fatalf("attach: %v", err)
	}
	if devs := e.m.List(); devs[0].Lease != nil {
		t.Fatal("adb lease kept after rollback")
	}
}

func TestFirewallFailureRollsBack(t *testing.T) {
	e := newEnv(t, nil)
	e.fw.fail = errors.New("nft down")
	c := e.dial("alice")
	c.register(adb("A"))
	_, err := e.m.Attach(context.Background(), domain.RemoteDeviceAttachRequest{VMID: "vm1", Selectors: []domain.RemoteDeviceSelector{{Kind: "adb"}},
		BindIP: "127.0.0.1", ClientIP: "127.0.0.1"})
	if !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("attach: %v", err)
	}
	if devs := e.m.List(); devs[0].Lease != nil {
		t.Fatal("lease kept after firewall failure")
	}
}

func TestAuthzResolvesSerialAndPrincipal(t *testing.T) {
	az := &fakeAuthz{allow: func(r domain.RemoteDeviceAuthzRequest) (bool, string) {
		if r.Serial == "A" {
			return false, "A is private"
		}
		return true, ""
	}}
	e := newEnv(t, func(o *Options) { o.Authz = az })
	c := e.dial("alice")
	c.register(adb("A"))
	ctx := context.Background()
	sel := []domain.RemoteDeviceSelector{{Kind: "adb", Owner: "alice"}}

	_, err := e.m.Attach(ctx, domain.RemoteDeviceAttachRequest{VMID: "vm1", Principal: "agent-1", Selectors: sel})
	var denied *domain.RemoteDeviceDeniedError
	if !errors.As(err, &denied) || denied.Reason != "A is private" || !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("attach: %v", err)
	}
	reqs := az.requests()
	if len(reqs) != 1 || reqs[0].Principal != "agent-1" || reqs[0].Serial != "A" || reqs[0].Owner != "alice" || reqs[0].Kind != "adb" {
		t.Fatalf("authz requests = %+v", reqs)
	}

	// With a second device, the selector without serial falls through to B.
	time.Sleep(2 * time.Millisecond) // B connects later than A
	c.register(adb("A"), adb("B"))
	if _, err := e.m.Attach(ctx, domain.RemoteDeviceAttachRequest{VMID: "vm1", Principal: "agent-1", Selectors: sel}); err != nil {
		t.Fatalf("attach: %v", err)
	}
	var leased domain.RemoteDevice
	for _, d := range e.m.List() {
		if d.Lease != nil {
			leased = d
		}
	}
	if leased.Serial != "B" || leased.Lease.Lessee != "agent-1" || leased.Lease.VMID != "vm1" {
		t.Fatalf("leased = %+v", leased)
	}

	// A standalone lease sends no principal, but the caller's credentials.
	idA := ""
	for _, d := range e.m.List() {
		if d.Serial == "A" {
			idA = d.ID
		}
	}
	az.allow = func(domain.RemoteDeviceAuthzRequest) (bool, string) { return true, "" }
	if _, err := e.m.Lease(ctx, LeaseRequest{DeviceID: idA, Lessee: "alice", CallerAuthorization: "Bearer tok"}); err != nil {
		t.Fatalf("standalone lease: %v", err)
	}
	reqs = az.requests()
	last := reqs[len(reqs)-1]
	if last.Principal != "" || last.CallerAuthorization != "Bearer tok" || last.Serial != "A" {
		t.Fatalf("standalone authz = %+v", last)
	}
}

func TestStandaloneLeaseTTLExpires(t *testing.T) {
	e := newEnv(t, nil)
	c := e.dial("alice")
	reg := c.register(adb("A"))
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: reg[0].ID, TTL: 50 * time.Millisecond})
	if err != nil {
		t.Fatalf("lease: %v", err)
	}
	if l.ExpiresAt == nil {
		t.Fatal("no expiry")
	}
	eventually(t, func() bool { d, _ := e.m.Get(reg[0].ID); return d.Lease == nil }, "lease expired")
	if upd := c.expect(msgLeaseUpdated); upd["lease"] == nil {
		t.Fatalf("grant not announced: %v", upd)
	}
	if upd := c.expect(msgLeaseUpdated); upd["lease"] != nil {
		t.Fatalf("expiry not announced: %v", upd)
	}
	if _, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: reg[0].ID, TTL: -time.Second}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("negative ttl: %v", err)
	}
}

func TestStreamRoundTripAndSingleADBStream(t *testing.T) {
	e := newEnv(t, nil)
	c := e.dial("alice")
	reg := c.register(adb("A"))
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: reg[0].ID})
	if err != nil {
		t.Fatalf("lease: %v", err)
	}
	tcp, err := net.Dial("tcp", l.Endpoint)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer tcp.Close()
	// Bytes sent before stream_ready are held.
	if _, err := tcp.Write([]byte("CNXN early")); err != nil {
		t.Fatal(err)
	}
	open := c.expect(msgStreamOpen)
	if open["device_id"] != reg[0].ID {
		t.Fatalf("stream_open = %v", open)
	}
	id := uint32(open["stream_id"].(float64))
	select {
	case b := <-c.bin:
		t.Fatalf("data forwarded before stream_ready: %q", b)
	case <-time.After(50 * time.Millisecond):
	}
	c.send(map[string]any{"type": msgStreamReady, "stream_id": id})
	var got []byte
	for len(got) < len("CNXN early") {
		select {
		case b := <-c.bin:
			if binary.BigEndian.Uint32(b[:4]) != id {
				t.Fatalf("frame for stream %d", binary.BigEndian.Uint32(b[:4]))
			}
			got = append(got, b[4:]...)
		case <-time.After(waitFor):
			t.Fatal("no data from TCP")
		}
	}
	if string(got) != "CNXN early" {
		t.Fatalf("got %q", got)
	}

	c.sendData(id, []byte("OKAY"))
	buf := make([]byte, 4)
	_ = tcp.SetReadDeadline(time.Now().Add(waitFor))
	if _, err := io.ReadFull(tcp, buf); err != nil || string(buf) != "OKAY" {
		t.Fatalf("tcp read %q: %v", buf, err)
	}

	// A second connection to an ADB device is closed at once.
	second, err := net.Dial("tcp", l.Endpoint)
	if err != nil {
		t.Fatalf("dial second: %v", err)
	}
	_ = second.SetReadDeadline(time.Now().Add(waitFor))
	if _, err := second.Read(make([]byte, 1)); err == nil {
		t.Fatal("second stream not refused")
	}
	second.Close()

	// The TCP side closing sends stream_close, so the client resets USB.
	tcp.Close()
	if m := c.expect(msgStreamClose); uint32(m["stream_id"].(float64)) != id {
		t.Fatalf("stream_close = %v", m)
	}

	// The next connection gets a fresh stream.
	third, err := net.Dial("tcp", l.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	open = c.expect(msgStreamOpen)
	id3 := uint32(open["stream_id"].(float64))
	if id3 == id {
		t.Fatal("stream id reused")
	}
	// The client closing the stream closes the TCP connection.
	c.send(map[string]any{"type": msgStreamReady, "stream_id": id3})
	c.send(map[string]any{"type": msgStreamClose, "stream_id": id3, "reason": "usb reset"})
	_ = third.SetReadDeadline(time.Now().Add(waitFor))
	if _, err := third.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("tcp not closed after client stream_close: %v", err)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func TestStreamReadyTimeout(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.ReadyTimeout = 50 * time.Millisecond })
	c := e.dial("alice")
	reg := c.register(adb("A"))
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: reg[0].ID})
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Dial("tcp", l.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	open := c.expect(msgStreamOpen)
	m := c.expect(msgStreamClose)
	if m["stream_id"] != open["stream_id"] || !strings.Contains(m["reason"].(string), "stream_ready") {
		t.Fatalf("stream_close = %v", m)
	}
	_ = tcp.SetReadDeadline(time.Now().Add(waitFor))
	if _, err := tcp.Read(make([]byte, 1)); err == nil {
		t.Fatal("tcp not closed after the ready timeout")
	}
}

func TestOversizedFrameClosesStream(t *testing.T) {
	e := newEnv(t, nil)
	c := e.dial("alice")
	reg := c.register(adb("A"))
	l, err := e.m.Lease(context.Background(), LeaseRequest{DeviceID: reg[0].ID})
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Dial("tcp", l.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	id := uint32(c.expect(msgStreamOpen)["stream_id"].(float64))
	c.send(map[string]any{"type": msgStreamReady, "stream_id": id})
	c.sendData(id, make([]byte, MaxFramePayload+1))
	if m := c.expect(msgError); m["code"] != "frame_too_large" {
		t.Fatalf("error = %v", m)
	}
	c.expect(msgStreamClose)
}

func TestListenerRefusesOtherSources(t *testing.T) {
	e := newEnv(t, nil)
	c := e.dial("alice")
	c.register(adb("A"))
	env, err := e.m.Attach(context.Background(), domain.RemoteDeviceAttachRequest{VMID: "vm1", Selectors: []domain.RemoteDeviceSelector{{Kind: "adb"}},
		BindIP: "127.0.0.1", ClientIP: "10.99.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	fw, _, _ := e.fw.snapshot()
	for _, f := range fw {
		if f.SrcIP != "10.99.0.5" || f.DstIP != "127.0.0.1" || f.DstPort == 0 {
			t.Fatalf("forward = %+v", f)
		}
	}
	tcp, err := net.Dial("tcp", env["NEXUS_DEVICE_ADB"])
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	_ = tcp.SetReadDeadline(time.Now().Add(waitFor))
	if _, err := tcp.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection from another address not refused")
	}
	select {
	case m := <-c.text:
		if m["type"] == msgStreamOpen {
			t.Fatalf("stream opened for a refused source: %v", m)
		}
	case <-time.After(50 * time.Millisecond):
	}
}

func TestEnvForJobAndRelease(t *testing.T) {
	e := newEnv(t, nil)
	c := e.dial("alice")
	c.register(adb("A"), RegisteredDevice{Kind: "usbmuxd", Serial: "ios1"})
	ctx := context.Background()
	env, err := e.m.Attach(ctx, domain.RemoteDeviceAttachRequest{JobID: "job1", Principal: "agent", Selectors: []domain.RemoteDeviceSelector{{Kind: "adb"}, {Kind: "usbmuxd"}}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(env["NEXUS_DEVICE_ADB"], "127.0.0.1:") || !strings.HasPrefix(env["NEXUS_DEVICE_USBMUXD"], "127.0.0.1:") {
		t.Fatalf("env = %v", env)
	}
	if got := e.m.EnvForJob("job1"); len(got) != 2 {
		t.Fatalf("EnvForJob = %v", got)
	}
	if _, allows, _ := e.fw.snapshot(); allows != 0 {
		// no client address: no firewall rule
		t.Fatalf("firewall used without a client address")
	}
	e.m.ReleaseJob(ctx, "job1")
	if got := e.m.EnvForJob("job1"); len(got) != 0 {
		t.Fatalf("EnvForJob after release = %v", got)
	}
}
