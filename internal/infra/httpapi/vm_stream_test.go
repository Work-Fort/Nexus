// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/client"
	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/vmlog"
)

type logNode struct {
	svc    *app.VMService
	store  *mockStore
	dir    string
	health *app.HealthService
}

func newLogNode(t *testing.T, nodeID string) *logNode {
	t.Helper()
	dir := t.TempDir()
	store := newMockStore()
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{}, app.WithConfig(app.VMServiceConfig{
		NodeID: nodeID, DefaultImage: "alpine", DefaultRuntime: "runc", VMLogDir: dir,
	}))
	h := app.NewHealthService()
	t.Cleanup(h.Stop)
	return &logNode{svc: svc, store: store, dir: dir, health: h}
}

func (n *logNode) runningVM(t *testing.T, name string, params domain.CreateVMParams) *domain.VM {
	t.Helper()
	params.Name = name
	vm, err := n.svc.CreateVM(context.Background(), params)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.svc.StartVM(context.Background(), vm.ID); err != nil {
		t.Fatal(err)
	}
	return vm
}

func (n *logNode) appendLog(t *testing.T, vmID, data string) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(n.dir, vmID+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(data); err != nil {
		t.Fatal(err)
	}
}

type sseEvent struct{ name, data, id string }

// logLine returns the line of a "log" event's VmLogEvent.
func logLine(t *testing.T, ev sseEvent) string {
	t.Helper()
	var msg nexusv1.VmLogEvent
	if err := wire.Unmarshal([]byte(ev.data), &msg); err != nil {
		t.Fatalf("log event %+v: %v", ev, err)
	}
	return msg.GetLine()
}

// sseReader reads events from a streaming response in the background.
func sseReader(t *testing.T, body io.Reader) <-chan sseEvent {
	t.Helper()
	ch := make(chan sseEvent, 64)
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(body)
		var name, id string
		var data []string
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "":
				if len(data) > 0 {
					ch <- sseEvent{name: name, data: strings.Join(data, "\n"), id: id}
				}
				name, data, id = "", nil, ""
			case strings.HasPrefix(line, "id: "):
				id = strings.TrimPrefix(line, "id: ")
			case strings.HasPrefix(line, "event: "):
				name = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				data = append(data, strings.TrimPrefix(line, "data: "))
			}
		}
	}()
	return ch
}

func nextEvent(t *testing.T, ch <-chan sseEvent) sseEvent {
	t.Helper()
	select {
	case ev, ok := <-ch:
		if !ok {
			t.Fatal("stream closed")
		}
		return ev
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for event")
	}
	return sseEvent{}
}

func openStream(t *testing.T, url string, hdr http.Header) (*http.Response, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	for k, v := range hdr {
		req.Header[k] = v
	}
	// A transport of its own, as parallel tests close the shared one's connections.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); resp.Body.Close() })
	return resp, cancel
}

func TestVMLogsEndpoint(t *testing.T) {
	n := newLogNode(t, "")
	srv := httptest.NewServer(httpapi.NewHandler(n.svc, n.health))
	t.Cleanup(srv.Close)
	vm := n.runningVM(t, "logger", domain.CreateVMParams{})
	n.appendLog(t, vm.ID, "one\ntwo\nthree\n")

	resp, err := http.Get(srv.URL + "/v1/vms/logger/logs?tail=2")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" || string(body) != "two\nthree\n" {
		t.Fatalf("logs = %d %q %q", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}

	for path, want := range map[string]int{
		"/v1/vms/logger/logs?tail=-1":  http.StatusBadRequest,
		"/v1/vms/logger/logs?tail=abc": http.StatusBadRequest,
		"/v1/vms/missing/logs":         http.StatusNotFound,
	} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s = %d, want %d", path, resp.StatusCode, want)
		}
	}

	// Follow: the tail, then new output, then an end event when the VM stops.
	resp, _ = openStream(t, srv.URL+"/v1/vms/"+vm.ID+"/logs?tail=1&follow=1", nil)
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("follow content type = %q", ct)
	}
	events := sseReader(t, resp.Body)
	if ev := nextEvent(t, events); ev.name != "log" || logLine(t, ev) != "three" {
		t.Fatalf("first event = %+v", ev)
	}
	n.appendLog(t, vm.ID, "four\nfi")
	if ev := nextEvent(t, events); ev.name != "log" || logLine(t, ev) != "four" {
		t.Fatalf("followed event = %+v", ev)
	}
	n.appendLog(t, vm.ID, "ve\n")
	if ev := nextEvent(t, events); logLine(t, ev) != "five" {
		t.Fatalf("partial line joined = %+v", ev)
	}
	if err := n.svc.StopVM(context.Background(), vm.ID); err != nil {
		t.Fatal(err)
	}
	if ev := nextEvent(t, events); ev.name != "end" || ev.data != "stopped" {
		t.Fatalf("end event = %+v", ev)
	}
	if _, ok := <-events; ok {
		t.Fatal("stream not closed after end")
	}
}

// A VM whose output is not captured answers 200 as before, but says so.
func TestVMLogsNotCaptured(t *testing.T) {
	n := newLogNode(t, "node-b")
	srv := httptest.NewServer(httpapi.NewHandler(n.svc, n.health))
	t.Cleanup(srv.Close)
	front := newLogNode(t, "node-a")
	mux := http.NewServeMux()
	httpapi.RegisterVMRoutesWithForwarder(mux, front.svc, front.health, &stubForwarder{
		selfID: "node-a", resolveFn: func(context.Context, string) (string, error) { return srv.URL, nil }})
	frontSrv := httptest.NewServer(mux)
	t.Cleanup(frontSrv.Close)

	// The mock runtime creates no log file, as an earlier version's Kata start.
	vm := n.runningVM(t, "silent", domain.CreateVMParams{})
	// check fetches the logs directly and through a peer, plain and followed.
	check := func(wantStatus int, wantReason bool) {
		t.Helper()
		for _, base := range []string{srv.URL, frontSrv.URL} {
			for _, query := range []string{"", "?tail=0", "?follow=true"} {
				resp, cancel := openStream(t, base+"/v1/vms/silent/logs"+query, nil)
				reason := resp.Header.Get(httpapi.HeaderLogNotCaptured)
				if resp.StatusCode != wantStatus || (reason != "") != wantReason {
					t.Errorf("logs%s = %d, reason %q; want %d, reason %v", query, resp.StatusCode, reason, wantStatus, wantReason)
				}
				if wantStatus == http.StatusNotImplemented {
					if body, _ := io.ReadAll(resp.Body); reason == "" || !strings.Contains(string(body), reason) {
						t.Errorf("logs%s body = %q, want the reason %q", query, body, reason)
					}
				}
				cancel()
			}
		}
	}
	clientLogs := func() (out, reason string, err error) {
		var b strings.Builder
		err = client.New(srv.URL).VMLogs(context.Background(), "silent",
			client.VMLogsOptions{OnNotCaptured: func(r string) { reason = r }}, &b)
		return b.String(), reason, err
	}

	check(http.StatusNotImplemented, true)
	var apiErr *client.APIError
	if out, _, err := clientLogs(); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotImplemented ||
		!strings.Contains(err.Error(), "not being captured") || out != "" {
		t.Errorf("client: %q, %v; want a 501 with the reason", out, err)
	}

	// Captured but silent.
	n.appendLog(t, vm.ID, "")
	check(http.StatusOK, false)

	// Not captured since the last start, but there is earlier output.
	n.appendLog(t, vm.ID, "earlier\n")
	if err := os.WriteFile(filepath.Join(n.dir, vm.ID+".log.not-captured"), []byte("no logger"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(http.StatusOK, true)
	if out, reason, err := clientLogs(); err != nil || out != "earlier\n" || reason != "no logger" {
		t.Errorf("client: %q, reason %q, %v; want the earlier output", out, reason, err)
	}
}

func TestVMHeartbeatEndpoint(t *testing.T) {
	n := newLogNode(t, "")
	srv := httptest.NewServer(httpapi.NewHandler(n.svc, n.health))
	t.Cleanup(srv.Close)
	vm := n.runningVM(t, "beater", domain.CreateVMParams{IdleTimeoutSec: 60})

	resp, err := http.Post(srv.URL+"/v1/vms/beater/heartbeat", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		ID           string `json:"id"`
		LastActivity string `json:"last_activity"`
	}
	json.NewDecoder(resp.Body).Decode(&got) //nolint:errcheck
	resp.Body.Close()
	if resp.StatusCode != 200 || got.ID != vm.ID {
		t.Fatalf("heartbeat = %d %+v", resp.StatusCode, got)
	}
	if _, err := time.Parse(time.RFC3339Nano, got.LastActivity); err != nil {
		t.Fatalf("last_activity %q: %v", got.LastActivity, err)
	}

	if err := n.svc.StopVM(context.Background(), vm.ID); err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]int{"beater": http.StatusConflict, "missing": http.StatusNotFound} {
		resp, err := http.Post(srv.URL+"/v1/vms/"+ref+"/heartbeat", "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("heartbeat %s = %d, want %d", ref, resp.StatusCode, want)
		}
	}
}

func TestVMResponseExitFields(t *testing.T) {
	n := newLogNode(t, "")
	srv := httptest.NewServer(httpapi.NewHandler(n.svc, n.health))
	t.Cleanup(srv.Close)
	vm := n.runningVM(t, "exiter", domain.CreateVMParams{StoppedTTLSec: 120})
	code := 9
	n.store.RecordExit(context.Background(), vm.ID, &code, domain.ExitReasonOOMKilled, "host cgroup oom_kill", time.Now()) //nolint:errcheck

	for _, path := range []string{"/v1/vms/exiter", "/v1/vms"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		for _, want := range []string{`"last_exit_code":9`, `"exit_reason":"oom_killed"`, `"exit_detail":"host cgroup oom_kill"`, `"stopped_ttl_sec":120`} {
			if !strings.Contains(string(raw), want) {
				t.Errorf("GET %s missing %s: %s", path, want, raw)
			}
		}
	}
}

func TestVMEventProtoExitDetail(t *testing.T) {
	m := httpapi.VMEventProto(app.VMEvent{Type: app.VMEventExited, Reason: domain.ExitReasonRuntimeLost, ExitDetail: "shim is gone"})
	data, err := wire.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var ev client.VMEvent
	if err := json.Unmarshal(data, &ev); err != nil || ev.Reason != "runtime_lost" || ev.Metadata.ExitDetail != "shim is gone" {
		t.Fatalf("client event = %+v (%v) from %s", ev, err, data)
	}
	if m := httpapi.VMEventProto(app.VMEvent{Type: app.VMEventExited}); m.Metadata != nil {
		t.Fatalf("metadata without a detail: %v", m.Metadata)
	}
}

func TestVMEventsEndpoint(t *testing.T) {
	n := newLogNode(t, "node-a")
	srv := httptest.NewServer(httpapi.NewHandler(n.svc, n.health))
	t.Cleanup(srv.Close)
	ctx := context.Background()
	stoppedAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	mk := func(name, owner string) *domain.VM {
		vm, err := n.svc.CreateVM(ctx, domain.CreateVMParams{Name: name, Owner: owner, StoppedTTLSec: 10})
		if err != nil {
			t.Fatal(err)
		}
		code := 1
		n.store.RecordExit(ctx, vm.ID, &code, domain.ExitReasonCrashed, "", stoppedAt) //nolint:errcheck
		return vm
	}

	resp, _ := openStream(t, srv.URL+"/v1/vms/events?owner=bob", nil)
	if resp.Header.Get("Content-Type") != "text/event-stream" || resp.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("headers = %v", resp.Header)
	}
	events := sseReader(t, resp.Body)
	all, _ := openStream(t, srv.URL+"/v1/vms/events", nil)
	allEvents := sseReader(t, all.Body)
	time.Sleep(20 * time.Millisecond) // let both subscriptions register

	mk("alice-vm", "alice")
	bob := mk("bob-vm", "bob")
	if got := n.svc.ReapExpiredVMs(ctx, stoppedAt.Add(time.Minute)); got != 2 {
		t.Fatalf("reaped %d, want 2", got)
	}
	ev := nextEvent(t, events)
	var msg nexusv1.VmEvent
	if err := wire.Unmarshal([]byte(ev.data), &msg); err != nil {
		t.Fatal(err)
	}
	if ev.name != "reaped" || msg.GetType() != "reaped" || msg.GetVmId() != bob.ID || msg.GetVmName() != "bob-vm" || msg.GetOwner() != "bob" ||
		msg.GetReason() != "stopped_ttl" || msg.GetNodeId() != "node-a" || msg.ExitCode == nil || msg.GetExitCode() != 1 ||
		msg.GetState() != string(domain.VMStateStopped) || msg.GetTimestamp() == nil || msg.GetDrainDeadline() != nil ||
		msg.GetMeta().GetSource() != "nexus" || msg.GetMeta().GetSubject() != bob.ID {
		t.Fatalf("filtered event = %s %v", ev.name, &msg)
	}
	if again, err := wire.Marshal(&msg); err != nil || string(again) != ev.data {
		t.Fatalf("event data is not canonical ProtoJSON: %s vs %s (%v)", again, ev.data, err)
	}
	var payload app.VMEvent
	if err := json.Unmarshal([]byte(ev.data), &payload); err != nil || payload.VMID != bob.ID || payload.ExitCode == nil || *payload.ExitCode != 1 {
		t.Fatalf("event data as app.VMEvent = %+v (%v)", payload, err)
	}
	seen := map[string]bool{}
	for range 2 {
		ev := nextEvent(t, allEvents)
		json.Unmarshal([]byte(ev.data), &payload) //nolint:errcheck
		seen[payload.VMName] = true
	}
	if !seen["alice-vm"] || !seen["bob-vm"] {
		t.Fatalf("unfiltered stream saw %v", seen)
	}
}

// fanInForwarder lists peers and streams their events from per-peer servers.
type fanInForwarder struct {
	stubForwarder
	mu      sync.Mutex
	peers   map[string]string // peer id -> base URL
	streams []string
}

func (f *fanInForwarder) Peers() []string {
	out := []string{f.selfID}
	for p := range f.peers {
		out = append(out, p)
	}
	return out
}

func (f *fanInForwarder) FetchPeerVMs(context.Context, string, string) ([]byte, int, error) {
	return []byte("[]"), http.StatusOK, nil
}

func (f *fanInForwarder) StreamPeerEvents(ctx context.Context, peer, rawQuery string) (io.ReadCloser, error) {
	f.mu.Lock()
	f.streams = append(f.streams, peer+"?"+rawQuery)
	f.mu.Unlock()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.peers[peer]+httpapi.PeerEventsPath(rawQuery), nil)
	req.Header.Set(httpapi.HeaderForwardedBy, f.selfID)
	resp, err := (&http.Client{Transport: f.transport}).Do(req)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

func TestVMEventsFanInAcrossPeers(t *testing.T) {
	a := newLogNode(t, "node-a")
	b := newLogNode(t, "node-b")

	// Node B is itself clustered; a forwarded request must not fan in again.
	bFwd := &fanInForwarder{stubForwarder: stubForwarder{selfID: "node-b"}, peers: map[string]string{"node-a": "http://unused.invalid"}}
	bMux := http.NewServeMux()
	httpapi.RegisterVMRoutesWithForwarder(bMux, b.svc, b.health, bFwd)
	bSrv := httptest.NewServer(bMux)
	t.Cleanup(bSrv.Close)

	aFwd := &fanInForwarder{stubForwarder: stubForwarder{selfID: "node-a"}, peers: map[string]string{"node-b": bSrv.URL}}
	aMux := http.NewServeMux()
	httpapi.RegisterVMRoutesWithForwarder(aMux, a.svc, a.health, aFwd)
	aSrv := httptest.NewServer(aMux)
	t.Cleanup(aSrv.Close)

	resp, _ := openStream(t, aSrv.URL+"/v1/vms/events", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("events status = %d", resp.StatusCode)
	}
	events := sseReader(t, resp.Body)
	if len(aFwd.calls) != 0 {
		t.Fatalf("events was resolved as a VM ref: %v", aFwd.calls)
	}

	ctx := context.Background()
	stoppedAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	vm, err := b.svc.CreateVM(ctx, domain.CreateVMParams{Name: "remote-job", StoppedTTLSec: 1})
	if err != nil {
		t.Fatal(err)
	}
	b.store.RecordExit(ctx, vm.ID, nil, domain.ExitReasonStopped, "", stoppedAt) //nolint:errcheck
	// Wait until node A's relay has subscribed on node B, then reap there.
	deadline := time.Now().Add(5 * time.Second)
	for {
		aFwd.mu.Lock()
		n := len(aFwd.streams)
		aFwd.mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("node A never streamed node B's events")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	b.svc.ReapExpiredVMs(ctx, stoppedAt.Add(time.Minute))

	ev := nextEvent(t, events)
	var payload app.VMEvent
	json.Unmarshal([]byte(ev.data), &payload) //nolint:errcheck
	if ev.name != "reaped" || payload.VMName != "remote-job" || payload.NodeID != "node-b" {
		t.Fatalf("fanned-in event = %s %+v", ev.name, payload)
	}
	bFwd.mu.Lock()
	defer bFwd.mu.Unlock()
	if len(bFwd.streams) != 0 {
		t.Fatalf("forwarded events request fanned in again: %v", bFwd.streams)
	}

	// node_id=self serves only local events: no peer streams.
	before := len(aFwd.streams)
	r2, _ := openStream(t, aSrv.URL+"/v1/vms/events?node_id=node-a", nil)
	r2.Body.Close()
	aFwd.mu.Lock()
	after := len(aFwd.streams)
	aFwd.mu.Unlock()
	if after != before {
		t.Fatalf("node_id=self opened peer streams")
	}
}

func TestVMLogsForwardedToPeer(t *testing.T) {
	b := newLogNode(t, "node-b")
	bSrv := httptest.NewServer(httpapi.NewHandler(b.svc, b.health))
	t.Cleanup(bSrv.Close)
	vm := b.runningVM(t, "far-away", domain.CreateVMParams{})
	b.appendLog(t, vm.ID, "alpha\nbeta\n")

	a := newLogNode(t, "node-a")
	fwd := &stubForwarder{selfID: "node-a", resolveFn: func(_ context.Context, ref string) (string, error) {
		if ref == "far-away" {
			return bSrv.URL, nil
		}
		return "", nil
	}}
	mux := http.NewServeMux()
	httpapi.RegisterVMRoutesWithForwarder(mux, a.svc, a.health, fwd)
	aSrv := httptest.NewServer(mux)
	t.Cleanup(aSrv.Close)

	resp, err := http.Get(aSrv.URL + "/v1/vms/far-away/logs?tail=1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "beta\n" || resp.Header.Get(httpapi.HeaderForwardedTo) != bSrv.URL {
		t.Fatalf("forwarded logs = %d %q", resp.StatusCode, body)
	}

	// Streaming survives the proxy: each line arrives while the stream is open.
	sresp, _ := openStream(t, aSrv.URL+"/v1/vms/far-away/logs?tail=1&follow=true", nil)
	events := sseReader(t, sresp.Body)
	if ev := nextEvent(t, events); logLine(t, ev) != "beta" {
		t.Fatalf("first forwarded event = %+v", ev)
	}
	b.appendLog(t, vm.ID, "gamma\n")
	if ev := nextEvent(t, events); logLine(t, ev) != "gamma" {
		t.Fatalf("streamed forwarded event = %+v", ev)
	}
}

// VMEventProto carries every field of the event, the optional ones only when set.
func TestVMEventProto(t *testing.T) {
	drain := time.Date(2026, 12, 17, 10, 0, 30, 0, time.UTC)
	code := 0
	m := httpapi.VMEventProto(app.VMEvent{Type: "exited", VMID: "vm1", VMName: "web", NodeID: "node-a", Owner: "alice",
		RunsAs: "svc", State: "running", ExitCode: &code, Reason: "exited", Timestamp: "2026-12-17T10:00:00Z",
		DrainDeadline: &drain, Tags: []string{"x"}})
	if m.GetMeta().GetSource() != "nexus" || m.GetMeta().GetSubject() != "vm1" || m.GetRunsAs() != "svc" || m.GetState() != "running" ||
		m.ExitCode == nil || m.GetExitCode() != 0 || !m.GetTimestamp().AsTime().Equal(time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)) ||
		!m.GetDrainDeadline().AsTime().Equal(drain) || len(m.GetTags()) != 1 {
		t.Fatalf("full event = %v", m)
	}
	b, err := wire.Marshal(m)
	if err != nil || !strings.Contains(string(b), `"exit_code":0`) || !strings.Contains(string(b), `"drain_deadline":"2026-12-17T10:00:30Z"`) {
		t.Fatalf("encoded = %s (%v)", b, err)
	}
	bare, err := wire.Marshal(httpapi.VMEventProto(app.VMEvent{Type: "healthy", VMID: "vm2", Timestamp: "2026-12-17T10:00:00Z"}))
	if err != nil || strings.Contains(string(bare), "exit_code") || strings.Contains(string(bare), "drain_deadline") || strings.Contains(string(bare), "tags") {
		t.Fatalf("bare event = %s (%v)", bare, err)
	}
}

// Framed records carry stream and time; old unframed lines don't. Each event's
// SSE id is its offset, and resuming from one leaves no gap.
func TestVMLogsTypedEventsAndResume(t *testing.T) {
	fire := httpapi.FakeLogTickers(t)
	n := newLogNode(t, "")
	srv := httptest.NewServer(httpapi.NewHandler(n.svc, n.health))
	t.Cleanup(srv.Close)
	vm := n.runningVM(t, "typed", domain.CreateVMParams{})
	at := time.Unix(1700000000, 0).UTC()
	framed := vmlog.Frame(nil, vmlog.Stderr, at, []byte("framed\npart"))
	n.appendLog(t, vm.ID, "old\n"+string(framed))

	resp, _ := openStream(t, srv.URL+"/v1/vms/typed/logs?follow=true", nil)
	events := sseReader(t, resp.Body)
	decode := func(ev sseEvent) *nexusv1.VmLogEvent {
		t.Helper()
		var msg nexusv1.VmLogEvent
		if err := wire.Unmarshal([]byte(ev.data), &msg); err != nil || ev.name != "log" {
			t.Fatalf("event %+v: %v", ev, err)
		}
		if ev.id != strconv.FormatInt(msg.GetOffset(), 10) {
			t.Errorf("event id %q, offset %d", ev.id, msg.GetOffset())
		}
		return &msg
	}
	old := decode(nextEvent(t, events))
	if old.GetLine() != "old" || old.GetStream() != "" || old.GetTime() != nil || old.GetOffset() != 0 {
		t.Errorf("old line = %v", old)
	}
	ev := decode(nextEvent(t, events))
	if ev.GetLine() != "framed" || ev.GetStream() != "stderr" || !ev.GetTime().AsTime().Equal(at) || ev.GetPartial() || ev.GetOffset() != 4 {
		t.Errorf("framed line = %v", ev)
	}
	part := decode(nextEvent(t, events))
	if part.GetLine() != "part" || !part.GetPartial() {
		t.Errorf("partial line = %v", part)
	}

	// Polls fire until the test ends: a follower makes its tickers after the
	// response headers went out.
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
				fire(250 * time.Millisecond)
			}
		}
	}()
	fire(15 * time.Second)
	n.appendLog(t, vm.ID, string(vmlog.Frame(nil, vmlog.Stdout, at, []byte("later\n"))))
	fire(250 * time.Millisecond)
	later := decode(nextEvent(t, events))
	if later.GetLine() != "later" || later.GetOffset() <= part.GetOffset() {
		t.Errorf("later = %v", later)
	}
	resp.Body.Close()

	// Resume from the partial line: it comes again, then everything after it.
	for _, h := range []struct{ query, header string }{{"&offset=" + strconv.FormatInt(part.GetOffset(), 10), ""}, {"", strconv.FormatInt(part.GetOffset(), 10)}} {
		var hdr http.Header
		if h.header != "" {
			hdr = http.Header{"Last-Event-ID": {h.header}}
		}
		resp, _ := openStream(t, srv.URL+"/v1/vms/typed/logs?follow=true"+h.query, hdr)
		events := sseReader(t, resp.Body)
		fire(250 * time.Millisecond)
		if got := decode(nextEvent(t, events)); got.GetOffset() != part.GetOffset() || got.GetLine() != "part" {
			t.Errorf("resumed first = %v", got)
		}
		if got := decode(nextEvent(t, events)); got.GetLine() != "later" {
			t.Errorf("resumed second = %v", got)
		}
		resp.Body.Close()
	}

	// Plain text joins the parts of a line and is otherwise unchanged.
	pr, err := http.Get(srv.URL + "/v1/vms/typed/logs")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(pr.Body)
	pr.Body.Close()
	if string(body) != "old\nframed\npartlater\n" {
		t.Errorf("plain = %q", body)
	}
}

func TestVMLogsKeepaliveUnderFakeClock(t *testing.T) {
	fire := httpapi.FakeLogTickers(t)
	n := newLogNode(t, "")
	srv := httptest.NewServer(httpapi.NewHandler(n.svc, n.health))
	t.Cleanup(srv.Close)
	quiet := n.runningVM(t, "quiet", domain.CreateVMParams{})
	n.appendLog(t, quiet.ID, "")
	resp, _ := openStream(t, srv.URL+"/v1/vms/quiet/logs?follow=true", nil)
	defer resp.Body.Close()
	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	// The follower makes its tickers after the response headers went out, so a
	// single tick fired now can come before its keepalive ticker exists. Fire
	// until the keepalive arrives; the deadline is a hang guard only.
	hang := time.After(time.Minute)
	for {
		fire(15 * time.Second)
		select {
		case l := <-lines:
			if l != ": keepalive" {
				t.Fatalf("first line = %q, want a keepalive", l)
			}
			return
		case <-time.After(5 * time.Millisecond):
		case <-hang:
			t.Fatal("no keepalive at the 15 s period")
		}
	}
}
