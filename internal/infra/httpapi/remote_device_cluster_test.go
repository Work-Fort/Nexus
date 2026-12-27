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
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"

	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
)

// httpPeers reaches peer nodes by test server URL.
type httpPeers struct {
	self string
	urls map[string]string
}

func (p *httpPeers) SelfID() string { return p.self }
func (p *httpPeers) Peers() []string {
	out := make([]string, 0, len(p.urls))
	for k := range p.urls {
		out = append(out, k)
	}
	return out
}
func (p *httpPeers) CallPeer(ctx context.Context, peer, method, path string, body []byte) ([]byte, int, error) {
	req, _ := http.NewRequestWithContext(ctx, method, p.urls[peer]+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return b, resp.StatusCode, err
}

func doJSON(t *testing.T, method, url string, body any) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, url, rd)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestRemoteDeviceLeaseForwardedToOwnerNode(t *testing.T) {
	// Node A holds the device's tunnel; node C is the API ingress.
	a := newRDevServer(t, "")
	a.connect("?owner=alice", "SER1")
	_, list := a.do(http.MethodGet, "/v1/remote-devices", nil)
	id := list["devices"].([]any)[0].(map[string]any)["id"].(string)

	mgrC := remotedev.New(remotedev.Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	t.Cleanup(mgrC.Close)
	mux := http.NewServeMux()
	httpapi.RegisterClusterRemoteDeviceRoutes(mux, mgrC, nil, &httpPeers{self: "c", urls: map[string]string{"a": a.srv.URL}})
	c := httptest.NewServer(mux)
	t.Cleanup(c.Close)

	// Listing on C shows A's device.
	code, got := doJSON(t, http.MethodGet, c.URL+"/v1/remote-devices", nil)
	if code != http.StatusOK || len(got["devices"].([]any)) != 1 {
		t.Fatalf("list on C: %d %v", code, got)
	}
	// Lease, extend and end through C.
	code, l1 := doJSON(t, http.MethodPost, c.URL+"/v1/remote-devices/"+id+"/lease", map[string]any{"ttl_sec": 60})
	if code != http.StatusOK || l1["lease_id"] == "" {
		t.Fatalf("lease via C: %d %v", code, l1)
	}
	leaseID := l1["lease_id"].(string)
	gotID, gen1 := a.mgr.ActiveLease(id)
	if gotID != leaseID || gen1 == 0 {
		t.Fatalf("lease on A: %s %d", gotID, gen1)
	}
	if code, body := doJSON(t, http.MethodPatch, c.URL+"/v1/remote-devices/"+id+"/lease", map[string]any{"ttl_sec": 120}); code != http.StatusOK {
		t.Fatalf("extend via C: %d %v", code, body)
	}
	// A client-supplied lease_id that is not the current lease is refused.
	if code, _ := doJSON(t, http.MethodPatch, c.URL+"/v1/remote-devices/"+id+"/lease", map[string]any{"ttl_sec": 120, "lease_id": "rdl_other"}); code != http.StatusConflict {
		t.Fatalf("mismatched lease_id: %d", code)
	}
	if code, body := doJSON(t, http.MethodDelete, c.URL+"/v1/remote-devices/"+id+"/lease", nil); code != http.StatusNoContent {
		t.Fatalf("unlease via C: %d %v", code, body)
	}
	if l, _ := a.mgr.ActiveLease(id); l != "" {
		t.Fatalf("lease still active on A: %s", l)
	}

	// Re-lease: generation 2 replaces generation 1; delayed fenced calls
	// carrying generation 1 are stale and leave generation 2 untouched.
	if code, _ := doJSON(t, http.MethodPost, c.URL+"/v1/remote-devices/"+id+"/lease", map[string]any{"ttl_sec": 60}); code != http.StatusOK {
		t.Fatalf("re-lease: %d", code)
	}
	lease2, gen2 := a.mgr.ActiveLease(id)
	if gen2 <= gen1 {
		t.Fatalf("generation did not increase: %d -> %d", gen1, gen2)
	}
	caller := &nexusv1.PeerCallerIdentity{Subject: "node:c", AuthMethod: "unauthenticated", OriginNodeId: "c"}
	stale := []struct {
		method string
		msg    interface{}
	}{
		{http.MethodPatch, &nexusv1.PeerExtendRemoteDeviceLeaseRequest{Caller: caller, Request: &nexusv1.ExtendRemoteDeviceLeaseRequest{TtlSec: 30}, ExpectedLeaseId: leaseID, ExpectedLeaseGeneration: gen1}},
		{http.MethodPatch, &nexusv1.PeerExtendRemoteDeviceLeaseRequest{Caller: caller, Request: &nexusv1.ExtendRemoteDeviceLeaseRequest{TtlSec: 30}, ExpectedLeaseId: lease2, ExpectedLeaseGeneration: gen1}},
		{http.MethodDelete, &nexusv1.PeerUnleaseRemoteDeviceRequest{Caller: caller, LeaseId: leaseID, LeaseGeneration: gen1}},
		{http.MethodDelete, &nexusv1.PeerUnleaseRemoteDeviceRequest{Caller: caller, LeaseId: lease2, LeaseGeneration: gen1}},
	}
	for i, s := range stale {
		var b []byte
		switch m := s.msg.(type) {
		case *nexusv1.PeerExtendRemoteDeviceLeaseRequest:
			b, _ = wire.Marshal(m)
		case *nexusv1.PeerUnleaseRemoteDeviceRequest:
			b, _ = wire.Marshal(m)
		}
		req, _ := http.NewRequest(s.method, a.srv.URL+"/v1/peer/remote-devices/"+id+"/lease", bytes.NewReader(b))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusConflict || !bytes.Contains(body, []byte("STALE_GENERATION")) {
			t.Fatalf("stale %d: %d %s", i, resp.StatusCode, body)
		}
	}
	if l, g := a.mgr.ActiveLease(id); l != lease2 || g != gen2 {
		t.Fatalf("generation 2 changed: %s %d", l, g)
	}
	// Forwarded fenced calls without lease ID and generation are refused.
	b, _ := wire.Marshal(&nexusv1.PeerUnleaseRemoteDeviceRequest{Caller: caller})
	req, _ := http.NewRequest(http.MethodDelete, a.srv.URL+"/v1/peer/remote-devices/"+id+"/lease", bytes.NewReader(b))
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unfenced delete: %d", resp.StatusCode)
	}
	// A device connected nowhere is a distinct 404.
	code, nf := doJSON(t, http.MethodPost, c.URL+"/v1/remote-devices/nope/lease", map[string]any{"ttl_sec": 60})
	if code != http.StatusNotFound || nf["detail"] != "remote device nope not found" {
		t.Fatalf("missing device: %d %v", code, nf)
	}
}
