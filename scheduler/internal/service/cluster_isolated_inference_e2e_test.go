package service_test

import (
	"bufio"
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ik "github.com/Work-Fort/Nexus/internal/infra/isolatedkata"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	sik "github.com/Work-Fort/Nexus/scheduler/internal/infra/isolatedkata"
)

// The offline end-to-end proof of the KATA_INFERENCE channel against the real SQLite store,
// grant binder and proxy, with a pinned-TLS upstream standing in for the inference endpoint and
// TCP listeners standing in for AF_VSOCK (each accepted stream reports a fixed peer CID). The
// live-Kata hardware proof is tracked separately.

const e2eGuestCID = 7

type cidLn struct {
	net.Listener
	cid uint32
}

type cidConn struct {
	net.Conn
	cid uint32
}

func (c cidConn) PeerCID() uint32 { return c.cid }

func (l cidLn) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return cidConn{Conn: c, cid: l.cid}, nil
}

func inferenceEvidence(b domain.IsolatedBinding, gen, endpoint string) string {
	return fmt.Sprintf(`[{"job_id":%q,"attempt":%d,"step":"build","sandbox_generation":%q,"requested_profile":%d,`+
		`"actual_runtime":"kata","resolved_image_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","actual_vmm":%q,"kvm_vm_active":true,"kvm_vcpu_active":true,`+
		`"guest_interfaces":{"values":["lo"]},"guest_routes":{"values":[]},`+
		`"channel_mode":"ISOLATION_CHANNEL_MODE_SINGLE_ENDPOINT","enforced_inference_endpoint":%q,`+
		`"verification_result":"ISOLATION_VERIFICATION_RESULT_PASSED"}]`,
		b.MemberJobID, b.Attempt, gen, b.Isolation.Profile, hypervisor, endpoint)
}

type e2eChannel struct {
	ch   ik.InferenceChannel
	addr string
}

func e2eRequest(t *testing.T, addr, body string) int {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return 0
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintf(c, "POST /v1/chat/completions HTTP/1.1\r\nHost: vsock.local\r\nContent-Type: application/json\r\n"+
		"Authorization: Bearer guest-forged\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestIsolatedInferenceEndToEnd(t *testing.T) {
	ctx := context.Background()
	var hits atomic.Int32
	var sawAuth atomic.Value
	streaming := make(chan struct{}, 1)
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		sawAuth.Store(r.Header.Get("Authorization"))
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), `"stream":true`) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: 1\n\n")
			w.(http.Flusher).Flush()
			streaming <- struct{}{}
			<-r.Context().Done()
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(up.Close)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	ceil := inferenceCeilings()
	c := ceil["main"]
	c.Origin, c.CAFile, c.IdleTimeout = up.URL, caFile, 5*time.Second
	ceil["main"] = c

	be := inferenceEnv(t)
	be.svc.SetInferenceCeilings(ceil)
	ex := be.store.(domain.IsolatedExecutor)
	gs := be.store.(domain.ChannelGrantStore)
	binder := sik.InferenceBinder{Ceilings: ceil, Grants: gs,
		Getenv: func(k string) string { return map[string]string{"MODELS_TOKEN": "host-secret"}[k] }}

	start := func(headJob, gen string) (domain.IsolatedBinding, e2eChannel) {
		t.Helper()
		b, raw := inferenceReq(be, headJob, "main")
		if res, err := be.svc.AdmitIsolatedPlacement(ctx, "head", b, raw, false, false); err != nil || res.Outcome != domain.AdmitAdmitted {
			t.Fatalf("admit %s: %+v %v", headJob, res, err)
		}
		if err := be.svc.PreExecuteIsolated(ctx, b.MemberJobID); err != nil {
			t.Fatal(err)
		}
		if err := ex.BeginIsolatedSandbox(ctx, b.MemberJobID, gen); err != nil {
			t.Fatal(err)
		}
		tl, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		bb := binder
		bb.Listen = func(string, uint32) (net.Listener, error) { return cidLn{Listener: tl, cid: e2eGuestCID}, nil }
		ch, err := bb.Bind(ctx, ik.InferenceBind{MemberJobID: b.MemberJobID, Generation: gen, Attempt: int(b.Attempt),
			Endpoint: "main", NetNSPath: "/proc/self/ns/net", Port: domain.MinInferencePort})
		if err != nil {
			t.Fatalf("bind: %v", err)
		}
		t.Cleanup(func() { _ = ch.Revoke(context.Background(), "test-cleanup") })
		return b, e2eChannel{ch: ch, addr: tl.Addr().String()}
	}
	release := func(b domain.IsolatedBinding, gen string) {
		t.Helper()
		if err := ex.AppendIsolatedEvidence(ctx, b.MemberJobID, inferenceEvidence(b, gen, "main"), hypervisor); err != nil {
			t.Fatalf("evidence: %v", err)
		}
		if err := ex.ReleaseIsolatedWorkload(ctx, b.MemberJobID, gen, func() bool { return true }); err != nil {
			t.Fatalf("release: %v", err)
		}
	}
	const body = `{"model":"small","max_tokens":10,"messages":[]}`

	b1, g1 := start("h1", "g1")
	if code := e2eRequest(t, g1.addr, body); code == http.StatusOK {
		t.Fatal("unbound channel served")
	}
	if err := g1.ch.BindLiveTarget(e2eGuestCID, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	// refused at accept (stream closed) or answered 403: never served
	if code := e2eRequest(t, g1.addr, body); code != 0 && code != http.StatusForbidden {
		t.Fatalf("pre-release request: %d", code)
	}
	if hits.Load() != 0 {
		t.Fatal("pre-release request reached the upstream")
	}
	release(b1, "g1")
	if code := e2eRequest(t, g1.addr, body); code != http.StatusOK {
		t.Fatalf("released request: %d", code)
	}
	if got, _ := sawAuth.Load().(string); got != "Bearer host-secret" {
		t.Fatalf("upstream auth %q (guest header must be dropped, host auth injected)", got)
	}

	// CID reuse: a second generation with the same guest CID in its own listener and grant.
	b2, g2 := start("h2", "g2")
	if err := g2.ch.BindLiveTarget(e2eGuestCID, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	release(b2, "g2")
	if code := e2eRequest(t, g2.addr, body); code != http.StatusOK {
		t.Fatalf("g2 request: %d", code)
	}

	// An open stream on g1 is severed by revocation (cancel), before any task kill.
	sc, err := net.Dial("tcp", g1.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sc.Close() }()
	_ = sc.SetDeadline(time.Now().Add(10 * time.Second))
	sbody := `{"model":"small","max_tokens":10,"stream":true,"messages":[]}`
	_, _ = fmt.Fprintf(sc, "POST /v1/chat/completions HTTP/1.1\r\nHost: vsock.local\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(sbody), sbody)
	resp, err := http.ReadResponse(bufio.NewReader(sc), nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("stream: %v", err)
	}
	<-streaming
	if err := g1.ch.Revoke(ctx, "cancel"); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body) // returns once the stream is closed
	if g1.ch.ActiveConns() != 0 || !g1.ch.Revoked() {
		t.Fatal("g1 streams survive revocation")
	}
	gr, err := gs.CheckChannelGrant(ctx, b1.MemberJobID, "g1", int(b1.Attempt), true)
	if err == nil || gr.State != domain.ChannelGrantRevoked || gr.Reason != "cancel" {
		t.Fatalf("g1 grant not durably revoked: %+v %v", gr, err)
	}
	if code := e2eRequest(t, g1.addr, body); code == http.StatusOK {
		t.Fatal("revoked g1 still served")
	}
	// revoking g1 never disturbs g2, and g1's grant never authorizes g2's stream
	if code := e2eRequest(t, g2.addr, body); code != http.StatusOK {
		t.Fatalf("g2 after g1 revoke: %d", code)
	}
	if _, err := gs.CheckChannelGrant(ctx, b1.MemberJobID, "g2", int(b1.Attempt), true); err == nil {
		t.Fatal("g1's job authorized on g2's generation")
	}

	// Restart: every still-active grant is revoked durably.
	if err := be.svc.ReconcileIsolated(ctx, nil); err != nil {
		t.Logf("reconcile without ops: %v", err)
	}
	if _, err := gs.CheckChannelGrant(ctx, b2.MemberJobID, "g2", int(b2.Attempt), true); err == nil {
		t.Fatal("g2 grant survived restart")
	}
	if code := e2eRequest(t, g2.addr, body); code == http.StatusOK {
		t.Fatal("g2 served after restart revocation")
	}
}

// KATA_OFFLINE never gets a channel: zero listener plan, zero NEXUS_VSOCK_* env.
func TestIsolatedOfflineGetsNoChannel(t *testing.T) {
	plan, err := domain.PlanInferenceChannel(domain.IsolationReq{Profile: domain.IsolationProfileKataOffline}, inferenceCeilings())
	if err != nil || plan.Mode != domain.ChannelModeNone {
		t.Fatalf("offline plan: %+v %v", plan, err)
	}
	if _, err := domain.PlanInferenceChannel(domain.IsolationReq{Profile: domain.IsolationProfileKataOffline,
		InferenceEndpoint: "main"}, inferenceCeilings()); err == nil {
		t.Fatal("offline with an endpoint accepted")
	}
}
