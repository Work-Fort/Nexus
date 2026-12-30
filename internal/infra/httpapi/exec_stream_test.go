// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/danielgtaylor/huma/v2/sse"

	"github.com/Work-Fort/Nexus/client"
	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
)

// These tests run in synctest bubbles over in-memory connections, so every
// timeout runs on a fake clock that a slow machine cannot expire.
const (
	// execTestTimeout is every client and server timeout in these tests;
	// execTestQuiet is how long a command stays silent, well past it.
	execTestTimeout = 50 * time.Millisecond
	execTestQuiet   = 250 * time.Millisecond
)

// pipeListener is an in-memory listener: synctest cannot see through sockets.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

// Addr is a name the httptest certificate covers.
func (l *pipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}

func (l *pipeListener) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	c, s := net.Pipe()
	select {
	case l.conns <- s:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// lateEOFBody delays every read after the first, so a forwarding node is still
// checking the request body for EOF when the peer's response arrives.
type lateEOFBody struct {
	io.ReadCloser
	started bool
}

func (b *lateEOFBody) Read(p []byte) (int, error) {
	if b.started {
		time.Sleep(execTestTimeout / 5)
	}
	b.started = true
	return b.ReadCloser.Read(p)
}

type execRuntime struct {
	*mockRuntime
	exec func(ctx context.Context, stdout, stderr io.Writer) (int, error)
}

func (r *execRuntime) ExecStream(ctx context.Context, _ string, _ []string, stdout, stderr io.Writer) (int, error) {
	return r.exec(ctx, stdout, stderr)
}

// quiet waits without output, as a silent command does. It ends early when
// the request is cancelled, which is when the real runtime kills the process.
func quiet(ctx context.Context) error {
	select {
	case <-time.After(execTestQuiet):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// execNode serves the VM routes with a running VM named "box" (unless exec is nil).
func execNode(t *testing.T, http2 bool, fwd httpapi.VMPeerResolver, exec func(context.Context, io.Writer, io.Writer) (int, error)) *httptest.Server {
	t.Helper()
	return execNodeOn(t, http2, fwd, &execRuntime{newMockRuntime(), exec}, exec != nil, domain.DefaultExecLimits())
}

// execNodeOn serves the VM routes on rt, with a running VM named "box" if hasBox.
func execNodeOn(t *testing.T, http2 bool, fwd httpapi.VMPeerResolver, rt domain.Runtime, hasBox bool, limits domain.ExecLimits) *httptest.Server {
	t.Helper()
	svc := app.NewVMService(newMockStore(), rt, &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{DefaultImage: "alpine", DefaultRuntime: "runc"}))
	svc.SetExecLimitsProvider(func(context.Context) (domain.ExecLimits, error) { return limits, nil })
	if hasBox {
		vm, err := svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "box"})
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.StartVM(context.Background(), vm.ID); err != nil {
			t.Fatal(err)
		}
	}
	health := app.NewHealthService()
	t.Cleanup(health.Stop)
	mux := http.NewServeMux()
	httpapi.RegisterVMRoutesWithForwarder(mux, svc, health, fwd)

	ln := newPipeListener()
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: mux}}
	if fwd != nil {
		srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = &lateEOFBody{ReadCloser: r.Body}
			mux.ServeHTTP(w, r)
		})
	}
	srv.Config.ReadTimeout = execTestTimeout
	srv.Config.WriteTimeout = execTestTimeout
	if http2 {
		srv.EnableHTTP2 = true
		srv.StartTLS()
	} else {
		srv.Start()
	}
	srv.Client().Transport.(*http.Transport).DialContext = ln.dial
	t.Cleanup(srv.Close)
	return srv
}

func execClient(srv *httptest.Server) *client.Client {
	hc := *srv.Client()
	hc.Timeout = execTestTimeout
	return client.New(srv.URL, client.WithHTTPClient(&hc))
}

type fixedPeer struct{ srv *httptest.Server }

func (p fixedPeer) ResolveVMPeerURL(context.Context, string) (string, error) { return p.srv.URL, nil }
func (p fixedPeer) SelfID() string                                           { return "entry" }
func (p fixedPeer) PeerTransport() http.RoundTripper                         { return p.srv.Client().Transport }

func TestExecStreamOutlivesTimeouts(t *testing.T) {
	old := sse.WriteTimeout
	sse.WriteTimeout = execTestTimeout
	t.Cleanup(func() { sse.WriteTimeout = old })

	// Silent before the first output, and again between outputs: the SSE
	// library arms its own write deadline with each event.
	exec := func(ctx context.Context, stdout, stderr io.Writer) (int, error) {
		if err := quiet(ctx); err != nil {
			return -1, err
		}
		io.WriteString(stdout, "out") //nolint:errcheck
		if err := quiet(ctx); err != nil {
			return -1, err
		}
		io.WriteString(stderr, "err") //nolint:errcheck
		return 7, nil
	}

	for _, tc := range []struct {
		name             string
		http2, forwarded bool
	}{
		{name: "http1"},
		{name: "http2", http2: true},
		{name: "http1 forwarded", forwarded: true},
		{name: "http2 forwarded", http2: true, forwarded: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := execNode(t, tc.http2, nil, exec)
				if tc.forwarded {
					srv = execNode(t, tc.http2, fixedPeer{srv}, nil)
				}
				var stdout, stderr bytes.Buffer
				code, err := execClient(srv).ExecStreamVM(context.Background(), "box", []string{"x"}, &stdout, &stderr)
				if err != nil || code != 7 {
					t.Fatalf("exit code %d, err %v; want 7, nil", code, err)
				}
				if stdout.String() != "out" || stderr.String() != "err" {
					t.Fatalf("stdout %q, stderr %q", stdout.String(), stderr.String())
				}
			})
		})
	}
}

func TestExecStreamCancelReachesRuntime(t *testing.T) {
	for _, tc := range []struct {
		name  string
		http2 bool
	}{{"http1", false}, {"http2", true}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started, killed := make(chan struct{}), make(chan struct{})
				srv := execNode(t, tc.http2, nil, func(ctx context.Context, _, _ io.Writer) (int, error) {
					close(started)
					<-ctx.Done()
					close(killed)
					return -1, ctx.Err()
				})
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				go func() {
					<-started
					cancel()
				}()
				_, err := execClient(srv).ExecStreamVM(ctx, "box", []string{"x"}, io.Discard, io.Discard)
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("err %v, want context.Canceled", err)
				}
				select {
				case <-killed:
				case <-time.After(5 * time.Second):
					t.Fatal("the command's context was not cancelled")
				}
			})
		})
	}
}
