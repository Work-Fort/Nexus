// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2/sse"

	"github.com/Work-Fort/Nexus/client"
	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
)

const (
	// execTestTimeout is every client and server timeout in these tests;
	// execTestQuiet is how long a command stays silent, well past it.
	execTestTimeout = 50 * time.Millisecond
	execTestQuiet   = 250 * time.Millisecond
)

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
	svc := app.NewVMService(newMockStore(), &execRuntime{newMockRuntime(), exec}, &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{DefaultImage: "alpine", DefaultRuntime: "runc"}))
	if exec != nil {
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

	srv := httptest.NewUnstartedServer(mux)
	srv.Config.ReadTimeout = execTestTimeout
	srv.Config.WriteTimeout = execTestTimeout
	if http2 {
		srv.EnableHTTP2 = true
		srv.StartTLS()
	} else {
		srv.Start()
	}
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
	}
}

func TestExecStreamCancelReachesRuntime(t *testing.T) {
	for _, tc := range []struct {
		name  string
		http2 bool
	}{{"http1", false}, {"http2", true}} {
		t.Run(tc.name, func(t *testing.T) {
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
	}
}
