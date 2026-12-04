package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestListenRetriesUntilTheAddressExists(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	notYet := &net.OpError{Op: "listen", Net: "tcp", Err: os.NewSyscallError("bind", syscall.EADDRNOTAVAIL)}
	calls := 0
	bind := func() (net.Listener, error) {
		if calls++; calls < 4 {
			return nil, notYet
		}
		return net.Listen("tcp", "127.0.0.1:0")
	}
	ln, err := listenWith(context.Background(), bind, "x", time.Minute, time.Millisecond, log)
	if err != nil || calls != 4 {
		t.Fatalf("after %d tries: %v", calls, err)
	}
	_ = ln.Close()

	calls = 0
	if _, err := listenWith(context.Background(), func() (net.Listener, error) { calls++; return nil, notYet }, "x", 30*time.Millisecond, time.Millisecond, log); err == nil || calls < 3 {
		t.Errorf("a missing address must fail after the wait: %v after %d tries", err, calls)
	}

	calls = 0
	inUse := &net.OpError{Op: "listen", Net: "tcp", Err: os.NewSyscallError("bind", syscall.EADDRINUSE)}
	if _, err := listenWith(context.Background(), func() (net.Listener, error) { calls++; return nil, inUse }, "x", time.Minute, time.Millisecond, log); !errors.Is(err, syscall.EADDRINUSE) || calls != 1 {
		t.Errorf("a port in use must fail at once: %v after %d tries", err, calls)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := listenWith(ctx, func() (net.Listener, error) { return nil, notYet }, "x", time.Minute, time.Hour, log); err == nil {
		t.Error("a stop while waiting must end the wait")
	}
}

// Every listen address is bound and one server answers on each.
func TestServesOnEveryListenAddress(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	lns, err := listenAll(context.Background(), []string{"127.0.0.1:0", "127.0.0.1:0"}, bindTCP, time.Minute, time.Millisecond, log)
	if err != nil || len(lns) != 2 {
		t.Fatalf("bind: %v %v", lns, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	errs := serveAll(srv, lns)
	client := &http.Client{Timeout: 5 * time.Second}
	for _, ln := range lns {
		resp, err := client.Get("http://" + ln.Addr().String() + "/health")
		if err != nil {
			t.Fatalf("%s: %v", ln.Addr(), err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: %d", ln.Addr(), resp.StatusCode)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	for range lns {
		if err := <-errs; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve after shutdown: %v", err)
		}
	}
	for _, ln := range lns {
		if c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second); err == nil {
			_ = c.Close()
			t.Errorf("%s still accepts after shutdown", ln.Addr())
		}
	}
}

// When a later address fails, start-up fails naming it and the addresses already bound are closed.
func TestListenFailureClosesTheBoundAddresses(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	notYet := &net.OpError{Op: "listen", Net: "tcp", Err: os.NewSyscallError("bind", syscall.EADDRNOTAVAIL)}
	inUse := &net.OpError{Op: "listen", Net: "tcp", Err: os.NewSyscallError("bind", syscall.EADDRINUSE)}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		fail error
		wait time.Duration
	}{
		{"in use", context.Background(), inUse, time.Minute},
		{"never up", context.Background(), notYet, -time.Second}, // the wait is already over: no retry
		{"stopped while waiting", cancelled, notYet, time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var first net.Listener
			bind := func(addr string) (net.Listener, error) {
				if addr == "192.0.2.1:8377" {
					return nil, tc.fail
				}
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				first = ln
				return ln, err
			}
			lns, err := listenAll(tc.ctx, []string{"127.0.0.1:0", "192.0.2.1:8377"}, bind, tc.wait, time.Hour, log)
			if err == nil || lns != nil || !strings.Contains(err.Error(), "listen on 192.0.2.1:8377") {
				t.Fatalf("want an error naming the second address: %v %v", lns, err)
			}
			if first == nil {
				t.Fatal("the first address was not bound")
			}
			if _, err := first.Accept(); !errors.Is(err, net.ErrClosed) {
				t.Errorf("the first listener is still open: %v", err)
			}
		})
	}
}
