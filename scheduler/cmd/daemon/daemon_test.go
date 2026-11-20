package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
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
