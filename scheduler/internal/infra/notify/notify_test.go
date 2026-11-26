package notify_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"nexus/internal/client"
	"nexus/internal/domain"
	"nexus/internal/infra/notify"
	"nexus/internal/infra/sqlite"
)

var post = domain.Notification{Topic: "tests", Title: "nexus step finished j1/01", Priority: 3, Body: map[string]any{"job": "j1", "spans": 3}}

// Stamp adds the machine's name to every body, and leaves the caller's body alone.
func TestStampAddsTheMachineName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sink.jsonl")
	n := notify.Stamp(notify.NewSink(path), "strix-1")
	m := domain.Notification{Topic: "tests", Title: "t", Priority: 3, Body: map[string]any{"job": "j1"}}
	if err := n.Notify(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `machine\":\"strix-1\"`) || !strings.Contains(string(raw), `job\":\"j1\"`) {
		t.Errorf("sink line: %s", raw)
	}
	if _, has := m.Body["machine"]; has {
		t.Error("the caller's body was changed")
	}
}

// ntfyServer answers posts with status and counts them.
func ntfyServer(t *testing.T, status func() int) (addr string, got func() int) {
	t.Helper()
	var mu sync.Mutex
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := status()
		if code == http.StatusOK && r.Header.Get("Title") != "" {
			mu.Lock()
			n++
			mu.Unlock()
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String(), func() int { mu.Lock(); defer mu.Unlock(); return n }
}

// The ntfy host is often a short name that only the system's resolver completes (a search
// domain). Go's own resolver does not know it; the transport the daemon uses does.
func TestShortHostNameNeedsTheSystemResolver(t *testing.T) {
	addr, got := ntfyServer(t, func() int { return http.StatusOK })
	_, port, _ := net.SplitHostPort(addr)
	const short = "ntfy-short-name-for-test"
	base := "http://" + short + ":" + port

	err := notify.NewNtfy(base, nil).Notify(context.Background(), post)
	if err == nil {
		t.Fatal("a name nobody knows resolved with Go's resolver")
	}
	if c := notify.Cause(err); c != "name_not_resolved" {
		t.Errorf("cause = %q", c)
	}

	// a stand-in for the system resolver that knows the short name
	getent := filepath.Join(t.TempDir(), "getent")
	script := fmt.Sprintf("#!/bin/sh\n[ \"$2\" = %s ] && echo '127.0.0.1 STREAM %s' && exit 0\nexit 2\n", short, short)
	if err := os.WriteFile(getent, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	r := &client.Resolver{Socket: filepath.Join(t.TempDir(), "no.sock"), Getent: getent, Timeout: 2 * time.Second,
		Fallback: func(context.Context, string) ([]string, error) { return nil, client.ErrNoSuchHost }}
	if err := notify.NewNtfy(base, client.Transport(r)).Notify(context.Background(), post); err != nil {
		t.Fatalf("with the system resolver: %v", err)
	}
	if got() != 1 {
		t.Errorf("posts received = %d", got())
	}
}

func TestCauseIsSafeToLog(t *testing.T) {
	code := http.StatusForbidden
	addr, _ := ntfyServer(t, func() int { return code })
	err := notify.NewNtfy("http://"+addr, nil).Notify(context.Background(), post)
	if c := notify.Cause(err); c != "http_status_403" {
		t.Errorf("status: %q", c)
	}
	// nothing listens here
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	_ = ln.Close()
	err = notify.NewNtfy("http://"+dead, nil).Notify(context.Background(), post)
	if c := notify.Cause(err); c != "connection_refused" {
		t.Errorf("refused: %q (%v)", c, err)
	}
	if c := notify.Cause(err); strings.Contains(c, "127.0.0.1") || strings.Contains(c, "http") {
		t.Errorf("the cause names the host: %q", c)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	time.Sleep(time.Millisecond)
	if c := notify.Cause(notify.NewNtfy("http://"+addr, nil).Notify(ctx, post)); c != "timeout" {
		t.Errorf("timeout: %q", c)
	}
	bad := post
	bad.Title = ""
	if c := notify.Cause(notify.NewNtfy("http://"+addr, nil).Notify(context.Background(), bad)); c != "refused_bad_topic_or_title" {
		t.Errorf("refused: %q", c)
	}
	if notify.Cause(nil) != "" || notify.Cause(errors.New("something with http://host/secret")) != "error" {
		t.Error("nil and unknown errors")
	}
}

type lockedBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func TestOutboxKeepsWhatItCannotDeliver(t *testing.T) {
	store, err := sqlite.Open(filepath.Join(t.TempDir(), "nexus.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	code := http.StatusServiceUnavailable
	var mu sync.Mutex
	addr, got := ntfyServer(t, func() int { mu.Lock(); defer mu.Unlock(); return code })
	logs := &lockedBuf{}
	o := notify.NewOutbox(store.DB(), notify.NewNtfy("http://"+addr, nil), slog.New(slog.NewTextHandler(logs, nil)))
	o.MinRetry, o.MaxRetry = time.Millisecond, 2*time.Millisecond
	ctx := context.Background()
	for i := range 3 {
		n := post
		n.Title = fmt.Sprintf("nexus post %d", i)
		if err := o.Notify(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	// many more tries than the five the first version allowed: nothing is lost
	for range 12 {
		if sent := o.Flush(ctx); sent != 0 {
			t.Fatalf("delivered %d while the server refuses", sent)
		}
		time.Sleep(3 * time.Millisecond)
	}
	if n, cause := o.Waiting(ctx); n != 3 || cause != "http_status_503" {
		t.Fatalf("waiting = %d %q", n, cause)
	}
	if l := logs.String(); !strings.Contains(l, "cause=http_status_503") || strings.Contains(l, addr) || strings.Contains(l, "http://") {
		t.Errorf("the log must carry the cause and never the address:\n%s", l)
	}
	if err := o.Test(ctx, post); notify.Cause(err) != "http_status_503" {
		t.Errorf("test post: %v", err)
	}

	mu.Lock()
	code = http.StatusOK
	mu.Unlock()
	time.Sleep(3 * time.Millisecond)
	sent := 0
	for range 5 {
		sent += o.Flush(ctx)
		time.Sleep(3 * time.Millisecond)
	}
	if n, cause := o.Waiting(ctx); sent != 3 || got() != 3 || n != 0 || cause != "" {
		t.Errorf("after the server came back: sent %d, received %d, waiting %d %q", sent, got(), n, cause)
	}

	// a post older than Keep is given up, and the log says so
	mu.Lock()
	code = http.StatusServiceUnavailable
	mu.Unlock()
	o.Keep = time.Millisecond
	if err := o.Notify(ctx, post); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	o.Flush(ctx)
	if n, _ := o.Waiting(ctx); n != 0 || !strings.Contains(logs.String(), "notification dropped") {
		t.Errorf("an old post: waiting %d\n%s", n, logs.String())
	}

	// no ntfy URL: the test post says so
	none := notify.NewOutbox(store.DB(), notify.Discard{}, slog.New(slog.NewTextHandler(logs, nil)))
	if c := notify.Cause(none.Test(ctx, post)); c != "not_configured" {
		t.Errorf("not configured: %q", c)
	}
}

// A post with no body still gets the machine, and a body that already has a "machine" key
// cannot name another machine than the daemon's.
func TestStampOverridesAndFillsNilBody(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sink.jsonl")
	n := notify.Stamp(notify.NewSink(path), "head")
	for _, body := range []map[string]any{nil, {"machine": "someone-else"}} {
		if err := n.Notify(context.Background(), domain.Notification{Topic: "tests", Title: "t", Priority: 3, Body: body}); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := os.ReadFile(path)
	if strings.Count(string(raw), `machine\":\"head\"`) != 2 || strings.Contains(string(raw), "someone-else") {
		t.Errorf("sink: %s", raw)
	}
}
