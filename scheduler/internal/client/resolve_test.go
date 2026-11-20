package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// stubResolved is a stand-in for systemd-resolved's varlink socket: it knows the names in
// known and answers every other name with an error. It counts the questions.
func stubResolved(t *testing.T, known map[string][]int) (string, *atomic.Int32) {
	t.Helper()
	path := sockName(t)
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var asked atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				raw, err := bufio.NewReader(conn).ReadBytes(0)
				if err != nil {
					return
				}
				var req struct {
					Method     string `json:"method"`
					Parameters struct {
						Name string `json:"name"`
					} `json:"parameters"`
				}
				_ = json.Unmarshal(raw[:len(raw)-1], &req)
				asked.Add(1)
				var resp any = map[string]any{"error": "io.systemd.Resolve.DNSError", "parameters": map[string]any{"rcode": 3}}
				if addr, ok := known[req.Parameters.Name]; ok && req.Method == "io.systemd.Resolve.ResolveHostname" {
					resp = map[string]any{"parameters": map[string]any{"name": req.Parameters.Name + ".search.example",
						"addresses": []map[string]any{{"ifindex": 3, "family": 2, "address": addr}}}}
				}
				b, _ := json.Marshal(resp)
				_, _ = conn.Write(append(b, 0))
			}()
		}
	}()
	return path, &asked
}

// sockName returns an abstract socket name (Linux): a path under the test's scratch
// directory can be longer than a socket path may be.
func sockName(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf("@nexus-test-%d-%d", os.Getpid(), time.Now().UnixNano())
}

// stubGetent writes a getent stand-in that knows one name.
func stubGetent(t *testing.T, name, addr string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "getent")
	script := "#!/bin/sh\n[ \"$1\" = ahosts ] && [ \"$2\" = " + name + " ] || exit 2\nprintf '" + addr + " STREAM " + name + ".x\\n" + addr + " DGRAM\\n'\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func never(context.Context, string) ([]string, error) { return nil, errors.New("not here") }

func TestResolverAsksTheSystemFirstAndRemembers(t *testing.T) {
	sock, asked := stubResolved(t, map[string][]int{"short-name": {127, 0, 0, 1}})
	goAsked := 0
	r := &Resolver{Socket: sock, Timeout: 2 * time.Second, Fallback: func(context.Context, string) ([]string, error) {
		goAsked++
		return nil, errors.New("go's resolver does not know it")
	}}
	for range 3 {
		got, err := r.Lookup(context.Background(), "short-name")
		if err != nil || len(got) != 1 || got[0] != "127.0.0.1" {
			t.Fatalf("lookup: %v %v", got, err)
		}
	}
	if asked.Load() != 1 || goAsked != 0 {
		t.Errorf("asked resolved %d times and the fallback %d times; want 1 and 0", asked.Load(), goAsked)
	}
	if got, _ := r.Lookup(context.Background(), "192.0.2.7"); len(got) != 1 || got[0] != "192.0.2.7" || asked.Load() != 1 {
		t.Errorf("an address needs no lookup: %v", got)
	}
}

func TestResolverFallsBackStepByStep(t *testing.T) {
	sock, asked := stubResolved(t, nil) // resolved is there but does not know the name
	r := &Resolver{Socket: sock, Getent: stubGetent(t, "only-getent", "127.0.0.1"), Timeout: 2 * time.Second, Fallback: never}
	if got, err := r.Lookup(context.Background(), "only-getent"); err != nil || len(got) != 1 || got[0] != "127.0.0.1" {
		t.Fatalf("getent step: %v %v", got, err)
	}
	if asked.Load() != 1 {
		t.Errorf("resolved was asked %d times", asked.Load())
	}

	// no resolved socket, no getent: the last step answers
	r = &Resolver{Socket: filepath.Join(t.TempDir(), "missing.sock"), Getent: filepath.Join(t.TempDir(), "no-getent"), Timeout: 2 * time.Second,
		Fallback: func(_ context.Context, host string) ([]string, error) { return []string{"::1", "127.0.0.1"}, nil }}
	if got, err := r.Lookup(context.Background(), "only-go"); err != nil || strings.Join(got, " ") != "127.0.0.1 ::1" {
		t.Fatalf("last step, IPv4 first: %v %v", got, err)
	}

	// nobody knows it: a clear error, quickly
	r = &Resolver{Socket: sock, Getent: stubGetent(t, "other", "127.0.0.1"), Timeout: 2 * time.Second, Fallback: never}
	start := time.Now()
	if _, err := r.Lookup(context.Background(), "nobody-knows"); !errors.Is(err, ErrNoSuchHost) || time.Since(start) > 2*time.Second {
		t.Errorf("unknown name: %v after %v", err, time.Since(start))
	}
	if _, err := r.Lookup(context.Background(), "-oops"); !errors.Is(err, ErrNoSuchHost) {
		t.Errorf("a name that looks like an option: %v", err)
	}
}

func TestResolverStepTimeLimit(t *testing.T) {
	path := sockName(t)
	ln, err := net.Listen("unix", path) // accepts, never answers
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	r := &Resolver{Socket: path, Timeout: 200 * time.Millisecond, Fallback: func(context.Context, string) ([]string, error) { return []string{"127.0.0.1"}, nil }}
	start := time.Now()
	got, err := r.Lookup(context.Background(), "slow")
	if err != nil || got[0] != "127.0.0.1" || time.Since(start) > 2*time.Second {
		t.Errorf("a silent resolver must not hold the lookup up: %v %v after %v", got, err, time.Since(start))
	}
}

// The client reaches a daemon by a name only the system resolver knows, and says clearly
// what is wrong when it cannot.
func TestClientThroughTheSystemResolver(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"installed":"baseline"}`))
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	sock, _ := stubResolved(t, map[string][]int{"head.example.internal": {127, 0, 0, 1}})
	r := &Resolver{Socket: sock, Timeout: 2 * time.Second, Fallback: never}
	c := &Client{base: "http://head.example.internal:" + port, http: &http.Client{Transport: Transport(r)}}
	var out struct{ Installed string }
	if err := c.JSON(context.Background(), "GET", "/v1/queue", nil, &out); err != nil || out.Installed != "baseline" {
		t.Fatalf("by short name: %v %+v", err, out)
	}

	c = &Client{base: "http://no-such-name:" + port, http: &http.Client{Transport: Transport(r)}}
	start := time.Now()
	_, err := c.Do(context.Background(), "GET", "/v1/queue", nil)
	if err == nil || !strings.Contains(err.Error(), "does not resolve") || time.Since(start) > 3*time.Second {
		t.Errorf("unknown name: %v after %v", err, time.Since(start))
	}

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().String()
	_ = ln.Close()
	c = &Client{base: "http://" + closed, http: &http.Client{Transport: Transport(r)}}
	if _, err := c.Do(context.Background(), "GET", "/v1/queue", nil); err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("nothing listening: %v", err)
	}
}

func TestExplain(t *testing.T) {
	for want, err := range map[string]error{
		"does not resolve":   &net.DNSError{Err: "no such host", Name: "x", IsNotFound: true},
		"connection refused": &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)},
		"no answer in time":  context.DeadlineExceeded,
		"connection failed":  errors.New("something else"),
	} {
		if got := Explain("http://h:1", err).Error(); !strings.Contains(got, want) || !strings.Contains(got, "http://h:1") {
			t.Errorf("%v: %s", err, got)
		}
	}
}
