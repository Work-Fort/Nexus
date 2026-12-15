// SPDX-License-Identifier: Apache-2.0
package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestExecStreamVMIgnoresOverallTimeout(t *testing.T) {
	const timeout = 50 * time.Millisecond
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Late headers and a late body: neither is bounded once connected.
		time.Sleep(2 * timeout)
		w.WriteHeader(http.StatusOK)
		http.NewResponseController(w).Flush() //nolint:errcheck
		time.Sleep(2 * timeout)
		io.WriteString(w, "event: exit\ndata: {\"exit_code\":7}\n\n") //nolint:errcheck
	}))
	defer srv.Close()

	hc := &http.Client{Timeout: timeout}
	code, err := New(srv.URL, WithHTTPClient(hc)).ExecStreamVM(context.Background(), "vm", []string{"x"}, io.Discard, io.Discard)
	if err != nil || code != 7 {
		t.Fatalf("exit code %d, err %v; want 7, nil", code, err)
	}
	if hc.Timeout != timeout {
		t.Fatalf("the caller's client timeout changed to %v", hc.Timeout)
	}
}

func TestExecStreamVMUnreachableFailsPromptly(t *testing.T) {
	run := func(dial func(context.Context, string, string) (net.Conn, error)) error {
		hc := &http.Client{Timeout: 20 * time.Millisecond, Transport: &http.Transport{DialContext: dial}}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := New("http://daemon.invalid", WithHTTPClient(hc)).ExecStreamVM(ctx, "vm", []string{"x"}, io.Discard, io.Discard)
		if ctx.Err() != nil {
			t.Fatal("the connection attempt was not bounded by the client timeout")
		}
		return err
	}

	// A host that never answers.
	err := run(func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("silent host: err %v, want a deadline error", err)
	}

	errRefused := errors.New("refused")
	err = run(func(context.Context, string, string) (net.Conn, error) { return nil, errRefused })
	if !errors.Is(err, errRefused) {
		t.Fatalf("refused: err %v", err)
	}
}
