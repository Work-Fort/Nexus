// SPDX-License-Identifier: Apache-2.0
package client

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// These tests run in synctest bubbles, without sockets, so the short timeouts
// run on a fake clock that a slow machine cannot expire.

func TestExecStreamVMIgnoresOverallTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = 50 * time.Millisecond
		var server sync.WaitGroup
		defer server.Wait()
		dial := func(context.Context, string, string) (net.Conn, error) {
			c, s := net.Pipe()
			server.Go(func() {
				defer s.Close()
				req, err := http.ReadRequest(bufio.NewReader(s))
				if err != nil {
					return
				}
				io.Copy(io.Discard, req.Body) //nolint:errcheck
				// Late headers and a late body: neither is bounded once connected.
				time.Sleep(2 * timeout)
				io.WriteString(s, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n") //nolint:errcheck
				time.Sleep(2 * timeout)
				io.WriteString(s, "event: exit\ndata: {\"exit_code\":7}\n\n") //nolint:errcheck
			})
			return c, nil
		}

		hc := &http.Client{Timeout: timeout, Transport: &http.Transport{DialContext: dial}}
		code, err := New("http://daemon.invalid", WithHTTPClient(hc)).ExecStreamVM(context.Background(), "vm", []string{"x"}, io.Discard, io.Discard)
		if err != nil || code != 7 {
			t.Fatalf("exit code %d, err %v; want 7, nil", code, err)
		}
		if hc.Timeout != timeout {
			t.Fatalf("the caller's client timeout changed to %v", hc.Timeout)
		}
	})
}

func TestExecStreamVMUnreachableFailsPromptly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		run := func(dial func(context.Context, string, string) (net.Conn, error)) error {
			hc := &http.Client{Timeout: 20 * time.Millisecond, Transport: &http.Transport{DialContext: dial}}
			defer hc.CloseIdleConnections() // the transport lets an abandoned dial run on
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
	})
}
