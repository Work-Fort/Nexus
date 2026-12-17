// SPDX-License-Identifier: Apache-2.0
package client

import (
	"bufio"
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

	commonv1 "github.com/Work-Fort/Proto/gen/go/workfort/common/v1"
	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"github.com/Work-Fort/Proto/wire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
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

// WatchVMEvents decodes the workfort.nexus.v1.VmEvent frames of the events
// stream, the fields older daemons send and the newer ones alike, and the
// event it decodes encodes back to the same message.
func TestWatchVMEventsDecodesVmEvent(t *testing.T) {
	at := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	drain := at.Add(30 * time.Second)
	sent := &nexusv1.VmEvent{
		Meta: &commonv1.EventMeta{Source: "nexus", Subject: "vm1"},
		Type: "draining", VmId: "vm1", VmName: "web", NodeId: "node-a", Owner: "alice", RunsAs: "svc",
		State: "running", ExitCode: proto.Int32(0), Reason: "stopped", Timestamp: timestamppb.New(at),
		DrainDeadline: timestamppb.New(drain), Tags: []string{"a", "b"},
	}
	data, err := wire.Marshal(sent)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/vms/events" || r.URL.Query().Get("owner") != "alice" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "event: draining\ndata: "+string(data)+"\n\n") //nolint:errcheck
	}))
	defer srv.Close()

	var got []VMEvent
	err = New(srv.URL).WatchVMEvents(context.Background(), VMEventsFilter{Owner: "alice"}, func(ev VMEvent) error {
		got = append(got, ev)
		return nil
	})
	if err != nil || len(got) != 1 {
		t.Fatalf("events %+v, err %v", got, err)
	}
	ev := got[0]
	if ev.Type != "draining" || ev.VMID != "vm1" || ev.VMName != "web" || ev.NodeID != "node-a" || ev.Owner != "alice" ||
		ev.RunsAs != "svc" || ev.State != "running" || ev.ExitCode == nil || *ev.ExitCode != 0 || ev.Reason != "stopped" ||
		ev.Timestamp != "2026-12-17T10:00:00Z" || ev.DrainDeadline != "2026-12-17T10:00:30Z" || len(ev.Tags) != 2 {
		t.Fatalf("decoded %+v", ev)
	}

	var back nexusv1.VmEvent
	if err := wire.Unmarshal(data, &back); err != nil || !proto.Equal(&back, sent) {
		t.Fatalf("round trip %v, err %v", &back, err)
	}
}
