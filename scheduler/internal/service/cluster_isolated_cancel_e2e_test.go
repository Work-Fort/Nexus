// SPDX-License-Identifier: Apache-2.0

package service_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// POST /v1/jobs/{id}/cancel while the released workload has an inference stream open: the grant
// and the listener are revoked and the stream closed before the task is killed, the job ends
// cancelled and job.finished carries the head job's own id.
func TestIsolatedCancelClosesOpenInferenceStream(t *testing.T) {
	t.Parallel()
	inBothModes(t, testCancelClosesOpenInferenceStream)
}

func testCancelClosesOpenInferenceStream(t *testing.T, h *harnessE2E) {
	ctx := context.Background()
	const id = "cancel-live"
	memberID := domain.IsolatedMemberJobID("head-1", id, 1, 1)

	closed := make(chan struct{}) // the guest saw its stream end
	killed := make(chan struct{})
	var once sync.Once
	var atKill []string // what was still open at the first kill
	h.host.rt.mu.Lock()
	h.host.rt.onKill = func() {
		once.Do(func() {
			var state string
			if err := h.memStore.DB().QueryRowContext(ctx, "SELECT state FROM isolated_channel_grants WHERE member_job_id = ?", memberID).
				Scan(&state); err != nil || state != string(domain.ChannelGrantRevoked) {
				atKill = append(atKill, fmt.Sprintf("grant %q (%v)", state, err))
			}
			// Not a bare dial: a process that another test is forking holds a copy of the closed
			// socket until it execs, and the kernel still connects to that.
			if !h.lnClosed.Load() {
				atKill = append(atKill, "listener")
			}
			if code := e2eRequest(t, h.guest(), `{"model":"small","max_tokens":10,"messages":[]}`); code != 0 {
				atKill = append(atKill, fmt.Sprintf("channel (answered %d)", code))
			}
			select {
			case <-closed:
			case <-time.After(5 * time.Second):
				atKill = append(atKill, "stream")
			}
			close(killed)
		})
	}
	h.host.rt.onWait = func() { // the workload: opens a stream and reads it until it is cut
		defer close(closed)
		c, err := net.DialTimeout("tcp", h.guest(), 2*time.Second)
		if err != nil {
			t.Errorf("guest: %v", err)
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		body := `{"model":"small","max_tokens":10,"stream":true,"messages":[]}`
		_, _ = fmt.Fprintf(c, "POST /v1/chat/completions HTTP/1.1\r\nHost: vsock.local\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Errorf("guest stream: %v %v", resp, err)
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	h.host.rt.mu.Unlock()

	h.submit(id, inferenceWorkload)
	select {
	case <-h.streaming:
	case <-time.After(20 * time.Second):
		t.Fatal("no stream was opened")
	}
	if code, b := h.do(http.MethodPost, "/v1/jobs/"+id+"/cancel", "bob", ""); code != http.StatusForbidden {
		t.Fatalf("cancel by another caller: %d %s", code, b)
	}
	select {
	case <-closed:
		t.Fatal("a refused cancel closed the stream")
	case <-time.After(50 * time.Millisecond):
	}

	code, b := h.do(http.MethodPost, "/v1/jobs/"+id+"/cancel", "alice", "")
	if code != http.StatusOK || !strings.Contains(string(b), `"`+id+`"`) {
		t.Fatalf("cancel: %d %s", code, b)
	}
	// The answer comes after the member has cut the stream and killed the task.
	select {
	case <-killed:
	default:
		t.Fatal("cancel answered before the sandbox was killed")
	}
	if len(atKill) != 0 {
		t.Fatalf("still open when the task was killed: %v", atKill)
	}

	if f := h.finished(id, 1); f.GetState() != "cancelled" || f.GetJobId() != id {
		t.Fatalf("job.finished: %v", f)
	}
	if j, body := h.read(id, "alice"); j.GetId() != id || j.GetState() != "cancelled" || j.GetSinkReceipt() != nil {
		t.Fatalf("after the cancel: %s", body)
	}
	if code, b := h.do(http.MethodPost, "/v1/jobs/"+id+"/cancel", "alice", ""); code != http.StatusConflict {
		t.Fatalf("cancel of a finished job: %d %s", code, b)
	}
	h.host.rt.mu.Lock()
	live := len(h.host.rt.live)
	h.host.rt.mu.Unlock()
	if live != 0 || h.sandboxes() != 1 {
		t.Fatalf("%d sandboxes left, %d started", live, h.sandboxes())
	}
	if evs, _ := h.events.of(id); len(evs) != 1 {
		t.Fatalf("%d job.finished events", len(evs))
	}
	h.noOrdinaryJobs()
}

// A cancel that was recorded but never reached the member (the head stopped, or the member could
// not be reached) is sent again by the head loop until the attempt has ended.
func TestIsolatedCancelIsSentAgain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarnessE2E(t)
	const id = "cancel-lost"
	running, stop := make(chan struct{}), make(chan struct{})
	var begin, end sync.Once
	h.host.rt.mu.Lock()
	h.host.rt.onWait = func() {
		begin.Do(func() { close(running) })
		select {
		case <-stop:
		case <-time.After(20 * time.Second):
			t.Error("the workload was never killed")
		}
	}
	h.host.rt.onKill = func() { end.Do(func() { close(stop) }) }
	h.host.rt.mu.Unlock()
	h.submit(id, offlineWorkload)
	select {
	case <-running:
	case <-time.After(20 * time.Second):
		t.Fatal("not started")
	}
	for try := 0; ; try++ { // the head loop moves the version on meanwhile
		in, err := h.headStore.(service.IsolatedHeadStore).IsolatedHeadIntent(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		next := in
		next.CancelRequested = true
		next.Version++
		err = h.headStore.(service.IsolatedHeadStore).CASIsolatedHeadIntent(ctx, id, in, next)
		if err == nil {
			break
		}
		if try == 100 {
			t.Fatal(err)
		}
	}
	if f := h.finished(id, 1); f.GetState() != "cancelled" {
		t.Fatalf("job.finished: %v", f)
	}
}
