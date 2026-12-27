// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func jobSpec(lease string, gen uint64, job, attempt string) BridgeSpec {
	return testSpec(lease, gen, JobBridgeKey(job), attempt)
}

// A job attempt's create-time bridge binds on the attempt's own gateway,
// reachable only from the attempt's IP, and carries no stream until both the
// device node's commit and the attempt's start; an unrelated job's address
// on the same host never reaches it.
func TestBridgeHostJobAttemptCommitActivationAndIsolation(t *testing.T) {
	h, _, fw, a := newTestBridgeHost(t, "")
	j := BridgeJob{JobID: "job-1", AttemptID: "att-1", IP: "127.0.0.6", Gateway: "127.0.0.1", NetNSPath: "/run/netns/att-1", Owner: "agent-w"}
	cancel, err := h.PrepareJob(j, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel("test done")
	a.reserved["rdl_j"] = 1
	ctx := context.Background()
	ep, err := h.Create(ctx, jobSpec("rdl_j", 1, "job-1", "att-1"), "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ep, "127.0.0.1:") {
		t.Fatalf("job bridge endpoint %q is not on the attempt's gateway", ep)
	}
	fw.mu.Lock()
	fwd := fw.allowed["rdl_j"]
	fw.mu.Unlock()
	if fwd.SrcIP != "127.0.0.6" || fwd.DstIP != "127.0.0.1" {
		t.Fatalf("firewall rule %+v does not pin the attempt's address", fwd)
	}
	if !dialRefused(t, "127.0.0.6", ep) {
		t.Fatal("stream before commit and activation")
	}
	// PATCH never proves the commit
	if _, err := h.Update(ctx, "rdl_j", 1, JobBridgeKey("job-1"), "att-1", time.Now().Add(time.Minute), "node-a"); err != nil {
		t.Fatal(err)
	}
	if !h.ActivateJob("job-1", "att-1") {
		t.Fatal("activate")
	}
	if !dialRefused(t, "127.0.0.6", ep) || a.opened.Load() != 0 {
		t.Fatal("stream after activation but before the commit")
	}
	if !h.MarkAttachCommitted("rdl_j", 1) {
		t.Fatal("commit not recorded")
	}
	// sibling job on the same host (another address) never reaches it
	if !dialRefused(t, "127.0.0.7", ep) {
		t.Fatal("an unrelated job's address reached the attempt's bridge")
	}
	if dialRefused(t, "127.0.0.6", ep) {
		t.Fatal("no traffic after commit and activation")
	}
	// a PATCH after activation still extends the started attempt's lease
	if _, err := h.Update(ctx, "rdl_j", 1, JobBridgeKey("job-1"), "att-1", time.Now().Add(time.Minute), "node-a"); err != nil {
		t.Fatalf("update of a started attempt: %v", err)
	}
	// the attempt ends: bridge down, device node told, no rebind
	h.EndJob("job-1", "att-1", "job ended")
	select {
	case got := <-a.ended:
		if !strings.HasPrefix(got, "rdl_j:") {
			t.Fatalf("ended = %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("device node not told the attempt ended")
	}
	if _, _, ok := h.Get("rdl_j"); ok {
		t.Fatal("bridge left after the attempt ended")
	}
	a.reserved["rdl_j2"] = 2
	if _, err := h.Create(ctx, jobSpec("rdl_j2", 2, "job-1", "att-1"), "node-a"); !errors.Is(err, ErrBridgeVMNotFound) {
		t.Fatalf("create for an ended attempt: %v", err)
	}
}

// Without a network namespace, addresses or a firewall, a job attempt is
// never prepared, and a create for an unprepared (or started) attempt fails
// closed: job attempts are never hot-lent.
func TestBridgeHostJobAttemptFailsClosed(t *testing.T) {
	h, _, _, a := newTestBridgeHost(t, "")
	for _, j := range []BridgeJob{
		{JobID: "j", AttemptID: "a", IP: "127.0.0.6", Gateway: "127.0.0.1"},
		{JobID: "j", AttemptID: "a", Gateway: "127.0.0.1", NetNSPath: "/run/netns/a"},
		{JobID: "j", AttemptID: "a", IP: "127.0.0.6", NetNSPath: "/run/netns/a"},
	} {
		if _, err := h.PrepareJob(j, time.Minute); !errors.Is(err, ErrBridgeJobIsolation) {
			t.Fatalf("PrepareJob(%+v) = %v, want ErrBridgeJobIsolation", j, err)
		}
	}
	noFW, err := NewBridgeHost(BridgeHostOptions{Confirm: a.confirm})
	if err != nil {
		t.Fatal(err)
	}
	defer noFW.Close()
	if _, err := noFW.PrepareJob(BridgeJob{JobID: "j", AttemptID: "a", IP: "127.0.0.6", Gateway: "127.0.0.1", NetNSPath: "/n"}, time.Minute); !errors.Is(err, ErrBridgeJobIsolation) {
		t.Fatalf("PrepareJob without a firewall = %v", err)
	}
	a.reserved["rdl_u"] = 1
	if _, err := h.Create(context.Background(), jobSpec("rdl_u", 1, "j", "a"), "node-a"); !errors.Is(err, ErrBridgeVMNotFound) {
		t.Fatalf("create for an unprepared attempt: %v", err)
	}
	// A started attempt takes no new bind (no hot-lend into a running job).
	if _, err := h.PrepareJob(BridgeJob{JobID: "j", AttemptID: "a", IP: "127.0.0.6", Gateway: "127.0.0.1", NetNSPath: "/n"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	h.ActivateJob("j", "a")
	if _, err := h.Create(context.Background(), jobSpec("rdl_u", 1, "j", "a"), "node-a"); !errors.Is(err, ErrBridgeVMNotFound) {
		t.Fatalf("create for a started attempt: %v", err)
	}
	if len(a.ended) != 0 || a.opened.Load() != 0 {
		t.Fatal("refused creates had side effects")
	}
}

// A newer attempt fences the older one; a stale attempt never binds and
// ending the old attempt never touches the new one. An expired reservation
// tears its bridges down.
func TestBridgeHostJobAttemptFencingAndExpiry(t *testing.T) {
	h, _, _, a := newTestBridgeHost(t, "")
	ctx := context.Background()
	mk := func(att string) BridgeJob {
		return BridgeJob{JobID: "job-2", AttemptID: att, IP: "127.0.0.8", Gateway: "127.0.0.1", NetNSPath: "/run/netns/" + att}
	}
	if _, err := h.PrepareJob(mk("att-1"), time.Minute); err != nil {
		t.Fatal(err)
	}
	h.ActivateJob("job-2", "att-1")
	if _, err := h.PrepareJob(mk("att-2"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if h.ActivateJob("job-2", "att-1") {
		t.Fatal("stale attempt activated")
	}
	a.reserved["rdl_s"] = 1
	if _, err := h.Create(ctx, jobSpec("rdl_s", 1, "job-2", "att-1"), "node-a"); !errors.Is(err, ErrBridgeVMInstance) {
		t.Fatalf("create for a stale attempt: %v", err)
	}
	a.reserved["rdl_n"] = 2
	if _, err := h.Create(ctx, jobSpec("rdl_n", 2, "job-2", "att-2"), "node-a"); err != nil {
		t.Fatal(err)
	}
	h.EndJob("job-2", "att-1", "old attempt ended")
	if _, _, ok := h.Get("rdl_n"); !ok {
		t.Fatal("ending the old attempt tore down the new one")
	}

	// expiry
	if _, err := h.PrepareJob(BridgeJob{JobID: "job-3", AttemptID: "x", IP: "127.0.0.9", Gateway: "127.0.0.1", NetNSPath: "/n"}, 200*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	a.reserved["rdl_e"] = 3
	if _, err := h.Create(ctx, jobSpec("rdl_e", 3, "job-3", "x"), "node-a"); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-a.ended:
		if !strings.HasPrefix(got, "rdl_e:") {
			t.Fatalf("ended = %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("expired reservation kept its bridge")
	}
	if h.ActivateJob("job-3", "x") {
		t.Fatal("expired attempt activated")
	}
}

type fakeAttemptNet struct {
	err      error
	released int
}

func (f *fakeAttemptNet) AllocateAttempt(_ context.Context, jobID, attemptID string) (string, string, string, func(), error) {
	if f.err != nil {
		return "", "", "", nil, f.err
	}
	return "127.0.0.10", "127.0.0.1", "/run/netns/" + attemptID, func() { f.released++ }, nil
}

// JobAttemptPreparer fails closed without per-attempt networking and
// releases the namespace exactly once when the attempt ends.
func TestJobAttemptPreparer(t *testing.T) {
	h, _, _, _ := newTestBridgeHost(t, "")
	if _, _, err := (&JobAttemptPreparer{Host: h}).PrepareJobAttempt(context.Background(), "j", "a", "w"); !errors.Is(err, ErrBridgeJobIsolation) {
		t.Fatalf("no network: %v", err)
	}
	if _, _, err := (&JobAttemptPreparer{Host: h, Network: &fakeAttemptNet{err: errors.New("cni down")}}).PrepareJobAttempt(context.Background(), "j", "a", "w"); !errors.Is(err, ErrBridgeJobIsolation) {
		t.Fatalf("network error: %v", err)
	}
	n := &fakeAttemptNet{}
	activate, end, err := (&JobAttemptPreparer{Host: h, Network: n}).PrepareJobAttempt(context.Background(), "j", "a", "w")
	if err != nil {
		t.Fatal(err)
	}
	if !activate() {
		t.Fatal("activate")
	}
	end("done")
	end("again")
	if n.released != 1 {
		t.Fatalf("released = %d", n.released)
	}
	if activate() {
		t.Fatal("ended attempt activated")
	}
}

// A restarted VM host (same persisted fence file) refuses to rebind a job
// attempt's bridge at a generation it already bound or tore down, even
// once the same attempt is prepared again; a prepared VM run is fenced the
// same way. A fresh generation for a fresh attempt still binds.
func TestBridgeHostRestartFencesStaleJobAttempt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fences.json")
	ctx := context.Background()
	job := BridgeJob{JobID: "job-r", AttemptID: "att-1", IP: "127.0.0.8", Gateway: "127.0.0.1", NetNSPath: "/run/netns/att-1"}
	h, _, _, a := newTestBridgeHost(t, path)
	if _, err := h.PrepareJob(job, time.Minute); err != nil {
		t.Fatal(err)
	}
	a.reserved["rdl_j"] = 5
	if _, err := h.Create(ctx, jobSpec("rdl_j", 5, "job-r", "att-1"), "node-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.PrepareVM(BridgeVM{ID: "vm-r", InstanceID: "i1", IP: "127.0.0.9", Gateway: "127.0.0.1"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	a.reserved["rdl_v"] = 6
	if _, err := h.Create(ctx, testSpec("rdl_v", 6, "vm-r", "i1"), "node-a"); err != nil {
		t.Fatal(err)
	}
	h.Close()

	h2, _, _, a2 := newTestBridgeHost(t, path)
	if _, err := h2.PrepareJob(job, time.Minute); err != nil {
		t.Fatal(err)
	}
	a2.reserved["rdl_j"] = 5
	if _, err := h2.Create(ctx, jobSpec("rdl_j", 5, "job-r", "att-1"), "node-a"); !errors.Is(err, ErrBridgeStaleGeneration) {
		t.Fatalf("stale job attempt rebind after restart: %v", err)
	}
	a2.reserved["rdl_old"] = 4
	if _, err := h2.Create(ctx, jobSpec("rdl_old", 4, "job-r", "att-1"), "node-a"); !errors.Is(err, ErrBridgeStaleGeneration) {
		t.Fatalf("older generation after restart: %v", err)
	}
	if h2.HasJobBridges("job-r", "att-1") {
		t.Fatal("stale rebind left a bridge")
	}
	if _, err := h2.PrepareVM(BridgeVM{ID: "vm-r", InstanceID: "i1", IP: "127.0.0.9", Gateway: "127.0.0.1"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	a2.reserved["rdl_v"] = 6
	if _, err := h2.Create(ctx, testSpec("rdl_v", 6, "vm-r", "i1"), "node-a"); !errors.Is(err, ErrBridgeStaleGeneration) {
		t.Fatalf("stale prepared VM rebind after restart: %v", err)
	}
	// A new attempt with a new generation binds.
	if _, err := h2.PrepareJob(BridgeJob{JobID: "job-r", AttemptID: "att-2", IP: "127.0.0.8", Gateway: "127.0.0.1", NetNSPath: "/run/netns/att-2"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	a2.reserved["rdl_j2"] = 7
	if _, err := h2.Create(ctx, jobSpec("rdl_j2", 7, "job-r", "att-2"), "node-a"); err != nil {
		t.Fatalf("fresh attempt after restart: %v", err)
	}
}
