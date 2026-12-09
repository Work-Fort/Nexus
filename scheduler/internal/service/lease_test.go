package service_test

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

const (
	workerEngine = "rpc-worker"
	workerRef    = "localhost/llamacpp-test:w1"
	workerServer = `{"engine":"rpc-worker","image_tag":"w1","flags":{"--threads":"2"}}`
)

// leaseEnv is the scratch queue as a peripheral: it has a worker engine (its health is a TCP
// connection to the mock server's port, which is where the fake machine starts the engine's
// stand-in) and takes a lease from anyone (the address check is the API's).
func leaseEnv(t *testing.T) *env {
	t.Helper()
	e := engineEnv(t)
	e.write("images", e.read("images")+workerRef+"\n")
	w := testkit.Engine()
	w.Name, w.Unit, w.Role, w.HealthPath = workerEngine, "nexus-rpc-worker", domain.EngineRoleWorker, ""
	w.ContainerPort = e.port
	w.AllowedFlags, w.ModelFlags, w.FlagRanges = []string{"--threads"}, nil, nil
	w.HealthTimeout = 5 * time.Second
	e.cfg.Policy.Engines[workerEngine] = w
	e.cfg.Workers.LeaseTTL = 5 * time.Second
	e.build()
	return e
}

func leaseDoc(id, holder string) string {
	return `{"id":"` + id + `","owner":"lease-head","steps":[],"server":` + workerServer + `,"lease":{"holder":"` + holder + `"}}`
}

func (e *env) lease(id, holder string) *domain.LeaseStatus {
	e.t.Helper()
	st, err := e.svc.SubmitLease(context.Background(), []byte(leaseDoc(id, holder)))
	if err != nil {
		e.t.Fatal(err)
	}
	return st
}

func (e *env) leaseState(id string) *domain.LeaseStatus {
	e.t.Helper()
	st, err := e.svc.Lease(context.Background(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return st
}

func (e *env) waitUp(id string) {
	e.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if e.leaseState(id).WorkerUp {
			return
		}
	}
	e.t.Fatalf("the worker of %s does not come up\n%s", id, e.logs.String())
}

// A lease takes the lane: the baseline server is stopped, the worker runs, the lane is
// recorded as "worker" with the holder, a heartbeat keeps it, and a release takes the worker
// down, verified, and brings the baseline back.
func TestLeaseHoldsTheLaneUntilReleased(t *testing.T) {
	t.Parallel()
	e := leaseEnv(t)
	stop := e.startRunner()
	defer stop()
	e.lease("h1.w", "head/h1")
	e.waitUp("h1.w")

	st := e.leaseState("h1.w")
	eq(t, "state", st.State, "running")
	eq(t, "holder", st.Holder, "head/h1")
	if !e.engineActive() || e.read("state") == "" {
		t.Error("the worker does not run")
	}
	if got := strings.TrimSpace(e.read("state")); got != "inactive" {
		t.Errorf("the baseline server runs beside the worker (state %q)", got)
	}
	if _, err := e.svc.LeaseHeartbeat(context.Background(), "h1.w"); err != nil {
		t.Fatal(err)
	}
	row := find(e.usage()["main"], domain.UsageWorker, "h1.w")
	if row == nil || row.Step != "head/h1" || row.Owner != "lease-head" {
		t.Fatalf("the ledger says %+v", e.usage()["main"])
	}
	if domain.ClassOf(row.Kind) != domain.UsageBusy {
		t.Error("worker time is busy time")
	}

	if _, err := e.svc.LeaseRelease(context.Background(), "h1.w"); err != nil {
		t.Fatal(err)
	}
	e.waitState("h1.w", domain.JobDone)
	stop()
	fin := e.leaseState("h1.w")
	if fin.Final == nil || fin.Final.State != "done" || fin.Final.EngineStop != domain.StopClean || fin.Final.Container == "" {
		t.Fatalf("final %+v", fin.Final)
	}
	e.engineGone()
	e.assertBaseline()
	assertTiled(t, e.usage())
}

// A lease nobody renews ends by itself: the worker is stopped and swept and the baseline is
// back (the head died).
func TestLeaseExpiresWithoutHeartbeats(t *testing.T) {
	t.Parallel()
	e := leaseEnv(t)
	e.cfg.Workers.LeaseTTL = 600 * time.Millisecond
	e.build()
	stop := e.startRunner()
	defer stop()
	e.lease("h2.w", "head/h2")
	e.waitState("h2.w", domain.JobFailed)
	stop()
	j := e.job("h2.w")
	eq(t, "error", j.Error, domain.CodeLeaseExpired)
	if !strings.Contains(j.Run.ErrorDetail, "head/h2") {
		t.Errorf("detail %q", j.Run.ErrorDetail)
	}
	e.engineGone()
	e.assertBaseline()
}

// Heartbeats keep a lease past its ttl.
func TestHeartbeatsRenewALease(t *testing.T) {
	t.Parallel()
	e := leaseEnv(t)
	e.cfg.Workers.LeaseTTL = 700 * time.Millisecond
	e.build()
	stop := e.startRunner()
	defer stop()
	e.lease("h3.w", "head/h3")
	e.waitUp("h3.w")
	for until := time.Now().Add(2 * time.Second); time.Now().Before(until); time.Sleep(150 * time.Millisecond) {
		if _, err := e.svc.LeaseHeartbeat(context.Background(), "h3.w"); err != nil {
			t.Fatal(err)
		}
	}
	eq(t, "state after three ttls", e.leaseState("h3.w").State, "running")
}

// A worker that dies ends the lease with worker_exited and leaves nothing behind.
func TestLeaseEndsWhenTheWorkerDies(t *testing.T) {
	t.Parallel()
	e := leaseEnv(t)
	stop := e.startRunner()
	defer stop()
	e.lease("h4.w", "head/h4")
	e.waitUp("h4.w")
	killWorker(t, e)
	e.waitState("h4.w", domain.JobFailed)
	stop()
	eq(t, "error", e.job("h4.w").Error, domain.CodeWorkerExited)
	e.engineGone()
	e.assertBaseline()
}

// killWorker is the worker's process and unit going away on their own.
func killWorker(t *testing.T, e *env) {
	t.Helper()
	pid, err := strconv.Atoi(strings.TrimSpace(e.read("mock.pid")))
	if err != nil || pid == 0 {
		t.Fatalf("no worker process: %q", e.read("mock.pid"))
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	_ = os.Remove(filepath.Join(e.fake, "engine.active"))
}

// A pending lease takes the lane at the next job boundary, ahead of jobs the queue holds,
// whatever their priority; the job that runs is left to finish.
func TestPendingLeaseGoesAheadOfTheQueue(t *testing.T) {
	t.Parallel()
	e := leaseEnv(t)
	e.add("first", ram16, 9, "--spans", "2", "--sleep", "0.4")
	e.add("high", ram16, 8, "--spans", "2")
	stop := e.startRunner()
	defer stop()
	e.waitState("first", domain.JobRunning)
	e.lease("h5.w", "head/h5")
	e.waitUp("h5.w")
	eq(t, "the job that ran first", e.job("first").State, domain.JobDone)
	eq(t, "the high-priority job waits for the lease", e.job("high").State, domain.JobPending)
	if _, err := e.svc.LeaseRelease(context.Background(), "h5.w"); err != nil {
		t.Fatal(err)
	}
	e.waitState("high", domain.JobDone)
	stop()
	eq(t, "lease ended well", e.job("h5.w").State, domain.JobDone)
	if !e.job("h5.w").FinishedAt.Before(*e.job("high").StartedAt) {
		t.Error("the lease did not come before the higher-priority job")
	}
}

// A lease whose head is silent while it waits is dropped at the boundary, not run.
func TestPendingLeaseWithoutAHeadIsDropped(t *testing.T) {
	t.Parallel()
	e := leaseEnv(t)
	e.cfg.Workers.LeaseTTL = 200 * time.Millisecond
	e.build()
	e.add("first", ram16, 5, "--spans", "2", "--sleep", "0.8")
	e.add("after", ram16, 1, "--spans", "1")
	stop := e.startRunner()
	defer stop()
	for deadline := time.Now().Add(20 * time.Second); e.job("first").State != domain.JobRunning && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
	}
	e.lease("h6.w", "head/h6")
	e.waitState("after", domain.JobDone)
	stop()
	j := e.job("h6.w")
	eq(t, "state", j.State, domain.JobCancelled)
	eq(t, "error", j.Error, domain.CodeLeaseExpired)
	if j.StartedAt != nil {
		t.Error("the dropped lease started")
	}
	if e.engineCount("start") != 0 {
		t.Error("a worker was started for a lease that was dropped")
	}
}

// A reservation of another owner goes before a lease: the lease waits until it ends.
func TestReservationGoesBeforeALease(t *testing.T) {
	t.Parallel()
	e := leaseEnv(t)
	e.reserve("alice", 30, nil)
	e.addAs("alice", "mine", 1, "--spans", "1")
	e.lease("h7.w", "head/h7")
	stop := e.startRunner()
	defer stop()
	e.waitState("mine", domain.JobDone)
	for i := 0; i < 20; i++ {
		_, _ = e.svc.LeaseHeartbeat(context.Background(), "h7.w")
		time.Sleep(25 * time.Millisecond)
	}
	eq(t, "lease under a reservation", e.leaseState("h7.w").State, "pending")
	if w := e.leaseState("h7.w").Waiting; !strings.Contains(w, "reservation") {
		t.Errorf("waiting says %q", w)
	}
	if _, err := e.svc.Unreserve(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.waitUp("h7.w")
	eq(t, "lease once the reservation is gone", e.leaseState("h7.w").State, "running")
}

// Only a peer's daemon asks for a lease: Submit refuses the document, and a queue job cannot
// name the worker engine.
func TestSubmitRefusesALease(t *testing.T) {
	t.Parallel()
	e := leaseEnv(t)
	_, err := e.svc.Submit(context.Background(), []byte(leaseDoc("x.w", "head/x")))
	if err == nil || !strings.Contains(err.Error(), "only a peer's daemon") {
		t.Fatalf("%v", err)
	}
	_, err = e.svc.Submit(context.Background(), []byte(e.doc("plain", workerServer, 0, "fake", "--spans", "1")))
	if err == nil || !strings.Contains(err.Error(), "only a peer's lease") {
		t.Fatalf("%v", err)
	}
	if _, err := e.svc.SubmitLease(context.Background(), []byte(e.doc("plain2", `"baseline"`, 0, "fake", "--spans", "1"))); err == nil {
		t.Fatal("a job is not a lease")
	}
	if _, err := e.svc.Lease(context.Background(), "gone"); err == nil {
		t.Fatal("no such lease")
	}
}

// A lease request sent twice (a lost answer) is one lease.
func TestLeaseRequestIsIdempotent(t *testing.T) {
	t.Parallel()
	e := leaseEnv(t)
	e.lease("h8.w", "head/h8")
	e.lease("h8.w", "head/h8")
	if _, err := e.svc.SubmitLease(context.Background(), []byte(leaseDoc("h8.w", "head/other"))); err == nil {
		t.Fatal("another holder may not take the id")
	}
	jobs, _, err := e.svc.List(context.Background(), domain.JobFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 {
		t.Fatalf("%d jobs", len(jobs))
	}
}
