package service_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
	"github.com/Work-Fort/Nexus/scheduler/internal/testkit"
)

// inProc is the head's line to a peripheral that lives in the same test: the calls go straight
// to the peripheral's service, as the HTTP routes would after the address check. down makes
// the peer unreachable.
type inProc struct {
	svc  *service.Service
	down atomic.Bool
	// labels: the machine.labels each peer answers with; a peer not in it does not answer.
	labels map[string]map[string]string
	// journalFails: how many more Journal reads fail (a worker's log that cannot be read yet).
	journalFails atomic.Int32
}

func (p *inProc) err(err error) error {
	if p.down.Load() {
		return fmt.Errorf("%w: the test took the peer down", domain.ErrPeerUnreachable)
	}
	if _, ok := service.IsValidation(err); ok {
		return &domain.PeerRefusal{Status: 422, Message: err.Error()}
	}
	return err
}

func (p *inProc) RequestLease(ctx context.Context, _ string, doc json.RawMessage) (domain.LeaseStatus, error) {
	if p.down.Load() {
		return domain.LeaseStatus{}, p.err(nil)
	}
	st, err := p.svc.SubmitLease(ctx, doc)
	if err != nil {
		return domain.LeaseStatus{}, p.err(err)
	}
	return *st, nil
}

func (p *inProc) Lease(ctx context.Context, _, id string) (domain.LeaseStatus, error) {
	if p.down.Load() {
		return domain.LeaseStatus{}, p.err(nil)
	}
	st, err := p.svc.Lease(ctx, id)
	if err != nil {
		return domain.LeaseStatus{}, p.err(err)
	}
	return *st, nil
}

func (p *inProc) Heartbeat(ctx context.Context, _, id string) (domain.LeaseStatus, error) {
	if p.down.Load() {
		return domain.LeaseStatus{}, p.err(nil)
	}
	st, err := p.svc.LeaseHeartbeat(ctx, id)
	if err != nil {
		return domain.LeaseStatus{}, p.err(err)
	}
	return *st, nil
}

func (p *inProc) Release(ctx context.Context, _, id string) error {
	if p.down.Load() {
		return p.err(nil)
	}
	_, err := p.svc.LeaseRelease(ctx, id)
	if err != nil && strings.Contains(err.Error(), "not found") {
		return nil
	}
	return p.err(err)
}

func (p *inProc) Journal(ctx context.Context, _, id string) (string, error) {
	if p.down.Load() {
		return "", p.err(nil)
	}
	if p.journalFails.Add(-1) >= 0 {
		return "", domain.ErrPeerUnreachable
	}
	return p.svc.LeaseJournal(ctx, id)
}

func (p *inProc) Known(peer string) bool { return peer == "periph" }
func (p *inProc) Labels(ctx context.Context, peer string) (map[string]string, error) {
	if l, ok := p.labels[peer]; ok {
		return l, nil
	}
	return nil, domain.ErrPeerUnreachable
}

// pair is two fake machines: the head, whose engine has a worker part, and the peripheral,
// whose daemon takes a lease for the worker.
type pair struct {
	head, periph *env
	line         *inProc
}

const headEngine = "llama-rpc"

// headServer is a head job's server block: the engine, and its worker's image and flags.
func headServer(workerFlags string) string {
	return `{"engine":"llama-rpc","image_tag":"t1","flags":{"--ctx-size":"4096","--model":"fam/m-Q4.gguf"},"worker":{"image_tag":"w1","flags":` + workerFlags + `}}`
}

const headOK = `{"engine":"llama-rpc","image_tag":"t1","flags":{"--ctx-size":"4096","--model":"fam/m-Q4.gguf"},"worker":{"image_tag":"w1","flags":{"--threads":"2"}}}`

func newPair(t *testing.T) *pair {
	t.Helper()
	periph := leaseEnv(t)
	periph.cfg.MachineName = "periph"
	periph.build()
	head := engineEnv(t)
	hs := testkit.Engine()
	hs.Name, hs.Unit, hs.ContainerPort = headEngine, "nexus-llama-rpc", head.port
	hs.Publish = []string{fmt.Sprintf("127.0.0.1:%d:%d", head.port, head.port)}
	hs.Worker = &domain.WorkerLink{Peer: "periph", Engine: workerEngine, Port: periph.port}
	head.cfg.Policy.Engines[headEngine] = hs
	head.cfg.MachineName = "head"
	head.cfg.Workers = service.WorkerConfig{Poll: 40 * time.Millisecond, Heartbeat: 100 * time.Millisecond, LinkTimeout: 400 * time.Millisecond,
		Links: map[string]string{"periph": "127.0.0.1"}}
	line := &inProc{svc: periph.svc}
	head.peers = line
	head.build()
	return &pair{head: head, periph: periph, line: line}
}

// rebuildPeriph makes a new peripheral service (a config change) and points the head at it.
func (p *pair) rebuildPeriph() {
	p.periph.build()
	p.line.svc = p.periph.svc
}

func (p *pair) headJob(id, server string, extra ...string) {
	p.head.t.Helper()
	p.head.add(id, server, 5, extra...)
}

func (p *pair) logs() string {
	return "head:\n" + p.head.logs.String() + "\nperiph:\n" + p.periph.logs.String()
}

// worker is the record of a head job's lease as the service shows it (the store's own copy of
// the job holds the record as of the job's last write).
func (p *pair) worker(id string) *domain.WorkerRun {
	p.head.t.Helper()
	d, err := p.head.svc.Get(context.Background(), id)
	if err != nil {
		p.head.t.Fatal(err)
	}
	return d.Run.Worker
}

// leaseOf is the lease job on the peripheral for a head job.
func (p *pair) leaseOf(id string) *domain.Job { return p.periph.job(id + ".w") }

// A job with a worker: the lease is granted before the job starts, the worker is up on the
// peripheral (its baseline server stopped), the head's engine gets the worker's address, the
// steps run, and at the end the head's engine is stopped, the lease released, the worker
// stopped and swept, and both machines are back to their baselines.
func TestHeadJobWithAWorkerFullLifecycle(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	stopP, stopH := p.periph.startRunner(), p.head.startRunner()
	defer stopP()
	defer stopH()
	p.headJob("hj", headOK, "--spans", "3", "--sleep", "0.3")
	var seen struct {
		workerUp, periphBaselineDown, headEngine bool
		lease                                    domain.JobState
	}
	waitFor(t, "the head job to run its step", func() bool {
		if p.head.job("hj").State == domain.JobRunning && p.head.stepRunning() {
			seen.workerUp = p.periph.engineActive()
			seen.periphBaselineDown = strings.TrimSpace(p.periph.read("state")) == "inactive"
			seen.headEngine = p.head.engineActive()
			seen.lease = p.leaseOf("hj").State
			return true
		}
		return false
	})
	if !seen.workerUp || !seen.periphBaselineDown || !seen.headEngine || seen.lease != domain.JobRunning {
		t.Errorf("while the step ran: worker %v, peripheral baseline down %v, head engine %v, lease %v\n%s", seen.workerUp, seen.periphBaselineDown, seen.headEngine, seen.lease, p.logs())
	}
	p.head.waitState("hj", domain.JobDone)
	waitFor(t, "the lease to end", func() bool { return p.leaseOf("hj").State.Terminal() })
	waitFor(t, "the head to record the end of the lease", func() bool { w := p.worker("hj"); return w != nil && w.Final != nil })
	stopH()
	stopP()

	j := p.head.job("hj")
	eq(t, "outcomes", outcomes(j), domain.OutcomeOK)
	w := p.worker("hj")
	if w.State != domain.WorkerReleased || w.Peer != "periph" || w.Lease != "hj.w" || w.Holder != "head/hj" || w.AcquiredAt == nil || w.ReleasedAt == nil {
		t.Fatalf("worker record %+v", w)
	}
	if w.RenewedAt == nil || w.DurationS <= 0 || w.Transitions != 0 {
		t.Errorf("the lease's renewal fields: renewed %v, duration %d, transitions %d", w.RenewedAt, w.DurationS, w.Transitions)
	}
	if st, err := p.periph.svc.Lease(context.Background(), "hj.w"); err != nil || st.Holder != "head/hj" || st.AcquiredAt == nil || st.DurationS <= 0 || st.Transitions != 0 {
		t.Errorf("the peripheral's lease status: %+v (%v)", st, err)
	}
	if w.Final.State != "done" || w.Final.EngineStop != domain.StopClean || w.Address != fmt.Sprintf("127.0.0.1:%d", p.periph.port) {
		t.Errorf("final %+v address %q", w.Final, w.Address)
	}
	if starts := p.head.engineStarts(); len(starts) != 1 || !strings.HasSuffix(strings.Join(starts[0], " "), "--rpc "+w.Address) {
		t.Errorf("the head's engine was not given the worker: %v", starts)
	}
	if !strings.Contains(j.Run.ServerFlags, "--rpc "+w.Address) {
		t.Errorf("the record's flags: %q", j.Run.ServerFlags)
	}
	lease := p.leaseOf("hj")
	eq(t, "lease state", lease.State, domain.JobDone)
	eq(t, "lease owner", lease.Owner, "lease-head")
	if !lease.StartedAt.Before(*j.StartedAt) {
		t.Error("the worker was not up before the head's job started")
	}
	p.head.engineGone()
	p.head.assertBaseline()
	p.periph.engineGone()
	p.periph.assertBaseline()
	row := find(p.periph.usage()["main"], domain.UsageWorker, "hj.w")
	if row == nil || row.Step != "head/hj" {
		t.Errorf("the peripheral's ledger does not say a worker held the lane: %v", usageKinds(p.periph.usage()["main"]))
	}
}

// A busy peripheral: the lease queues, the head job shows that it waits for the peripheral's
// lane, and the head's own lane stays free for another job meanwhile. The job runs once the
// peripheral's job is over. The peripheral's job is held on a file, not by sleeping, so it is
// still running for as long as the test needs it, however slow the machine is.
func TestWorkerLeaseQueuesBehindABusyPeripheral(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	busyHold := holdFile(t, "busy")
	defer os.Remove(busyHold) // a failed test must not leave the tool held: stop waits for the runner
	p.periph.add("busy", ram16, 5, "--spans", "1", "--hold", busyHold)
	stopP, stopH := p.periph.startRunner(), p.head.startRunner()
	defer stopP()
	defer stopH()
	p.periph.waitState("busy", domain.JobRunning)
	p.headJob("hj", headOK, "--spans", "2")
	waitFor(t, "the lease to queue on the peripheral", func() bool { w := p.worker("hj"); return w != nil && w.Lease != "" })
	p.head.add("other", ram16, 1, "--spans", "2") // lower priority, no worker
	p.head.waitState("other", domain.JobDone)
	if st := p.head.job("hj").State; st != domain.JobPending {
		t.Fatalf("the head job is %v while the peripheral is busy", st)
	}
	w := p.worker("hj")
	if w.State != domain.WorkerWaiting || !strings.Contains(w.Position, "after its current job") {
		t.Errorf("the job says %+v", w)
	}
	if err := os.Remove(busyHold); err != nil {
		t.Fatal(err)
	}
	p.head.waitState("hj", domain.JobDone)
	if !p.periph.job("busy").FinishedAt.Before(*p.leaseOf("hj").StartedAt) {
		t.Error("the lease took the lane from the running job")
	}
	if !p.head.job("other").FinishedAt.Before(*p.head.job("hj").StartedAt) {
		t.Error("the head's lane was not free for the other job")
	}
}

// A lease that is not granted within the wait fails the job with worker_lane_timeout, and the
// lease is withdrawn.
func TestWorkerLaneTimeout(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	p.head.cfg.Workers.GrantWait = 300 * time.Millisecond
	p.head.build()
	p.periph.add("busy", ram16, 5, "--spans", "5", "--sleep", "1")
	stopP, stopH := p.periph.startRunner(), p.head.startRunner()
	defer stopP()
	defer stopH()
	p.periph.waitState("busy", domain.JobRunning)
	p.headJob("hj", headOK, "--spans", "2")
	p.head.waitState("hj", domain.JobFailed)
	eq(t, "error", p.head.job("hj").Error, domain.CodeWorkerLaneTimeout)
	waitFor(t, "the lease to be withdrawn", func() bool { return p.leaseOf("hj").State == domain.JobCancelled })
	p.periph.waitState("busy", domain.JobDone)
	if p.periph.engineCount("start") != 0 {
		t.Error("a worker was started for a lease that was withdrawn")
	}
}

// A peripheral that does not answer at the start is retried within the window, then the job
// fails with worker_unavailable; one that comes back in time gets the lease.
func TestWorkerPeerUnreachableAtStart(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	p.head.cfg.Workers.RetryWindow = 700 * time.Millisecond
	p.head.build()
	stopP, stopH := p.periph.startRunner(), p.head.startRunner()
	defer stopP()
	defer stopH()
	p.line.down.Store(true)
	p.headJob("lost", headOK, "--spans", "2")
	p.head.waitState("lost", domain.JobFailed)
	eq(t, "error", p.head.job("lost").Error, domain.CodeWorkerUnavailable)
	eq(t, "the peripheral heard nothing", len(p.periph.usage()["main"]) > 0 && p.periph.engineCount("start") == 0, true)

	// a peer that is away for less than the window
	p.headJob("back", headOK, "--spans", "2")
	waitFor(t, "the first retries", func() bool { w := p.worker("back"); return w != nil && w.Unreachable != nil })
	p.line.down.Store(false)
	p.head.waitState("back", domain.JobDone)
}

// A peripheral that refuses the lease (a flag its allowlist does not have) fails the job at once
// with worker_refused and the peripheral's words.
func TestWorkerRefused(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	stopP, stopH := p.periph.startRunner(), p.head.startRunner()
	defer stopP()
	defer stopH()
	p.headJob("bad", headServer(`{"--threads":"2","--cache":"x"}`), "--spans", "1")
	p.head.waitState("bad", domain.JobFailed)
	j := p.head.job("bad")
	eq(t, "error", j.Error, domain.CodeWorkerRefused)
	if !strings.Contains(j.Run.ErrorDetail, "--cache") {
		t.Errorf("detail %q", j.Run.ErrorDetail)
	}
	if len(p.periph.usage()["main"]) > 0 && p.periph.engineCount("start") != 0 {
		t.Error("the peripheral started something")
	}
}

// The worker dies while the job runs: the lease ends, the head's job is cancelled and ends as
// failed with worker_exited, both engines are gone and both machines are back.
func TestWorkerDiesMidJob(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	stopP, stopH := p.periph.startRunner(), p.head.startRunner()
	defer stopP()
	defer stopH()
	p.headJob("hj", headOK, "--spans", "6", "--sleep", "1")
	waitFor(t, "the step to run", func() bool { return p.head.job("hj").State == domain.JobRunning && p.head.stepRunning() })
	killWorker(t, p.periph)
	p.head.waitState("hj", domain.JobFailed)
	j := p.head.job("hj")
	eq(t, "error", j.Error, domain.CodeWorkerExited)
	waitFor(t, "the lease to settle", func() bool { w := p.worker("hj"); return w != nil && w.Final != nil })
	stopH()
	stopP()
	eq(t, "lease", p.leaseOf("hj").State, domain.JobFailed)
	p.head.engineGone()
	p.head.assertBaseline()
	p.periph.engineGone()
	p.periph.assertBaseline()
}

// The head goes away (its daemon stops sending heartbeats): the lease expires and the
// peripheral takes the worker down and restores its baseline by itself.
func TestHeadDiesLeaseExpires(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	p.periph.cfg.Workers.LeaseTTL = 800 * time.Millisecond
	p.head.cfg.Workers.LeaseTTL = 800 * time.Millisecond // too short to send (under 10 s): the peripheral's own applies
	p.head.build()
	p.rebuildPeriph()
	stopP, stopH := p.periph.startRunner(), p.head.startRunner()
	defer stopP()
	p.headJob("hj", headOK, "--spans", "6", "--sleep", "1")
	waitFor(t, "the step to run", func() bool { return p.head.job("hj").State == domain.JobRunning && p.head.stepRunning() })
	stopH() // the head's daemon is gone: no heartbeat from here on
	p.periph.waitState("hj.w", domain.JobFailed)
	stopP()
	j := p.leaseOf("hj")
	eq(t, "error", j.Error, domain.CodeLeaseExpired)
	p.periph.engineGone()
	p.periph.assertBaseline()
}

// The link is down while the control path is up: the worker answers on the peripheral but the
// head cannot reach it at the link address. The job fails cleanly with worker_link_down and
// the lease is released over the control path.
func TestLinkDownControlUp(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	p.head.cfg.Policy.Engines[headEngine].Worker.Port = testkit.FreePort(t) // nothing listens there
	p.head.build()
	stopP, stopH := p.periph.startRunner(), p.head.startRunner()
	defer stopP()
	defer stopH()
	p.headJob("hj", headOK, "--spans", "2")
	p.head.waitState("hj", domain.JobFailed)
	j := p.head.job("hj")
	eq(t, "error", j.Error, domain.CodeWorkerLink)
	if !strings.Contains(j.Run.ErrorDetail, "link") {
		t.Errorf("detail %q", j.Run.ErrorDetail)
	}
	waitFor(t, "the lease to be released", func() bool { return p.leaseOf("hj").State.Terminal() })
	waitFor(t, "the head to record it", func() bool { w := p.worker("hj"); return w != nil && w.Final != nil })
	stopH()
	stopP()
	eq(t, "lease", p.leaseOf("hj").State, domain.JobDone) // released by the head: a normal end
	eq(t, "no step ran", outcomes(j), "")
	if p.head.engineCount("start") != 0 {
		t.Error("the head's engine started without a worker to reach")
	}
	p.periph.engineGone()
	p.periph.assertBaseline()
	p.head.assertBaseline()
}

// A pending head job that is cancelled withdraws its lease; one that runs and is cancelled
// releases it.
func TestCancelReleasesTheLease(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	p.periph.add("busy", ram16, 5, "--spans", "5", "--sleep", "1")
	stopP, stopH := p.periph.startRunner(), p.head.startRunner()
	defer stopP()
	defer stopH()
	p.periph.waitState("busy", domain.JobRunning)
	p.headJob("hj", headOK, "--spans", "2")
	waitFor(t, "the lease to queue", func() bool { w := p.worker("hj"); return w != nil && w.Lease != "" })
	if _, err := p.head.svc.Cancel(context.Background(), "hj"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the lease to be withdrawn", func() bool { return p.leaseOf("hj").State == domain.JobCancelled })
	waitFor(t, "the record", func() bool { w := p.worker("hj"); return w != nil && w.Final != nil })
}

// A daemon with no such peer refuses a document with a worker.
func TestWorkerJobCannotBeSubmittedWithoutAPeer(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	p.head.peers = nil
	p.head.build()
	if _, err := p.head.svc.Submit(context.Background(), []byte(p.head.doc("nopeer", headOK, 0, "fake", "--spans", "1"))); err == nil || !strings.Contains(err.Error(), "no peer") {
		t.Errorf("submit: %v", err)
	}
}

// An engine state holds the worker part; a job names the state and may change the worker.
// The render shows the worker's address placeholder and what the peer is asked to run.
func TestEngineStateWithAWorkerAndRender(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	e := p.head
	e.setEngineState("rpc-a", `{"description":"two machines","server":`+headOK+`}`)
	res, err := e.svc.Render(context.Background(), []byte(e.doc("r1", `{"engine_state":"rpc-a","worker":{"image_tag":"w2","flags":{"--threads":"8"}}}`, 0, "fake", "--spans", "1")))
	if err != nil {
		t.Fatal(err)
	}
	if res.Worker == nil || res.Worker.ImageTag != "w2" || res.Worker.Flags["--threads"] != "8" || res.Worker.Peer != "periph" {
		t.Fatalf("worker %+v", res.Worker)
	}
	if got := strings.Join(res.Command, " "); !strings.HasSuffix(got, fmt.Sprintf("--rpc <periph>:%d", p.periph.port)) {
		t.Errorf("command %q", got)
	}
	j, err := e.svc.Submit(context.Background(), []byte(e.doc("r2", `{"engine_state":"rpc-a"}`, 0, "fake", "--spans", "1")))
	if err != nil {
		t.Fatal(err)
	}
	if j.Spec.Server.Worker == nil || j.Spec.Server.Worker.ImageTag != "w1" || j.Spec.EngineState == nil {
		t.Fatalf("spec %+v", j.Spec.Server)
	}
	// a state whose engine has no worker part refuses a worker, and one with the part needs it
	if _, err := e.svc.SetEngineState(context.Background(), "bad", []byte(`{"server":{"engine":"llama-rpc","image_tag":"t1"}}`)); err == nil || !strings.Contains(err.Error(), "server.worker: required") {
		t.Errorf("a state without its worker: %v", err)
	}
}

// peer_selector: the head's engine names its worker by labels. The peer's own labels, read from
// it, win over those of peers.list; the lease goes to the peer that matches, and its name is in
// the record.
func TestWorkerPeerSelector(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	p.head.cfg.Policy.Engines[headEngine].Worker.Peer = ""
	p.head.cfg.Policy.Engines[headEngine].Worker.PeerSelector = "role=peripheral,zone=lab"
	p.head.cfg.Workers.PeerNames = []string{"periph"}
	p.head.cfg.Workers.PeerLabels = map[string]map[string]string{"periph": {"role": "spare", "zone": "lab"}}
	p.line.labels = map[string]map[string]string{"periph": {"role": "peripheral"}}
	p.head.build()
	stopP, stopH := p.periph.startRunner(), p.head.startRunner()
	defer stopP()
	defer stopH()
	p.headJob("hs", headOK, "--spans", "2", "--sleep", "0.2")
	p.head.waitState("hs", domain.JobDone)
	if w := p.worker("hs"); w == nil || w.Peer != "periph" || w.Lease != "hs.w" {
		t.Errorf("worker record %+v", w)
	}
}

// A peer that does not answer has the labels of peers.list; none matching, or several, fails the
// job with a code of its own and says which peers there are.
func TestWorkerPeerSelectorNoneAndSeveral(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	p.head.cfg.Policy.Engines[headEngine].Worker.Peer = ""
	p.head.cfg.Workers.PeerNames = []string{"periph", "spare"}
	p.head.cfg.Workers.Links["spare"] = "127.0.0.2"
	p.head.cfg.Workers.PeerLabels = map[string]map[string]string{"periph": {"role": "peripheral"}, "spare": {"role": "peripheral", "rack": "b"}}
	for _, c := range []struct{ sel, code, detail string }{
		{"role=none", domain.CodeWorkerNoPeer, "periph [role=peripheral]"},
		{"role=peripheral", domain.CodeWorkerAmbiguousPeer, "periph, spare"},
	} {
		p.head.cfg.Policy.Engines[headEngine].Worker.PeerSelector = c.sel
		p.head.build()
		stopP, stopH := p.periph.startRunner(), p.head.startRunner()
		id := "f-" + strings.ReplaceAll(c.code, "_", "-")
		p.headJob(id, headOK, "--spans", "1")
		p.head.waitState(id, domain.JobFailed)
		j := p.head.job(id)
		eq(t, "error", j.Error, c.code)
		if !strings.Contains(j.Run.ErrorDetail, c.detail) {
			t.Errorf("%s: detail %q", c.sel, j.Run.ErrorDetail)
		}
		stopH()
		stopP()
	}
}
