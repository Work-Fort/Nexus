package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/labels"
)

// The head's side of a job that runs on two machines (README, "A job on two machines").
//
// A job whose engine has a worker part (the engine's worker block, the job's server.worker)
// needs the peripheral's main lane for as long as it runs. The lane is asked for with a lease
// (lease.go) before the job starts, and the job stays pending, with the head's own lane free
// for other jobs, until the peripheral has the worker up (the lease is "granted"). A granted
// job goes first at the head's next boundary. The head renews the lease with a heartbeat for
// as long as the job lives; when the job ends the lease is released and the peripheral takes
// the worker down. Each daemon only touches its own machine.
//
// The record of a job's lease (domain.WorkerRun) is kept in the settings store under
// "worker:<job id>", written by this file only (under a lock), and shown on the job through
// workerStore: the runner rewrites a job's record often and must never overwrite it.

const keyWorker = "worker:"

// poll, heartbeat and the others are the timing of the lease, with the defaults.
func (c WorkerConfig) ttl() time.Duration {
	if c.LeaseTTL > 0 {
		return c.LeaseTTL
	}
	return domain.DefaultLeaseTTL
}

func (c WorkerConfig) beat() time.Duration {
	if c.Heartbeat > 0 {
		return c.Heartbeat
	}
	return domain.DefaultLeaseBeat
}

func (c WorkerConfig) grantWait() time.Duration {
	if c.GrantWait > 0 {
		return c.GrantWait
	}
	return domain.DefaultGrantWait
}

func (c WorkerConfig) retryWindow() time.Duration {
	if c.RetryWindow > 0 {
		return c.RetryWindow
	}
	return domain.DefaultRetryWindow
}

func (c WorkerConfig) linkTimeout() time.Duration {
	if c.LinkTimeout > 0 {
		return c.LinkTimeout
	}
	return domain.DefaultLinkTimeout
}

func (c WorkerConfig) poll() time.Duration {
	if c.Poll > 0 {
		return c.Poll
	}
	return 2 * time.Second
}

func (c WorkerConfig) releaseWait() time.Duration {
	if c.ReleaseWait > 0 {
		return c.ReleaseWait
	}
	return 20 * time.Second
}

// workerStore shows the record of a job's lease on the job and keeps a write of the job from
// replacing it.
type workerStore struct{ domain.Store }

func (w workerStore) overlay(ctx context.Context, j *domain.Job) {
	if j != nil && j.Spec.ClusterJob {
		if raw, ok, err := w.Store.GetSetting(ctx, keyHold+j.ID); err == nil && ok {
			var h domain.ClusterHold
			if json.Unmarshal([]byte(raw), &h) == nil {
				j.Run.Hold = &h
			}
		}
		return
	}
	if j == nil || j.Spec.Server.Worker == nil {
		return
	}
	if raw, ok, err := w.Store.GetSetting(ctx, keyWorker+j.ID); err == nil && ok {
		var wr domain.WorkerRun
		if json.Unmarshal([]byte(raw), &wr) == nil {
			j.Run.Worker = &wr
		}
	}
}

func (w workerStore) GetJob(ctx context.Context, id string) (*domain.Job, error) {
	j, err := w.Store.GetJob(ctx, id)
	w.overlay(ctx, j)
	return j, err
}

func (w workerStore) ListJobs(ctx context.Context, f domain.JobFilter) ([]*domain.Job, int, error) {
	jobs, n, err := w.Store.ListJobs(ctx, f)
	for _, j := range jobs {
		w.overlay(ctx, j)
	}
	return jobs, n, err
}

func (w workerStore) NextPending(ctx context.Context, lane, key string) (*domain.Job, error) {
	j, err := w.Store.NextPending(ctx, lane, key)
	w.overlay(ctx, j)
	return j, err
}

func (w workerStore) PendingInOrder(ctx context.Context, lane, key string) ([]*domain.Job, error) {
	jobs, err := w.Store.PendingInOrder(ctx, lane, key)
	for _, j := range jobs {
		w.overlay(ctx, j)
	}
	return jobs, err
}

func (w workerStore) UpdateJob(ctx context.Context, j *domain.Job) error {
	w.overlay(ctx, j)
	return w.Store.UpdateJob(ctx, j)
}

// workers is the broker of the leases a head holds.
type workers struct {
	r     *Runner
	peers domain.WorkerPeers

	mu   sync.Mutex
	beat map[string]time.Time // the last time a call to the peer renewed the lease of a job
}

func newWorkers(r *Runner, peers domain.WorkerPeers) *workers {
	return &workers{r: r, peers: peers, beat: map[string]time.Time{}}
}

var machinePartRE = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// machinePart is this machine's name as a part of a holder or an owner.
func (w *workers) machinePart() string {
	n := machinePartRE.ReplaceAllString(w.r.cfg.MachineName, "-")
	if n == "" {
		n = "head"
	}
	if len(n) > 40 {
		n = n[:40]
	}
	return n
}

func (w *workers) holder(job string) string { return w.machinePart() + "/" + job }

// leaseID is the id of the lease job on the peripheral: the head's job id with a suffix. The
// first lease of a job ends in ".w"; the one taken after a pause that yielded the server is
// ".w2", then ".w3" (the peripheral keeps each lease as a job of its own, so an id is never reused).
func leaseID(job string, transitions int) string {
	suffix := ".w"
	if transitions > 0 {
		suffix += strconv.Itoa(transitions + 1)
	}
	if len(job) > 48-len(suffix) {
		job = job[:48-len(suffix)]
	}
	return job + suffix
}

func (w *workers) load(ctx context.Context, id string) *domain.WorkerRun {
	raw, ok, err := w.r.store.GetSetting(ctx, keyWorker+id)
	if err != nil || !ok {
		return nil
	}
	var wr domain.WorkerRun
	if json.Unmarshal([]byte(raw), &wr) != nil {
		return nil
	}
	return &wr
}

// mod changes the record of a job's lease: fn gets the record (a new one when there is none)
// and says whether to save it.
func (w *workers) mod(ctx context.Context, id string, fn func(*domain.WorkerRun) bool) *domain.WorkerRun {
	w.mu.Lock()
	defer w.mu.Unlock()
	wr := w.load(ctx, id)
	if wr == nil {
		wr = &domain.WorkerRun{}
	}
	if fn(wr) {
		b, _ := json.Marshal(wr)
		if err := w.r.store.SetSetting(ctx, keyWorker+id, string(b)); err != nil {
			w.r.log.Error("the record of a job's lease could not be saved", "job", id, "error", errText(err))
		}
		w.r.changes.bump()
	}
	return wr
}

// workerOf is the record of a job's lease.
func (w *workers) workerOf(ctx context.Context, job *domain.Job) *domain.WorkerRun {
	if w == nil || !singleWorker(job) {
		return nil
	}
	return w.load(ctx, job.ID)
}

// needsWorker reports whether a pending job must wait for its lease to be granted.
func needsWorker(j *domain.Job) bool {
	if j.Spec.ClusterJob {
		return needsHolds(j) // a cluster job waits for its holds on every member instead
	}
	return j.Spec.Server.Worker != nil && (j.Run.Worker == nil || j.Run.Worker.State != domain.WorkerGranted)
}

// singleWorker reports whether a job has a worker on one peer through a lease (a two-machine
// job); a cluster job's workers come with its holds.
func singleWorker(j *domain.Job) bool { return j.Spec.Server.Worker != nil && !j.Spec.ClusterJob }

// run looks at the leases every poll: it asks for the lease of the next job that needs one,
// follows the leases that wait, renews the ones that are held and settles the ones of jobs that
// ended. It returns when ctx ends.
func (w *workers) run(ctx, work context.Context) {
	w.tick(work)
	t := time.NewTicker(w.r.cfg.Workers.poll())
	defer t.Stop()
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.tickN(work, n)
		}
	}
}

func (w *workers) tick(ctx context.Context) { w.tickN(ctx, 0) }

func (w *workers) tickN(ctx context.Context, n int) {
	r := w.r
	pending, err := r.store.PendingInOrder(ctx, domain.LaneMain, "")
	if err != nil {
		return
	}
	// A job paused with its server yielded, and asked to resume, waits for a new lease like a
	// pending job; a job paused holding its server keeps its lease and its heartbeat.
	paused, _, err := r.store.ListJobs(ctx, domain.JobFilter{Lane: domain.LaneMain, Limit: 50, States: []domain.JobState{domain.JobPaused}})
	if err != nil {
		return
	}
	var held []*domain.Job
	for _, j := range paused {
		if !singleWorker(j) || j.CancelRequested {
			continue
		}
		if yieldedPause(j) {
			if _, want, _ := r.store.GetSetting(ctx, keyJobResume+j.ID); want {
				pending = append(pending, j)
			}
		} else {
			held = append(held, j)
		}
	}
	outstanding := false
	var next *domain.Job
	for _, j := range pending {
		if !singleWorker(j) {
			continue
		}
		wr := j.Run.Worker
		switch {
		case wr == nil || wr.Lease != "" && workerOver(wr) && j.State == domain.JobPaused:
			if next == nil || domain.RunsBefore(j, next, "") {
				next = j
			}
		case wr.ReleasedAt != nil && j.State == domain.JobPaused:
			outstanding = true // the last lease is still being released
		case wr.Lease == "":
			outstanding = true
			w.request(ctx, j)
		default:
			outstanding = true
			w.follow(ctx, j)
		}
	}
	for _, j := range held {
		if wr := j.Run.Worker; wr != nil && wr.Lease != "" && !workerOver(wr) {
			outstanding = true
			w.follow(ctx, j)
		}
	}
	active, _, err := r.store.ListJobs(ctx, domain.JobFilter{Lane: domain.LaneMain, Limit: 10,
		States: []domain.JobState{domain.JobInstalling, domain.JobRunning, domain.JobCollecting, domain.JobRestoring}})
	if err == nil {
		for _, j := range active {
			if wr := j.Run.Worker; wr != nil && wr.Lease != "" && !workerOver(wr) {
				outstanding = true
				w.follow(ctx, j)
			}
		}
	}
	if next != nil && !outstanding && !r.queueHeld(ctx) {
		if rv, err := r.resv.current(ctx); err == nil && (rv == nil || rv.Owner == next.Owner) {
			w.request(ctx, next)
		}
	}
	if n%3 == 0 {
		w.settleEnded(ctx)
	}
}

// ownLaneWords says what the job whose worker is up waits for on this machine: its own lane, held
// by the job that runs now or by the lease of a peer.
func (w *workers) ownLaneWords(ctx context.Context) string {
	cur := w.r.snapshot().CurrentJob
	if cur == "" {
		return "waiting for own lane"
	}
	if j, err := w.r.store.GetJob(ctx, cur); err == nil && j.Spec.Lease != nil {
		return "waiting for own lane (held by " + holderMachine(j.Spec.Lease.Holder) + "'s lease)"
	}
	return "waiting for own lane (after its current job)"
}

// yieldedPause reports whether a paused job gave its server up.
func yieldedPause(j *domain.Job) bool {
	return j.State == domain.JobPaused && j.Run.Pause != nil && j.Run.Pause.Server == domain.ServerYield
}

// workerOver reports whether a lease needs nothing more from the head.
func workerOver(wr *domain.WorkerRun) bool {
	return wr.State == domain.WorkerReleased || wr.State == domain.WorkerFailed && wr.Final != nil
}

// request asks the peripheral for the job's lease.
func (w *workers) request(ctx context.Context, j *domain.Job) {
	set := w.r.policy().Engine(j.Spec.Server.Engine)
	if set == nil || set.Worker == nil {
		w.failPending(ctx, j, domain.CodeEngineNotConfigured, "the engine has no worker part any more")
		return
	}
	link := set.Worker
	peer := link.Peer
	if link.PeerSelector != "" {
		var ok bool
		if peer, ok = w.pickPeer(ctx, j, link.PeerSelector); !ok {
			return
		}
	}
	if !w.peers.Known(peer) {
		w.failPending(ctx, j, domain.CodeWorkerRefused, "the worker's machine, "+peer+", is not a peer of this daemon's configuration")
		return
	}
	ttlS := int(w.r.cfg.Workers.ttl() / time.Second)
	if ttlS < int(domain.MinLeaseTTL/time.Second) {
		ttlS = 0 // the peripheral's own default
	}
	// the lease after a pause that yielded the server is a new one, with an id of its own
	gen := 0
	if old := j.Run.Worker; old != nil && old.Lease != "" && workerOver(old) {
		gen = old.Transitions + 1
	}
	id, holder := leaseID(j.ID, gen), w.holder(j.ID)
	doc, err := domain.LeaseDoc(link, j.Spec.Server.Worker, id, "lease-"+w.machinePart(), holder, ttlS, gen, "")
	if err != nil {
		w.failPending(ctx, j, domain.CodeInvalidJob, err.Error())
		return
	}
	now := time.Now().UTC()
	st, err := w.peers.RequestLease(ctx, peer, doc)
	switch {
	case err == nil:
		w.mod(ctx, j.ID, func(wr *domain.WorkerRun) bool {
			if wr.Lease != "" && workerOver(wr) {
				*wr = domain.WorkerRun{Transitions: gen}
			}
			if wr.RequestedAt == nil {
				wr.RequestedAt = &now
			}
			wr.Peer, wr.Lease, wr.Holder, wr.State, wr.Unreachable = peer, id, holder, domain.WorkerWaiting, nil
			wr.Position = waitingWords(st)
			return true
		})
		w.markBeat(j.ID)
		w.r.log.Info("a lease was asked for", "job", j.ID, "peer", peer, "lease", id)
	case errors.Is(err, domain.ErrPeerRefused):
		w.failPending(ctx, j, domain.CodeWorkerRefused, err.Error())
	default: // unreachable: retry within the window
		var since time.Time
		w.mod(ctx, j.ID, func(wr *domain.WorkerRun) bool {
			if wr.Lease != "" && workerOver(wr) {
				*wr = domain.WorkerRun{Transitions: gen}
			}
			if wr.RequestedAt == nil {
				wr.RequestedAt = &now
			}
			if wr.Unreachable == nil {
				wr.Unreachable = &now
			}
			wr.Peer, wr.Holder, wr.State = peer, holder, domain.WorkerWaiting
			wr.Position = "the peer's daemon does not answer; trying again"
			since = *wr.Unreachable
			return true
		})
		if time.Since(since) > w.r.cfg.Workers.retryWindow() {
			w.failPending(ctx, j, domain.CodeWorkerUnavailable, "the peer's daemon did not answer for "+w.r.cfg.Workers.retryWindow().String()+": "+errText(err))
		}
	}
}

// pickPeer resolves a worker's peer_selector against the peers that have a link address: their
// labels in peers.list, under the labels each peer reports itself. A peer that does not answer
// has the labels of the file only. The choice of an attempt that waits for an unreachable peer is
// kept, so that the retries go to the same machine. When it fails the job is failed with
// worker_no_peer or worker_ambiguous_peer.
func (w *workers) pickPeer(ctx context.Context, j *domain.Job, selector string) (string, bool) {
	if wr := w.load(ctx, j.ID); wr != nil && wr.Peer != "" && wr.Lease == "" && wr.State == domain.WorkerWaiting {
		return wr.Peer, true
	}
	cfg := w.r.cfg.Workers
	var peers []domain.PeerLabels
	for _, name := range cfg.PeerNames {
		if cfg.Links[name] == "" {
			continue
		}
		own, err := w.peers.Labels(ctx, name)
		if err != nil {
			own = nil
		}
		peers = append(peers, domain.PeerLabels{Name: name, Labels: labels.Merge(cfg.PeerLabels[name], own)})
	}
	peer, code, detail := domain.ResolvePeer(selector, peers)
	if code != "" {
		w.failPending(ctx, j, code, detail)
		return "", false
	}
	return peer, true
}

func (w *workers) markBeat(id string) {
	w.mu.Lock()
	w.beat[id] = time.Now()
	w.mu.Unlock()
}

func (w *workers) beatDue(id string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return time.Since(w.beat[id]) >= w.r.cfg.Workers.beat()
}

// look asks the peripheral for the lease's status, with a heartbeat when one is due.
func (w *workers) look(ctx context.Context, peer, id, job string) (domain.LeaseStatus, error) {
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if w.beatDue(job) {
		st, err := w.peers.Heartbeat(c, peer, id)
		if err == nil {
			w.markBeat(job)
		}
		return st, err
	}
	return w.peers.Lease(c, peer, id)
}

// follow looks at the lease of a job that waits or runs.
func (w *workers) follow(ctx context.Context, j *domain.Job) {
	wr := w.load(ctx, j.ID)
	if wr == nil || wr.Lease == "" || wr.ReleasedAt != nil || workerOver(wr) {
		return // released (the head's own doing) or over: its end is not news
	}
	st, err := w.look(ctx, wr.Peer, wr.Lease, j.ID)
	pending := j.State == domain.JobPending || yieldedPause(j) // it waits for a lease, it does not hold one
	now := time.Now().UTC()
	switch {
	case errors.Is(err, domain.ErrNotFound):
		w.lost(ctx, j, pending, domain.CodeWorkerFailed, "the peer has no lease "+wr.Lease+" (its record was lost, or it was never made)")
	case errors.Is(err, domain.ErrPeerRefused):
		w.lost(ctx, j, pending, domain.CodeWorkerRefused, err.Error())
	case err != nil: // unreachable
		var since time.Time
		w.mod(ctx, j.ID, func(rec *domain.WorkerRun) bool {
			if rec.Unreachable == nil {
				rec.Unreachable = &now
			}
			since = *rec.Unreachable
			return true
		})
		limit := w.r.cfg.Workers.retryWindow()
		if !pending {
			limit = w.r.cfg.Workers.ttl() // by then the peripheral has ended the lease itself
		}
		if time.Since(since) > limit {
			w.lost(ctx, j, pending, domain.CodeWorkerUnavailable, "the peer's daemon did not answer for "+time.Since(since).Round(time.Second).String())
		}
	case st.Ended():
		code, detail := endedCode(st)
		w.lost(ctx, j, pending, code, detail)
	default:
		granted := st.State == domain.JobRunning.String() && st.WorkerUp
		w.mod(ctx, j.ID, func(rec *domain.WorkerRun) bool {
			rec.Unreachable, rec.RenewedAt, rec.DurationS = nil, &now, st.DurationS
			switch {
			case granted && rec.State == domain.WorkerWaiting:
				rec.State, rec.AcquiredAt, rec.Position = domain.WorkerGranted, &now, ""
				w.r.log.Info("the lease is granted: the worker answers", "job", j.ID, "peer", rec.Peer)
			case rec.State == domain.WorkerWaiting:
				rec.Position = waitingWords(st)
			case rec.State == domain.WorkerGranted && pending:
				rec.Position = w.ownLaneWords(ctx) // the worker is up; this machine's own lane is not free yet
			case rec.State == domain.WorkerGranted:
				rec.Position = ""
			}
			return true
		})
		if granted && pending && wr.State == domain.WorkerWaiting {
			w.r.wake()
		}
		if pending && !granted && time.Since(waitStart(wr)) > w.r.cfg.Workers.grantWait() {
			w.lost(ctx, j, true, domain.CodeWorkerLaneTimeout, "the peer's main lane was not free for "+w.r.cfg.Workers.grantWait().String())
		}
	}
}

func waitStart(wr *domain.WorkerRun) time.Time {
	if wr.RequestedAt != nil {
		return *wr.RequestedAt
	}
	return time.Now()
}

// waitingWords says where a lease that is not granted stands, as the job shows it.
func waitingWords(st domain.LeaseStatus) string {
	switch {
	case st.State == domain.JobPending.String() && st.Waiting != "":
		return "after " + strings.TrimPrefix(st.Waiting, "after ")
	case st.State == domain.JobPending.String():
		return "next"
	case st.State == domain.JobRunning.String():
		return "starting its worker"
	}
	return "starting its worker"
}

// endedCode maps the end of a lease the head did not ask for to the job's error.
func endedCode(st domain.LeaseStatus) (code, detail string) {
	detail = strings.TrimSpace(st.Error + " " + st.Detail)
	if st.Final != nil && st.Final.Error != "" && st.Error == "" {
		detail = st.Final.Error
	}
	switch st.Error {
	case domain.CodeEngineHealthTimeout, domain.CodeEngineExited, domain.CodeImageAbsent, domain.CodeImageMissing, domain.CodeEngineNotConfigured, domain.CodeEngineModelsDir, domain.CodeEngineCloudBroker, domain.CodeEngineNoLocalWorkloads:
		return domain.CodeWorkerFailed, "the worker did not come up on the peer: " + detail
	}
	return domain.CodeWorkerExited, "the peer ended the lease: " + detail
}

// lost ends a job whose lease is gone: a pending job fails now; a job that runs is cancelled
// and ends as failed with the code (the runner reads the record when it finishes).
func (w *workers) lost(ctx context.Context, j *domain.Job, pending bool, code, detail string) {
	w.r.log.Warn("a job's lease is gone", "job", j.ID, "error", code, "detail", detail, "pending", pending)
	if pending {
		w.failPending(ctx, j, code, detail)
		return
	}
	now := time.Now().UTC()
	applied := false
	w.mod(ctx, j.ID, func(rec *domain.WorkerRun) bool {
		if rec.State == domain.WorkerFailed || rec.ReleasedAt != nil {
			return false
		}
		applied = true
		rec.State, rec.Error, rec.Detail = domain.WorkerFailed, code, detail
		rec.Unreachable, rec.RenewedAt = nil, &now
		return true
	})
	if !applied {
		return
	}
	if err := w.r.store.RequestCancel(ctx, j.ID); err == nil {
		w.r.cancel(j.ID)
		w.r.wake()
	}
}

// failPending ends a pending job with an error before it ever started; its lease, if any, is
// released (settled later when the peer does not answer).
func (w *workers) failPending(ctx context.Context, j *domain.Job, code, detail string) {
	r := w.r
	now := time.Now().UTC()
	// the error goes on the job before its state changes, so that whoever sees it failed sees why
	fresh, err := r.store.GetJob(ctx, j.ID)
	if err != nil || (fresh.State != domain.JobPending && !yieldedPause(fresh)) {
		return
	}
	fresh.FinishedAt, fresh.Error, fresh.Run.ErrorDetail = &now, code, detail
	_ = r.store.UpdateJob(ctx, fresh)
	if err := r.fsm.fire(ctx, j.ID, domain.TriggerFail); err != nil {
		// the runner took the job, or a person cancelled it
		fresh.FinishedAt, fresh.Error, fresh.Run.ErrorDetail = nil, "", ""
		_ = r.store.UpdateJob(ctx, fresh)
		return
	}
	w.mod(ctx, j.ID, func(rec *domain.WorkerRun) bool {
		rec.State, rec.Error, rec.Detail = domain.WorkerFailed, code, detail
		return true
	})
	_ = r.store.DeleteSetting(ctx, keyJobResume+j.ID)
	r.log.Info("job finished", "job", j.ID, "state", "failed", "error", code)
	r.rec.JobFinished(domain.JobFailed.String())
	r.notify(ctx, fresh.Spec.Notify.Topic, "job failed "+j.ID, map[string]any{"job": j.ID, "state": "failed", "error": code, "error_detail": detail}, 4)
	w.release(ctx, fresh)
}

// release ends the lease of a job that is over and records what the peripheral says of it:
// how the worker stopped and its journal. It waits a short while for the peripheral to finish;
// what is not done by then is settled by the poll.
func (w *workers) release(ctx context.Context, j *domain.Job) {
	wr := w.load(ctx, j.ID)
	if wr == nil || wr.Lease == "" || workerOver(wr) || wr.State == domain.WorkerReleased {
		return
	}
	w.mod(ctx, j.ID, func(rec *domain.WorkerRun) bool {
		if rec.ReleasedAt == nil {
			now := time.Now().UTC()
			rec.ReleasedAt = &now
		}
		return true
	})
	w.settle(ctx, j, wr, 20*time.Second)
}

// releaseLeaseEarly ends the lease as soon as the job's work is over: the peripheral starts taking
// the worker down, and the head records the lease's end (the state, the peripheral's account and
// the log line) while the head's own engine is still stopping, which may take long. It returns
// the function that waits for that to finish; the caller calls it after the engine's stop. A
// peripheral that does not answer is retried by the poll.
func (r *Runner) releaseLeaseEarly(work context.Context, job *domain.Job) func() {
	if r.wk == nil || !singleWorker(job) {
		return func() {}
	}
	w := r.wk
	wr := w.load(work, job.ID)
	if wr == nil || wr.Lease == "" || workerOver(wr) || wr.State == domain.WorkerReleased {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.release(work, job)
	}()
	return func() { <-done }
}

// settleEnded looks at the jobs that ended with a lease that is not settled (the peer was
// away when the job ended, or the daemon stopped meanwhile) and settles them.
func (w *workers) settleEnded(ctx context.Context) {
	jobs, _, err := w.r.store.ListJobs(ctx, domain.JobFilter{Lane: domain.LaneMain, Limit: 50,
		States: []domain.JobState{domain.JobDone, domain.JobFailed, domain.JobCancelled, domain.JobPaused}})
	if err != nil {
		return
	}
	for _, j := range jobs {
		if j.State == domain.JobPaused && (!yieldedPause(j) || j.Run.Worker == nil || j.Run.Worker.ReleasedAt == nil) {
			continue // only a lease a yield released and that is not settled yet
		}
		if wr := j.Run.Worker; wr != nil && wr.Lease != "" && !workerOver(wr) && wr.State != domain.WorkerReleased {
			w.release(ctx, j)
		}
	}
}

// settle releases the lease and follows it until the peripheral reports its end (or for at
// most wait). A peripheral that does not answer is retried by the poll.
func (w *workers) settle(ctx context.Context, j *domain.Job, wr *domain.WorkerRun, wait time.Duration) {
	deadline := time.Now().Add(wait)
	for {
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := w.peers.Release(c, wr.Peer, wr.Lease)
		var st domain.LeaseStatus
		if err == nil {
			st, err = w.peers.Lease(c, wr.Peer, wr.Lease)
		}
		cancel()
		switch {
		case errors.Is(err, domain.ErrNotFound):
			w.mod(ctx, j.ID, func(rec *domain.WorkerRun) bool { w.closeRecord(rec, nil); return true })
			return
		case err == nil && st.Ended():
			w.recordFinal(ctx, j, wr, st)
			return
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return
		}
		select {
		case <-time.After(250 * time.Millisecond):
		case <-ctx.Done():
			return
		}
	}
}

// closeRecord marks a lease as over.
func (w *workers) closeRecord(rec *domain.WorkerRun, final *domain.WorkerFinal) {
	if rec.State != domain.WorkerFailed {
		rec.State = domain.WorkerReleased
	}
	if rec.ReleasedAt == nil {
		now := time.Now().UTC()
		rec.ReleasedAt = &now
	}
	rec.Final = final
	if rec.State == domain.WorkerFailed && rec.Final == nil {
		rec.Final = &domain.WorkerFinal{State: "unknown"}
	}
}

// recordFinal puts the peripheral's account of the lease on the record and saves the worker's
// journal in the job's results directory.
func (w *workers) recordFinal(ctx context.Context, j *domain.Job, wr *domain.WorkerRun, st domain.LeaseStatus) {
	final := st.Final
	if final != nil && final.JournalSaved {
		c, cancel := context.WithTimeout(ctx, 20*time.Second)
		text, err := w.peers.Journal(c, wr.Peer, wr.Lease)
		cancel()
		if err == nil {
			final.JournalLines = strings.Count(text, "\n")
			if werr := w.r.writeWorkerJournal(j, text, wr.Transitions > 0); werr != nil {
				w.r.log.Warn("the worker's journal could not be saved", "job", j.ID, "error", errText(werr))
				final.JournalSaved = false
			}
		} else {
			w.r.log.Warn("the worker's journal could not be read", "job", j.ID, "error", errText(err))
			final.JournalSaved = false
		}
	}
	w.mod(ctx, j.ID, func(rec *domain.WorkerRun) bool {
		w.closeRecord(rec, final)
		if rec.State != domain.WorkerFailed && st.Error != "" && st.Error != domain.CodeCancelled {
			rec.Error, rec.Detail = st.Error, st.Detail // the peer's lease ended with an error: the record says so
		}
		return true
	})
	w.r.log.Info("a job's lease ended", "job", j.ID, "peer", wr.Peer, "state", st.State, "stop", final.EngineStop)
	w.mu.Lock()
	delete(w.beat, j.ID)
	w.mu.Unlock()
}

// workerJournalFile is where a job keeps the journal of its worker.
const workerJournalFile = "worker-journal.log"

// writeWorkerJournal saves the journal of a lease. The journal of a job that took a second lease
// (after a pause that yielded the server) goes after the first one's.
func (r *Runner) writeWorkerJournal(j *domain.Job, text string, appendTo bool) error {
	dir := r.jobDir(j.ID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if appendTo {
		flags = os.O_WRONLY | os.O_CREATE | os.O_APPEND
		text = "\n--- the worker of the next lease: the journal of the one before ends above ---\n" + text
	}
	f, err := os.OpenFile(filepath.Join(dir, workerJournalFile), flags, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ---- the runner's part ---------------------------------------------------------------------------

// granted reports whether the job's lease is granted.
func (w *workers) granted(ctx context.Context, j *domain.Job) bool {
	wr := w.workerOf(ctx, j)
	return wr != nil && wr.State == domain.WorkerGranted
}

// workerVerdict makes a cancel that the broker asked for (the worker is gone) a failure with
// the code of the lease.
func (r *Runner) workerVerdict(work context.Context, job *domain.Job, final domain.JobState, code string) (domain.JobState, string) {
	if r.wk == nil || !singleWorker(job) || final != domain.JobCancelled {
		return final, code
	}
	if wr := r.wk.load(work, job.ID); wr != nil && wr.State == domain.WorkerFailed && wr.Error != "" {
		if job.Run.ErrorDetail == "" {
			job.Run.ErrorDetail = wr.Detail
		}
		return domain.JobFailed, wr.Error
	}
	return final, code
}

// workerReady is the head's look at its job's worker before the main engine starts: the lease is
// granted and the worker's port opens at the link address. It returns the address the engine is
// given. A link that is down is the job's failure with the lease released: the worker is the
// peripheral's to take down.
func (r *Runner) workerReady(ctx, work context.Context, job *domain.Job, set *domain.EngineSettings) (string, error) {
	if r.wk == nil || set.Worker == nil {
		return "", &domain.JobFailure{Code: domain.CodeEngineNotConfigured}
	}
	wr := r.wk.load(work, job.ID)
	if wr == nil || wr.State != domain.WorkerGranted {
		code := domain.CodeWorkerExited
		if wr != nil && wr.Error != "" {
			code = wr.Error
		}
		return "", &domain.JobFailure{Code: code}
	}
	peerName := wr.Peer
	if peerName == "" {
		peerName = set.Worker.Peer
	}
	link := r.cfg.Workers.Links[peerName]
	if link == "" || r.probe == nil {
		return "", &domain.JobFailure{Code: domain.CodeWorkerLink}
	}
	addr := set.Worker.Address(link)
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(link, fmt.Sprint(set.Worker.Port))
	}
	deadline := time.Now().Add(r.cfg.Workers.linkTimeout())
	for {
		c, cancel := context.WithTimeout(work, 3*time.Second)
		ok := r.probe.TCPOpen(c, addr)
		cancel()
		if ok {
			break
		}
		if fresh, err := r.store.GetJob(work, job.ID); err == nil && fresh.CancelRequested {
			return "", &domain.JobFailure{Code: domain.CodeCancelled}
		}
		if !time.Now().Before(deadline) {
			r.log.Error("the worker answers on its machine but not at the link address", "job", job.ID, "address", addr)
			r.wk.mod(work, job.ID, func(rec *domain.WorkerRun) bool {
				rec.Detail = "the worker's port did not open at " + addr + " within " + r.cfg.Workers.linkTimeout().String()
				return true
			})
			job.Run.ErrorDetail = "the worker's port did not open at " + addr + ": the link is down, or the worker's port is not published on it"
			return "", &domain.JobFailure{Code: domain.CodeWorkerLink}
		}
		select {
		case <-time.After(min(r.cfg.HealthPoll, time.Second)):
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	r.wk.mod(work, job.ID, func(rec *domain.WorkerRun) bool { rec.Address = addr; return true })
	return addr, nil
}

// withWorker adds the worker's address to the engine's command line.
func withWorker(argv []string, set *domain.EngineSettings, addr string) []string {
	return append(argv, set.Worker.FlagName(), addr)
}

func sortedFlagNames(m map[string]domain.FlagEdit) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
