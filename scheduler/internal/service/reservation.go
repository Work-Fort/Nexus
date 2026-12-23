package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// keyReservation holds the main-lane reservation (a domain.Reservation as JSON). It is kept
// in the store like the pause flag, so it survives a restart of the daemon.
const keyReservation = "reservation"

// ReserveRequest is a request to reserve the main lane for an owner.
type ReserveRequest struct {
	Owner string `json:"owner"`
	// Minutes is the deadline: 1 to 1440.
	Minutes int `json:"minutes"`
	// GraceMinutes is how long the owner may have no main-lane job once its first one has
	// started: 0 to 120. nil means 5.
	GraceMinutes   *int   `json:"grace_minutes,omitempty"`
	HoldBackground bool   `json:"hold_background,omitempty"`
	Note           string `json:"note,omitempty"`
}

// ParseReserve reads a reservation request from JSON, refusing a field it does not know.
func ParseReserve(raw []byte) (ReserveRequest, error) {
	var req ReserveRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		if strings.Contains(err.Error(), "unknown field") {
			return req, fmt.Errorf("%w (%s)", domain.ErrReservationField, err.Error())
		}
		var bad *json.UnmarshalTypeError
		if errors.As(err, &bad) {
			switch bad.Field {
			case "owner":
				return req, domain.ErrReservationOwner
			case "minutes":
				return req, domain.ErrReservationMinutes
			case "grace_minutes":
				return req, domain.ErrReservationGrace
			case "note":
				return req, domain.ErrReservationNote
			}
		}
		return req, fmt.Errorf("%w (the request is not a JSON object of the right shape)", domain.ErrReservationField)
	}
	return req, nil
}

func (q ReserveRequest) validate() (grace int, err error) {
	if q.Owner == "" || !domain.ValidOwner(q.Owner) {
		return 0, domain.ErrReservationOwner
	}
	if q.Minutes < domain.MinReserveMinutes || q.Minutes > domain.MaxReserveMinutes {
		return 0, domain.ErrReservationMinutes
	}
	grace = domain.DefaultReserveGrace
	if q.GraceMinutes != nil {
		grace = *q.GraceMinutes
	}
	if grace < 0 || grace > domain.MaxReserveGrace {
		return 0, domain.ErrReservationGrace
	}
	if len(q.Note) > domain.MaxReserveNote || strings.IndexFunc(q.Note, unicode.IsControl) >= 0 {
		return 0, domain.ErrReservationNote
	}
	return grace, nil
}

// reserver keeps the reservation and ends it. The store is the only copy: every call reads
// it, so the service and both lanes of the runner agree, and a new daemon carries on from it.
type reserver struct {
	mu    sync.Mutex
	store domain.Store
	note  domain.Notifier
	rec   domain.Recorder
	topic string
	clock func() time.Time
	log   *slog.Logger
	wake  func()
}

func (v *reserver) now() time.Time {
	if v.clock != nil {
		return v.clock()
	}
	return time.Now()
}

// read returns the stored reservation, or nil.
func (v *reserver) read(ctx context.Context) (*domain.Reservation, error) {
	text, ok, err := v.store.GetSetting(ctx, keyReservation)
	if err != nil || !ok {
		return nil, err
	}
	var r domain.Reservation
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		return nil, fmt.Errorf("stored reservation: %w", err)
	}
	return &r, nil
}

func (v *reserver) write(ctx context.Context, r *domain.Reservation) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return v.store.SetSetting(ctx, keyReservation, string(b))
}

func (v *reserver) post(ctx context.Context, title string, prio int, r *domain.Reservation, extra map[string]any) {
	body := map[string]any{"owner": r.Owner, "ends_at": r.EndsAt.UTC().Format(time.RFC3339), "hold_background": r.HoldBackground}
	for k, x := range extra {
		body[k] = x
	}
	n := domain.Notification{Topic: v.topic, Title: domain.SafeTitle("nexus " + title), Priority: prio, Body: domain.SafeBody(body)}
	if v.note == nil {
		return
	}
	if err := v.note.Notify(ctx, n); err != nil {
		v.log.Warn("notification not queued", "title", n.Title, "error", err)
	}
}

// ownerBusy: the owner has a main-lane job running, pending or paused (resumable).
func (v *reserver) ownerBusy(ctx context.Context, owner string, states ...domain.JobState) (bool, error) {
	_, n, err := v.store.ListJobs(ctx, domain.JobFilter{Owner: owner, Lane: domain.LaneMain, States: states, Limit: 1})
	return n > 0, err
}

var (
	liveStates = []domain.JobState{domain.JobPending, domain.JobInstalling, domain.JobRunning, domain.JobCollecting, domain.JobRestoring, domain.JobPaused}
	runStates  = []domain.JobState{domain.JobInstalling, domain.JobRunning, domain.JobCollecting, domain.JobRestoring}
)

// create makes a reservation; one that has run out is ended first, then another may be made.
func (v *reserver) create(ctx context.Context, req ReserveRequest) (*domain.Reservation, error) {
	grace, err := req.validate()
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	cur, err := v.settleLocked(ctx)
	if err != nil {
		return nil, err
	}
	if cur != nil {
		return nil, fmt.Errorf("%w: for %s until %s; cancel it first", domain.ErrReservationActive, cur.Owner, cur.EndsAt.Local().Format("15:04"))
	}
	now := v.now().UTC()
	r := &domain.Reservation{Owner: req.Owner, Created: now, EndsAt: now.Add(time.Duration(req.Minutes) * time.Minute),
		GraceMinutes: grace, HoldBackground: req.HoldBackground, Note: req.Note}
	// A job of the owner that runs now counts as the first one: the reservation is in use.
	if r.FirstJobStarted, err = v.ownerBusy(ctx, r.Owner, runStates...); err != nil {
		return nil, err
	}
	if err := v.write(ctx, r); err != nil {
		return nil, err
	}
	v.log.Info("main lane reserved", "owner", r.Owner, "minutes", req.Minutes, "grace", grace, "hold_background", r.HoldBackground)
	v.post(ctx, "reservation for "+r.Owner+" created", 3, r, map[string]any{"minutes": req.Minutes, "grace_minutes": grace})
	v.wake()
	return r, nil
}

// cancel ends the reservation by hand; ErrNoReservation when there is none.
func (v *reserver) cancel(ctx context.Context) (*domain.Reservation, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	r, err := v.settleLocked(ctx)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, domain.ErrNoReservation
	}
	return r, v.endLocked(ctx, r, "cancelled")
}

// current returns the reservation in force, ending it first when its time has come.
func (v *reserver) current(ctx context.Context) (*domain.Reservation, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.settleLocked(ctx)
}

// jobStarted tells the reservation that a job starts in the main lane.
func (v *reserver) jobStarted(ctx context.Context, job *domain.Job) {
	if job.Spec.LaneName() != domain.LaneMain {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	r, err := v.read(ctx)
	if err != nil || r == nil || r.Owner != job.Owner || r.FirstJobStarted {
		return
	}
	r.FirstJobStarted, r.GraceEndsAt = true, nil
	if err := v.write(ctx, r); err != nil {
		v.log.Error("save reservation", "error", errText(err))
	}
}

// settleLocked ends the reservation when its deadline or its grace period has passed, and
// keeps the grace deadline up to date. It returns the reservation still in force, or nil.
func (v *reserver) settleLocked(ctx context.Context) (*domain.Reservation, error) {
	r, err := v.read(ctx)
	if err != nil || r == nil {
		return nil, err
	}
	now := v.now()
	if !r.FirstJobStarted {
		if r.FirstJobStarted, err = v.ownerBusy(ctx, r.Owner, runStates...); err != nil {
			return nil, err
		}
	}
	changed := false
	if r.FirstJobStarted {
		// The grace period runs while the owner has no job in the main lane, and starts
		// over whenever one appears (a new submit, a resume).
		busy, err := v.ownerBusy(ctx, r.Owner, liveStates...)
		if err != nil {
			return nil, err
		}
		switch {
		case busy && r.GraceEndsAt != nil:
			r.GraceEndsAt, changed = nil, true
		case !busy && r.GraceEndsAt == nil:
			t := now.UTC().Add(time.Duration(r.GraceMinutes) * time.Minute)
			r.GraceEndsAt, changed = &t, true
		}
	}
	graceDue := r.GraceEndsAt != nil && !now.Before(*r.GraceEndsAt)
	timeDue := !now.Before(r.EndsAt)
	switch {
	case graceDue && (!timeDue || r.GraceEndsAt.Before(r.EndsAt)):
		return nil, v.endLocked(ctx, r, "grace")
	case timeDue && r.FirstJobStarted:
		return nil, v.endLocked(ctx, r, "time")
	case timeDue:
		return nil, v.endLocked(ctx, r, "unused")
	}
	if changed {
		if err := v.write(ctx, r); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// endLocked removes the reservation, counts it, posts why and wakes the lanes.
func (v *reserver) endLocked(ctx context.Context, r *domain.Reservation, end string) error {
	if err := v.store.DeleteSetting(ctx, keyReservation); err != nil {
		return err
	}
	v.rec.Reservation(end)
	v.log.Info("reservation ended", "owner", r.Owner, "end", end)
	if end == "unused" {
		v.post(ctx, "reservation for "+r.Owner+" expired unused", 4, r, map[string]any{"end": end})
	} else {
		v.post(ctx, "reservation for "+r.Owner+" ended: "+end, 3, r, map[string]any{"end": end})
	}
	v.wake()
	return nil
}

// allowsOwner reports whether a job of owner may start while r is in force.
func allowsOwner(r *domain.Reservation, owner string) bool { return r == nil || r.Owner == owner }

// Reserve reserves the main lane for an owner; see domain.Reservation.
func (s *Service) Reserve(ctx context.Context, req ReserveRequest) (*domain.Reservation, error) {
	return s.resv.create(ctx, req)
}

// Unreserve cancels the reservation and returns it; ErrNoReservation when there is none.
func (s *Service) Unreserve(ctx context.Context) (*domain.Reservation, error) {
	return s.resv.cancel(ctx)
}

// Reservation returns the reservation in force, or nil.
func (s *Service) Reservation(ctx context.Context) (*domain.Reservation, error) {
	return s.resv.current(ctx)
}

// nextAllowed returns the first pending job of the lane, in run order, that the reservation
// lets start: with none in force it is the store's next job.
func (r *Runner) nextAllowed(ctx context.Context, lane, key string, rv *domain.Reservation) (*domain.Job, error) {
	if lane != domain.LaneMain {
		return r.nextStartable(ctx, lane, key, rv)
	}
	// A lease is taken only through pendingLease, which applies the rules of leases (a cluster
	// job's hold waits for the drain). A lease that arrives after pendingLease and
	// clusterHoldOf looked can still be the queue's next job when nextStartable looks; it is
	// not taken as an ordinary job: the lane looks once more, and pendingLease sees it.
	for pass := 0; ; pass++ {
		j, plain, err := r.nextMain(ctx, key, rv)
		if err != nil || !plain || j.Spec.Lease == nil {
			return j, err
		}
		if pass > 0 {
			return nil, fmt.Errorf("a lease arrived while the lane looked: %w", domain.ErrNotFound)
		}
	}
}

// nextMain is nextAllowed for the main lane. plain is true when the job is the queue's next
// one (nextStartable, firstReady), not one of the jobs and leases that go ahead of the queue.
func (r *Runner) nextMain(ctx context.Context, key string, rv *domain.Reservation) (j *domain.Job, plain bool, err error) {
	lane := domain.LaneMain
	// a job whose worker is up on the peer (the peer's lane is held for it) takes the lane at
	// this boundary, then a peer's lease, both ahead of the queue's jobs. The job goes before
	// the lease: with both roles on both machines, a lease taken first would hold the lane the
	// job needs while the job holds the other machine's lane for its own worker (README, "Both
	// roles on both machines").
	if j := r.heldClusterJob(ctx, key, rv); j != nil {
		return j, false, nil // every member holds for it
	}
	if r.wk != nil {
		if j := r.grantedWorkerJob(ctx, key, rv); j != nil {
			return j, false, nil
		}
	}
	if j := r.pendingLease(ctx, key, rv); j != nil {
		return j, false, nil
	}
	if r.policy().Cluster != nil && r.clusterHoldOf(ctx) != nil {
		// a cluster job's hold waits for this machine to drain, or holds it: the main lane
		// takes nothing else, and its next job says so
		if j, err := r.nextStartable(ctx, lane, key, rv); err == nil {
			r.holdBlocks(ctx, j)
		}
		return nil, false, fmt.Errorf("held for a cluster job: %w", domain.ErrNotFound)
	}
	j, err = r.nextStartable(ctx, lane, key, rv)
	if err == nil && ((j.Spec.Server.Worker != nil || j.Spec.ClusterJob) && needsWorker(j) || r.leaseDeferred(ctx, j)) {
		j, err = r.firstReady(ctx, lane, key, rv) // a job waiting for its lease, or a lease that waits for this machine's own job, is passed over
	}
	if err == nil && r.mainHeld(ctx, j) {
		// the next job waits for memory or for the builds to end; the jobs behind it wait too
		return nil, true, fmt.Errorf("next pending job waits (%s): %w", r.holds.of(j.ID), domain.ErrNotFound)
	}
	return j, true, err
}

// grantedWorkerJob returns the pending job whose lease was granted first, if the reservation
// lets it by.
func (r *Runner) grantedWorkerJob(ctx context.Context, key string, rv *domain.Reservation) *domain.Job {
	jobs, err := r.store.PendingInOrder(ctx, domain.LaneMain, key)
	if err != nil {
		return nil
	}
	var first *domain.Job
	for _, j := range jobs {
		if !singleWorker(j) || needsWorker(j) || (rv != nil && j.Owner != rv.Owner) || r.startBlocked(ctx, j) {
			continue
		}
		if first == nil || j.Run.Worker.AcquiredAt != nil && first.Run.Worker.AcquiredAt != nil && j.Run.Worker.AcquiredAt.Before(*first.Run.Worker.AcquiredAt) {
			first = j
		}
	}
	return first
}

// firstReady is the first pending job in the order that does not wait for a lease.
func (r *Runner) firstReady(ctx context.Context, lane, key string, rv *domain.Reservation) (*domain.Job, error) {
	jobs, err := r.store.PendingInOrder(ctx, lane, key)
	if err != nil {
		return nil, err
	}
	for _, j := range jobs {
		if needsWorker(j) || r.leaseDeferred(ctx, j) || (rv != nil && j.Owner != rv.Owner) || r.startBlocked(ctx, j) {
			continue
		}
		return j, nil
	}
	return nil, fmt.Errorf("next pending job: %w", domain.ErrNotFound)
}

// nextStartable is nextAllowedPlain, passing over the pending jobs whose start_when is not
// true: the first job of the order that may start now.
func (r *Runner) nextStartable(ctx context.Context, lane, key string, rv *domain.Reservation) (*domain.Job, error) {
	j, err := r.nextAllowedPlain(ctx, lane, key, rv)
	if err != nil || !r.startBlocked(ctx, j) {
		return j, err
	}
	jobs, err := r.store.PendingInOrder(ctx, lane, key)
	if err != nil {
		return nil, err
	}
	for _, c := range jobs {
		if (rv != nil && c.Owner != rv.Owner && (lane == domain.LaneMain || rv.HoldBackground)) || r.startBlocked(ctx, c) {
			continue
		}
		return c, nil
	}
	return nil, fmt.Errorf("next pending job: %w", domain.ErrNotFound)
}

func (r *Runner) nextAllowedPlain(ctx context.Context, lane, key string, rv *domain.Reservation) (*domain.Job, error) {
	if rv == nil || (lane != domain.LaneMain && !rv.HoldBackground) {
		return r.store.NextPending(ctx, lane, key)
	}
	jobs, err := r.store.PendingInOrder(ctx, lane, key)
	if err != nil {
		return nil, err
	}
	for _, j := range jobs {
		if j.Owner == rv.Owner {
			return j, nil
		}
	}
	return nil, fmt.Errorf("next pending job: %w", domain.ErrNotFound)
}
