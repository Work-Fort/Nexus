package service

import (
	"context"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Occupant says what a lane is doing from now on: the kind of interval, and whose it is.
type Occupant struct {
	Kind         string
	JobID        string
	Owner        string
	Step         string
	Tool         string
	JobKind      string
	KindSource   string
	ServerKind   string // baseline, state, variant, stopped, engine, any
	ServerDetail string // the state's or the engine's name, a variant's short key
}

// same reports whether the interval already says what o says.
func (o Occupant) same(iv *domain.UsageInterval) bool {
	return iv.Kind == o.Kind && iv.JobID == o.JobID && iv.Step == o.Step && iv.Tool == o.Tool && iv.Owner == o.Owner &&
		iv.JobKind == o.JobKind && iv.ServerKind == o.ServerKind && iv.ServerDetail == o.ServerDetail
}

func (o Occupant) interval() domain.UsageInterval {
	return domain.UsageInterval{Kind: o.Kind, JobID: o.JobID, Owner: o.Owner, Step: o.Step, Tool: o.Tool, JobKind: o.JobKind,
		KindSource: o.KindSource, ServerKind: o.ServerKind, ServerDetail: o.ServerDetail, Source: domain.UsageSourceLive}
}

// Ledger records, as they happen, the intervals during which each lane of the machine was
// busy, idle or not watched. A lane's intervals tile time: a change closes the open interval
// and opens the next one at the same instant, in one transaction. Nothing here fails a job:
// a write that fails is logged, and the next change tries again.
type Ledger struct {
	store   domain.UsageStore
	machine string
	now     func() time.Time
	log     *slog.Logger

	mu sync.Mutex
	// born: the lanes this daemon watches that have no interval yet, with the instant the
	// daemon started. A lane's first interval begins there, so the time between the start
	// and the first thing the runner knows of the lane belongs to what that turns out to be.
	born     map[domain.UsageLane]int64
	open     map[domain.UsageLane]*domain.UsageInterval
	lastDown map[domain.UsageLane]*domain.UsageInterval
	stopped  bool
	// onClose is called, with the ledger's lock held, for every interval a change closes.
	onClose func(domain.UsageInterval)
	// adopt: lanes whose backfilled history ends at an instant (startup, before Start): the
	// lane's first live interval begins there, so the history and the live record meet.
	adopt map[domain.UsageLane]int64
	// energy reads the machine's energy counter at every change (nil: no energy is recorded).
	energy *energySampler
}

func newLedger(store domain.UsageStore, machine string, now func() time.Time, log *slog.Logger) *Ledger {
	if now == nil {
		now = time.Now
	}
	return &Ledger{store: store, machine: machine, now: now, log: log, open: map[domain.UsageLane]*domain.UsageInterval{}, born: map[domain.UsageLane]int64{},
		lastDown: map[domain.UsageLane]*domain.UsageInterval{}}
}

func (l *Ledger) nowMS() int64 { return l.now().UnixMilli() }

// Main and Slot name the lanes.
func (l *Ledger) mainLane() domain.UsageLane {
	return domain.UsageLane{Machine: l.machine, Lane: domain.UsageMainLane}
}
func (l *Ledger) slotLane(n int) domain.UsageLane {
	return domain.UsageLane{Machine: l.machine, Lane: domain.LaneBackground, Slot: n}
}

// slotLaneOf is slot n of a lane beside the main one (background or build).
func (l *Ledger) slotLaneOf(lane string, n int) domain.UsageLane {
	return domain.UsageLane{Machine: l.machine, Lane: lane, Slot: n}
}

// lanes lists the lanes of this daemon's configuration: the main lane, each background slot
// and each build slot.
func (l *Ledger) lanes(slots int, buildSlots ...int) []domain.UsageLane {
	out := []domain.UsageLane{l.mainLane()}
	for n := 1; n <= slots; n++ {
		out = append(out, l.slotLane(n))
	}
	for _, bs := range buildSlots {
		for n := 1; n <= bs; n++ {
			out = append(out, l.slotLaneOf(domain.LaneBuild, n))
		}
	}
	return out
}

func downFrom(src domain.UsageInterval, source, reason string, approx bool) domain.UsageInterval {
	return domain.UsageInterval{Kind: domain.UsageDaemonDown, JobID: src.JobID, Owner: src.Owner, Step: src.Step, Tool: src.Tool,
		JobKind: src.JobKind, KindSource: src.KindSource, Source: source, Approx: approx, ApproxReason: reason}
}

// Start reads what an earlier daemon left and opens the lanes. It runs before anything else
// of the runner: an interval an earlier daemon left open is closed (at its clean stop, or
// at the last heartbeat after a crash, marked approximate), the time between then and now
// is recorded as daemon_down, and each lane starts an interval at the same instant.
func (l *Ledger) Start(ctx context.Context, slots int, buildSlots ...int) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stopped = false
	now := l.nowMS()
	hb, err := l.store.UsageLastHeartbeat(ctx)
	if err != nil {
		l.log.Error("usage ledger: read the heartbeat", "error", errText(err))
	}
	open, err := l.store.UsageOpen(ctx, l.machine)
	if err != nil {
		l.log.Error("usage ledger: read the open intervals", "error", errText(err))
	}
	for _, iv := range open {
		lane := iv.LaneKey()
		if iv.Kind == domain.UsageDaemonDown {
			// the earlier daemon stopped cleanly: its down interval ends now, exactly
			end := max(now, iv.StartMS)
			if err := l.store.UsageClose(ctx, iv.ID, end, iv.Source, iv.Approx, iv.ApproxReason); err != nil {
				l.log.Error("usage ledger: close the down interval", "error", errText(err))
				continue
			}
			iv.EndMS = &end
			l.lastDown[lane] = &iv
			continue
		}
		// a crash, or a kill: the daemon did not close this interval. It ended at the last
		// heartbeat or later; the heartbeat is the last time it is known to have been alive.
		end := min(max(hb, iv.StartMS), max(now, iv.StartMS))
		if err := l.store.UsageClose(ctx, iv.ID, end, domain.UsageSourceRecovered, true,
			"the daemon stopped without closing this interval; its end is the last heartbeat"); err != nil {
			l.log.Error("usage ledger: close an interval left open", "error", errText(err))
			continue
		}
		if end < now {
			down := downFrom(iv, domain.UsageSourceRecovered, "the daemon stopped without a clean stop; the down time starts at the last heartbeat", true)
			down.Machine, down.Lane, down.Slot, down.StartMS = lane.Machine, lane.Lane, lane.Slot, end
			down.EndMS = &now
			if err := l.store.UsageInsert(ctx, &down); err != nil {
				l.log.Error("usage ledger: record the down time", "error", errText(err))
				continue
			}
			l.lastDown[lane] = &down
		}
	}
	l.open = map[domain.UsageLane]*domain.UsageInterval{}
	for _, lane := range l.lanes(slots, buildSlots...) {
		l.born[lane] = now
		if at, ok := l.adopt[lane]; ok && at <= now {
			l.born[lane] = at
		}
	}
	l.adopt = nil
	l.energy.Kick()
}

// Stop ends the daemon's watch: every open interval is closed now, exactly, and a
// daemon_down interval opens in each lane. It carries the job of the interval it follows, so
// a step that is left running (and taken over by the next daemon) can be told from the rest.
func (l *Ledger) Stop(ctx context.Context) {
	if l == nil {
		return
	}
	l.energy.sample(ctx) // the last reading before the daemon goes: it closes the energy of the intervals
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped {
		return
	}
	l.stopped = true
	now := l.nowMS()
	for lane := range l.born { // a lane nothing was recorded in yet was idle since the start
		if l.open[lane] == nil {
			o := Occupant{Kind: domain.UsageIdleEmpty}
			next := o.interval()
			if _, err := l.store.UsageTransition(ctx, lane, l.born[lane], &next); err == nil {
				l.open[lane] = &next
			}
		}
		delete(l.born, lane)
	}
	for _, lane := range l.sortedOpen() {
		cur := l.open[lane]
		down := downFrom(*cur, domain.UsageSourceLive, "", false)
		closed, err := l.store.UsageTransition(ctx, lane, now, &down)
		if err != nil {
			l.log.Error("usage ledger: close a lane on stop", "lane", lane.Lane, "slot", lane.Slot, "error", errText(err))
			continue
		}
		if closed != nil && l.onClose != nil {
			l.onClose(*closed)
		}
		l.open[lane] = &down
	}
}

func (l *Ledger) sortedOpen() []domain.UsageLane {
	lanes := make([]domain.UsageLane, 0, len(l.open))
	for lane := range l.open {
		lanes = append(lanes, lane)
	}
	sort.Slice(lanes, func(i, j int) bool {
		if lanes[i].Lane != lanes[j].Lane {
			return lanes[i].Lane < lanes[j].Lane
		}
		return lanes[i].Slot < lanes[j].Slot
	})
	return lanes
}

// Heartbeat records that the daemon is alive, every period, until ctx ends. The last
// heartbeat is where a crashed daemon's open intervals are closed.
func (l *Ledger) Heartbeat(ctx context.Context, period time.Duration) {
	if l == nil {
		return
	}
	t := time.NewTicker(period)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			if err := l.store.UsageHeartbeat(context.WithoutCancel(ctx), l.nowMS()); err != nil {
				l.log.Error("usage ledger: heartbeat", "error", errText(err))
			}
		case <-ctx.Done():
			return
		}
	}
}

// enter changes what a lane is doing. A soft change does not take a lane away from a job:
// it is how an idle reason is set while nothing else is known.
func (l *Ledger) enter(lane domain.UsageLane, o Occupant, soft bool) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped {
		return
	}
	cur := l.open[lane]
	if cur != nil && (o.same(cur) || (soft && cur.JobID != "")) {
		return
	}
	next := o.interval()
	at := l.nowMS()
	if b, ok := l.born[lane]; ok && cur == nil {
		at = b
	}
	closed, err := l.store.UsageTransition(context.Background(), lane, at, &next)
	if err != nil {
		l.log.Error("usage ledger: record a change", "lane", lane.Lane, "slot", lane.Slot, "kind", o.Kind, "error", errText(err))
		return
	}
	l.open[lane] = &next
	delete(l.born, lane)
	if closed != nil && l.onClose != nil {
		l.onClose(*closed)
	}
	l.energy.Kick()
}

// Enter makes o the lane's occupant, whatever it was.
func (l *Ledger) Enter(lane domain.UsageLane, o Occupant) { l.enter(lane, o, false) }

// Idle sets the lane's idle reason unless a job holds the lane.
func (l *Ledger) Idle(lane domain.UsageLane, o Occupant) { l.enter(lane, o, true) }

// Current returns a copy of the lane's open interval.
func (l *Ledger) Current(lane domain.UsageLane) (domain.UsageInterval, bool) {
	if l == nil {
		return domain.UsageInterval{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if cur := l.open[lane]; cur != nil {
		return *cur, true
	}
	return domain.UsageInterval{}, false
}

// markAlerted records, in the open interval the ledger holds, that its idle alert was posted.
func (l *Ledger) markAlerted(lane domain.UsageLane, id int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if cur := l.open[lane]; cur != nil && cur.ID == id {
		cur.Alerted = true
	}
}

// TakenOver is called when this daemon takes over a step the earlier daemon left. The
// earlier daemon's down interval is the time the step ran without the daemon watching. A
// step still running at the takeover ran through all of it: the interval becomes the
// step's (approximate: nobody watched). A step that ended meanwhile ended at an unknown
// time, so the interval stays daemon_down: busy time is never counted without a reason.
func (l *Ledger) TakenOver(ctx context.Context, lane domain.UsageLane, job string, stillRunning bool) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	d := l.lastDown[lane]
	delete(l.lastDown, lane)
	if d == nil || d.JobID != job || d.EndMS == nil {
		return
	}
	upd := *d
	upd.Approx = true
	if stillRunning {
		upd.Kind, upd.Source = domain.UsageStep, domain.UsageSourceRecovered
		upd.ApproxReason = "the step was left running while the daemon was down and was still running when the next daemon took it over; nothing watched it meanwhile"
	} else {
		upd.ApproxReason = "a step ended while the daemon was down; the time it ended is not known, so the interval stays down time"
	}
	if err := l.store.UsageUpdate(ctx, &upd); err != nil {
		l.log.Error("usage ledger: relabel the down time of a taken-over step", "error", errText(err))
	}
}
