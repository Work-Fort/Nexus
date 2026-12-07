package service

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// defaultEnergySample is how often the energy counter is read when nothing else has: the
// counter wraps (a package counter often every 20 to 60 minutes at full load), and a wrap
// between two readings is counted once.
const defaultEnergySample = 10 * time.Minute

// energySampler reads the machine's energy counter and stores the readings: at every change
// of the ledger (kicked, coalesced: a burst of changes is one reading) and every period. A
// reading is stamped just before the probe runs. It never delays a job: it runs in its own
// goroutine, and a probe that fails or hangs costs only the reading.
type energySampler struct {
	meter   domain.EnergyMeter
	store   domain.UsageStore
	machine string
	now     func() time.Time
	log     *slog.Logger
	every   time.Duration
	// bound is the longest a reading may take: the meter has a timeout of its own, this is
	// the daemon's own limit.
	bound time.Duration
	kick  chan struct{}

	rec  domain.Recorder
	last *domain.EnergyReading // the reading before, for the counter's change

	mu      sync.Mutex
	failing bool // the last reading failed (the failure is logged once per run of failures)
}

func newEnergySampler(meter domain.EnergyMeter, store domain.UsageStore, machine string, now func() time.Time, every, bound time.Duration, log *slog.Logger) *energySampler {
	if meter == nil {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	if every <= 0 {
		every = defaultEnergySample
	}
	if bound <= 0 {
		bound = 15 * time.Second
	}
	return &energySampler{meter: meter, store: store, machine: machine, now: now, every: every, bound: bound, log: log, kick: make(chan struct{}, 1)}
}

// Kick asks for a reading now. It never blocks.
func (s *energySampler) Kick() {
	if s == nil {
		return
	}
	select {
	case s.kick <- struct{}{}:
	default: // one is already asked for
	}
}

// sample takes one reading and stores it.
func (s *energySampler) sample(ctx context.Context) {
	if s == nil {
		return
	}
	at := s.now().UnixMilli()
	ctx, cancel := context.WithTimeout(ctx, s.bound)
	defer cancel()
	r, err := s.meter.Read(ctx)
	if err == nil {
		r.Machine, r.AtMS = s.machine, at
		err = s.store.UsageSaveReading(ctx, r)
		if err == nil && s.rec != nil {
			s.mu.Lock()
			if s.last != nil {
				if d, ok := domain.EnergyDelta(*s.last, r); ok {
					s.rec.EnergyCounted(s.machine, d)
				}
			}
			s.last = &r
			s.mu.Unlock()
		}
	}
	s.mu.Lock()
	was := s.failing
	s.failing = err != nil
	s.mu.Unlock()
	switch {
	case err != nil && !was:
		s.log.Warn("energy reading failed; the intervals around it have no energy until a reading works", "error", errText(err))
	case err == nil && was:
		s.log.Info("energy readings work again")
	}
}

// run reads on every kick and every period until ctx ends.
func (s *energySampler) run(ctx context.Context) {
	if s == nil {
		return
	}
	t := time.NewTicker(s.every)
	defer t.Stop()
	work := context.WithoutCancel(ctx)
	for {
		select {
		case <-s.kick:
			s.sample(work)
		case <-t.C:
			s.sample(work)
		case <-ctx.Done():
			return
		}
	}
}
