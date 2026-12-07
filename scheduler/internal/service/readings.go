package service

import (
	"context"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The readings of the machine that the status shows (the unit's sha256, the engine's health,
// the GPU's clocks and the baseline unit) are made here, in the background, and kept. A status
// request only reads what was kept: a machine that is slow to answer makes the status old, not
// late. The status says so when a reading is stale (see staleReads).

const (
	// the unit is looked at again every second; observeUnit keeps its own interval (unit_check)
	unitTick = time.Second
	// how often the baseline unit is tried again while it is not known
	baselineTick = 30 * time.Second
	// A reading is stale when it is older than staleFactor times how often it is made, and
	// older than staleMin.
	staleFactor = 3
	staleMin    = 10 * time.Second
)

// StartReadings starts the refreshers: one goroutine per reading, each reading at once and
// then as often as its freshness asks, until ctx ends. It returns at once.
func (s *Service) StartReadings(ctx context.Context) {
	if s.readingsOn.Swap(true) {
		return
	}
	s.runner.tier.setLife(ctx) // a peer's move into cold storage here ends with the readings
	loop := func(every func() time.Duration, read func(context.Context)) {
		s.readingsWG.Go(func() {
			for {
				read(ctx)
				select {
				case <-ctx.Done():
					return
				case <-time.After(every()):
				}
			}
		})
	}
	loop(func() time.Duration { return unitTick }, s.runner.observeUnit)
	loop(func() time.Duration { return engineProbeLoading / 2 }, s.probeEngine)
	loop(func() time.Duration { return gpuIdleCache / 2 }, s.runner.gpuRefresh)
	loop(func() time.Duration { return memTick }, s.runner.readMemory)
	loop(func() time.Duration { return peerTick }, s.runner.readPeers)
	loop(func() time.Duration { return baselineTick }, func(ctx context.Context) { _ = s.knownBaseline(ctx) })
	s.readingsWG.Go(func() { s.staleWatch(ctx) })
}

// WaitReadings blocks until the refreshers started by StartReadings have returned. Cancel
// their context first; the store may be closed once this returns.
func (s *Service) WaitReadings() { s.readingsWG.Wait(); s.runner.tier.waitIntakes() }

// RefreshReadings makes every reading once, now. The refreshers do it in the background;
// this is for a caller that has to see the machine as it is (a test).
func (s *Service) RefreshReadings(ctx context.Context) {
	s.runner.observeUnit(ctx)
	s.probeEngine(ctx)
	s.runner.gpuRefresh(ctx)
	s.runner.readMemory(ctx)
	s.runner.readPeers(ctx)
	_ = s.knownBaseline(ctx)
}

// staleWatch wakes the pages that follow the status when a reading turns stale or fresh
// again, since nothing else changes then.
func (s *Service) staleWatch(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	last := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		key := ""
		for _, st := range s.staleReads(s.runner.currentJob() != "") {
			key += st.Name + ","
		}
		if key != last {
			last = key
			s.changes.bump()
		}
	}
}

// readAge is one reading of the machine: when it was last made (zero: never, or not needed)
// and how often it is made.
type readAge struct {
	name  string
	at    time.Time
	every time.Duration
}

// staleList names the readings that are older than staleFactor times how often they are made
// (and than staleMin), with their age. A reading that was never made has no age.
func staleList(now time.Time, reads []readAge) []domain.StaleRead {
	var out []domain.StaleRead
	for _, r := range reads {
		if r.at.IsZero() {
			continue
		}
		if age := now.Sub(r.at); age > max(staleFactor*r.every, staleMin) {
			out = append(out, domain.StaleRead{Name: r.name, AgeSeconds: int(age.Round(time.Second) / time.Second)})
		}
	}
	return out
}

// staleReads lists the readings the status shows that are stale. A reading that is not made
// (no engine, no GPU, the unit while a job runs) is never stale.
func (s *Service) staleReads(jobRuns bool) []domain.StaleRead {
	var reads []readAge
	if s.runner.cfg.UnitCheck > 0 && !jobRuns {
		s.runner.mu.Lock()
		at := s.runner.seenReadAt
		s.runner.mu.Unlock()
		reads = append(reads, readAge{"unit", at, s.runner.cfg.UnitCheck})
	}
	s.engMu.Lock()
	engOn, engAt := s.engJob != "", s.engAt
	s.engMu.Unlock()
	if engOn {
		reads = append(reads, readAge{"engine", engAt, engineProbeHealthy})
	}
	if at, ok := s.runner.gpuReadAt(); ok {
		reads = append(reads, readAge{"gpu", at, gpuIdleCache})
	}
	return staleList(time.Now(), reads)
}

func (r *Runner) currentJob() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cur.CurrentJob
}
