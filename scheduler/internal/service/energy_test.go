package service_test

import (
	"context"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// powerMeter is a counter that runs at a constant power from the time it is made, wraps at
// rng and starts at base: what a machine's energy counter does.
type powerMeter struct {
	mu    sync.Mutex
	start time.Time
	watts float64
	base  uint64
	rng   uint64
	fail  bool
	reads int
}

func newPowerMeter(watts float64, base, rng uint64) *powerMeter {
	return &powerMeter{start: time.Now(), watts: watts, base: base, rng: rng}
}

func (m *powerMeter) joules(at time.Time) float64 { return m.watts * at.Sub(m.start).Seconds() }

func (m *powerMeter) Read(context.Context) (domain.EnergyReading, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reads++
	if m.fail {
		return domain.EnergyReading{}, errors.New("probe failed")
	}
	uj := m.base + uint64(m.joules(time.Now())*1e6)
	return domain.EnergyReading{EnergyUJ: uj % m.rng, RangeUJ: m.rng}, nil
}

func (m *powerMeter) setFail(f bool) { m.mu.Lock(); m.fail = f; m.mu.Unlock() }

// The energy of an interval is the counter's change between its edges, a wrap of the counter
// counted from its range; only the main lane's rows have it.
func TestLedgerEnergyOfAnInterval(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const watts = 50.0
	// the counter wraps once during the test: it starts 5 J before the end of its range
	e.energy = newPowerMeter(watts, 95_000_000, 100_000_000)
	e.ledgerMachine("box")
	e.add("m1", ram16, 5, "--spans", "3", "--sleep", "0.4")
	e.submit(e.bg("b1", 0, "--spans", "2", "--sleep", "0.3"))
	e.runAll()
	ex, err := e.svc.UsageIntervals(context.Background(), service.UsageQuery{})
	if err != nil {
		t.Fatal(err)
	}
	var step *service.UsageRow
	known := 0
	for i, r := range ex.Intervals {
		switch {
		case r.Lane != "main" || r.Open:
			if r.EnergyWh != nil || r.EnergyPartial {
				t.Errorf("only a closed main-lane row has energy: %+v", r)
			}
		case r.Kind == domain.UsageDaemonDown:
			if r.EnergyWh != nil {
				t.Errorf("down time has no energy: %+v", r)
			}
		case r.EnergyWh != nil:
			known++
		}
		if r.Kind == domain.UsageStep && r.JobID == "m1" {
			step = &ex.Intervals[i]
		}
	}
	if step == nil || step.EnergyWh == nil || step.Seconds == nil {
		t.Fatalf("step row: %+v", step)
	}
	want := watts * *step.Seconds / 3600 // Wh
	if got := *step.EnergyWh; math.Abs(got-want) > 0.15*want+0.0005 {
		t.Errorf("step energy %.5f Wh over %.2f s at %.0f W, want about %.5f Wh", got, *step.Seconds, watts, want)
	}
	if known < 2 {
		t.Errorf("rows with energy: %d", known)
	}
	// the readings are in the database, stamped, with the range
	rs, err := e.store.UsageReadings(context.Background(), "box", 0, 0)
	if err != nil || len(rs) < 3 {
		t.Fatalf("readings: %v %v", rs, err)
	}
	for _, r := range rs {
		if r.RangeUJ != 100_000_000 || r.AtMS == 0 {
			t.Errorf("reading %+v", r)
		}
	}
	wrapped := false
	for i := 1; i < len(rs); i++ {
		wrapped = wrapped || rs[i].EnergyUJ < rs[i-1].EnergyUJ
	}
	if !wrapped {
		t.Errorf("the counter did not wrap in this test, so a wrap was not exercised: %v", rs)
	}
}

// With no probe nothing is recorded and every row's energy is null, not partial.
func TestLedgerWithoutAnEnergyProbe(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.ledgerMachine("box")
	e.add("m1", ram16, 5, "--spans", "1")
	e.runAll()
	ex, err := e.svc.UsageIntervals(context.Background(), service.UsageQuery{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range ex.Intervals {
		if r.EnergyWh != nil || r.EnergyPartial {
			t.Errorf("energy without a probe: %+v", r)
		}
	}
	if rs, _ := e.store.UsageReadings(context.Background(), "", 0, 0); len(rs) != 0 {
		t.Errorf("readings without a probe: %v", rs)
	}
}

// A probe that fails costs the readings, never the job: the rows have no energy and are
// marked partial once readings have existed.
func TestLedgerProbeFailureNeverFailsAJob(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	m := newPowerMeter(30, 0, 1<<40)
	m.setFail(true)
	e.energy = m
	e.ledgerMachine("box")
	// a reading from the time the probe still worked
	if err := e.store.UsageSaveReading(context.Background(), domain.EnergyReading{Machine: "box", AtMS: time.Now().Add(-time.Hour).UnixMilli(), EnergyUJ: 5, RangeUJ: 1 << 40}); err != nil {
		t.Fatal(err)
	}
	e.add("m2", ram16, 5, "--spans", "1", "--sleep", "0.3")
	e.runAll()
	eq(t, "job state with a failing probe", e.job("m2").State, domain.JobDone)
	ex, err := e.svc.UsageIntervals(context.Background(), service.UsageQuery{})
	if err != nil {
		t.Fatal(err)
	}
	var step *service.UsageRow
	for i, r := range ex.Intervals {
		if r.Kind == domain.UsageStep && r.JobID == "m2" {
			step = &ex.Intervals[i]
		}
	}
	if step == nil || step.EnergyWh != nil || !step.EnergyPartial {
		t.Errorf("the step of the job run with a failing probe: %+v", step)
	}
	if m.reads == 0 {
		t.Error("the probe was never tried")
	}
}

// The reading is taken off the hot path: a probe that blocks does not delay the ledger.
func TestLedgerSlowProbeDoesNotDelayAJob(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	slow := &blockingMeter{release: make(chan struct{})}
	e.energy = slow
	e.cfg.Usage.EnergyTimeout = 200 * time.Millisecond
	e.ledgerMachine("box")
	e.add("m1", ram16, 5, "--spans", "1")
	e.runAll() // finishes while the probe hangs
	eq(t, "job state", e.job("m1").State, domain.JobDone)
	close(slow.release)
}

type blockingMeter struct{ release chan struct{} }

func (b *blockingMeter) Read(ctx context.Context) (domain.EnergyReading, error) {
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return domain.EnergyReading{}, errors.New("released")
}
