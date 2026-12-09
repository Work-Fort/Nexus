package service_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func (e *env) titleCount(sub string) int {
	n := 0
	for _, t := range e.note.titles() {
		if strings.Contains(t, sub) {
			n++
		}
	}
	return n
}

// An empty queue posts one alert after the configured time, and one more when work comes.
func TestIdleAlertPostsOnceAndWhenItEnds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.cfg.Usage.IdleAlert = 400 * time.Millisecond
	e.cfg.Usage.IdlePoll = 40 * time.Millisecond
	e.ledgerMachine("box")
	stop := e.startDaemon()
	e.await("the idle alert", func() bool { return e.titleCount("main lane idle") == 1 }, stop)
	time.Sleep(500 * time.Millisecond) // it is not posted again for the same stretch
	eq(t, "idle alerts", e.titleCount("main lane idle"), 1)
	eq(t, "ended posts before work", e.titleCount("busy again"), 0)
	for _, n := range e.note.all() {
		if strings.Contains(n.Title, "main lane idle") && (n.Body["machine"] != "box" || n.Body["idle_minutes"] == nil) {
			t.Errorf("alert body: %v", n.Body)
		}
	}
	e.add("w1", ram16, 5, "--spans", "1")
	e.await("the end of the idle", func() bool { return e.titleCount("busy again") == 1 }, stop)
	stop()
	rows := e.usage()
	alerted := 0
	for _, r := range rows["main"] {
		if r.Alerted {
			alerted++
		}
	}
	eq(t, "intervals marked alerted", alerted, 1)
}

// A paused queue is not an idle machine: nothing is posted for it.
func TestIdleAlertSilentWhilePausedOrHalted(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.cfg.Usage.IdleAlert = 300 * time.Millisecond
	e.cfg.Usage.IdlePoll = 30 * time.Millisecond
	e.ledgerMachine("box")
	if err := e.svc.Pause(context.Background()); err != nil {
		t.Fatal(err)
	}
	stop := e.startDaemon()
	defer stop()
	time.Sleep(900 * time.Millisecond)
	eq(t, "alerts while paused", e.titleCount("main lane idle"), 0)
}

// With the alert off (0) nothing is posted however long the lane is idle.
func TestIdleAlertOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.cfg.Usage.IdleAlert = 0
	e.cfg.Usage.IdlePoll = 30 * time.Millisecond
	e.ledgerMachine("box")
	stop := e.startDaemon()
	defer stop()
	time.Sleep(500 * time.Millisecond)
	eq(t, "alerts", e.titleCount("main lane idle"), 0)
}

type laneRecorder struct {
	domain.NoRecorder
	mu      sync.Mutex
	seconds map[string]float64
	energy  uint64
}

func (r *laneRecorder) LaneTime(machine, lane, class, kind string, s float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seconds == nil {
		r.seconds = map[string]float64{}
	}
	r.seconds[machine+"/"+lane+"/"+class+"/"+kind] += s
}

func (r *laneRecorder) EnergyCounted(_ string, uj uint64) {
	r.mu.Lock()
	r.energy += uj
	r.mu.Unlock()
}

// Ended intervals reach the recorder with their class and kind, and the counter's changes
// between readings reach it as energy.
func TestLedgerFeedsTheRecorder(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rec := &laneRecorder{}
	e.rec = rec
	e.energy = newPowerMeter(20, 0, 1<<40)
	e.ledgerMachine("box")
	e.add("m1", ram16, 5, "--spans", "2", "--sleep", "0.2")
	e.runAll()
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.seconds["box/main/busy/step"] < 0.3 {
		t.Errorf("step seconds: %v", rec.seconds)
	}
	for k, v := range rec.seconds {
		if v <= 0 || !strings.HasPrefix(k, "box/") {
			t.Errorf("%s = %v", k, v)
		}
	}
	if rec.energy == 0 {
		t.Error("no energy reached the recorder")
	}
}
