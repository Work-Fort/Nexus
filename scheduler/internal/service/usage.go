package service

import (
	"context"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// UsageConfig is the service's side of the usage settings.
type UsageConfig struct {
	// Kinds maps a tool to the job kind its time counts as.
	Kinds map[string]string
	// Location is the zone of the reports' days and the dates a range is given in (UTC when nil).
	Location *time.Location
	// EnergySample is how often the energy counter is read besides at every change of the
	// ledger (10 minutes when 0).
	EnergySample time.Duration
	// EnergyTimeout is the longest one reading of the energy counter may take (15 s when 0).
	EnergyTimeout time.Duration
	// IdleAlert: post when the main lane has been idle this long with nothing to run (0: never).
	IdleAlert time.Duration
	// IdlePoll is how often the idle alert looks (30 seconds when 0).
	IdlePoll time.Duration
	// Heartbeat is how often the ledger records that the daemon is alive (15 s when 0).
	Heartbeat time.Duration
}

func (c UsageConfig) location() *time.Location {
	if c.Location != nil {
		return c.Location
	}
	return time.UTC
}

func (c UsageConfig) heartbeat() time.Duration {
	if c.Heartbeat > 0 {
		return c.Heartbeat
	}
	return 15 * time.Second
}

// kindOfTool is the kind a tool's time counts as, and where that came from.
func (c UsageConfig) kindOfTool(tool string) (kind, source string) {
	if k := c.Kinds[tool]; k != "" {
		return k, domain.KindFromTool
	}
	return domain.KindOther, domain.KindFromDefault
}

// kindOf is the kind of a job's time: the job's own kind when it set one; else for a step's own interval that step's tool (i >= 0),
// for the rest of the job (install, collect, restore, a pause) the first step whose tool
// has a kind of its own.
func (c UsageConfig) kindOf(job *domain.Job, i int) (kind, source string) {
	if job.Spec.Kind != "" { // the job's own kind overrides every tool's
		return job.Spec.Kind, domain.KindFromJob
	}
	if i >= 0 && i < len(job.Spec.Steps) {
		return c.kindOfTool(job.Spec.Steps[i].Tool)
	}
	for _, s := range job.Spec.Steps {
		if k, src := c.kindOfTool(s.Tool); src == domain.KindFromTool {
			return k, src
		}
	}
	return domain.KindOther, domain.KindFromDefault
}

// serverOfJob names the server a job's lane holds.
func serverOfJob(job *domain.Job) (kind, detail string) {
	sv := job.Spec.Server
	switch {
	case job.Spec.LaneName() != domain.LaneMain || sv.Any:
		return "any", ""
	case sv.Engine != "":
		return "engine", sv.Engine
	case sv.Stopped:
		return "stopped", ""
	case sv.Baseline:
		return "baseline", ""
	}
	key := job.ServerKey
	if key == "" {
		key = sv.Key()
	}
	if len(key) > 12 {
		key = key[:12]
	}
	return "variant", key
}

// serverNow names the server the machine has while no job holds the main lane. It reads the
// machine state, which the runner's own goroutine owns.
func (r *Runner) serverNow() (kind, detail string) {
	ms := r.ms
	switch {
	case ms.EngineUnit != "":
		return "engine", ""
	case ms.ServerStopped:
		return "stopped", ""
	case ms.State != "":
		return "state", ms.State
	case ms.InstalledSHA != "" && ms.InstalledSHA != r.cfg.BaselineSHA:
		sha := ms.InstalledSHA
		if len(sha) > 12 {
			sha = sha[:12]
		}
		return "variant", sha
	}
	return "baseline", ""
}

// occJob says what a job does in its lane: kind, and the step i it concerns (-1: none).
func (r *Runner) occJob(job *domain.Job, kind string, i int) Occupant {
	o := Occupant{Kind: kind, JobID: job.ID, Owner: job.Owner}
	o.ServerKind, o.ServerDetail = serverOfJob(job)
	if i >= 0 && i < len(job.Spec.Steps) {
		o.Tool = job.Spec.Steps[i].Tool
		if i < len(job.Run.Steps) {
			o.Step = job.Run.Steps[i].Name
		}
	}
	o.JobKind, o.KindSource = r.cfg.Usage.kindOf(job, i)
	if l := job.Spec.Lease; l != nil {
		o.Tool, o.Step = "worker", l.Holder // the head's job, as machine/job
	}
	return o
}

// laneOf finds the ledger lane a job's work is in: the main lane, or the slot of a
// background job. It reports false for a background job that holds no slot.
func (r *Runner) laneOf(job *domain.Job) (domain.UsageLane, bool) {
	b := r.sideLane(job)
	if b == nil {
		return r.led.mainLane(), true
	}
	if n := b.slotOf(job.ID); n >= cloudSlotBase {
		return domain.UsageLane{}, false // a cloud job uses none of this machine's slots: no ledger entry (7.7)
	} else if n > 0 {
		return r.led.slotLaneOf(b.lane, n), true
	}
	return domain.UsageLane{}, false
}

// ledJob records that a job's lane now does kind (concerning step i, or -1 for none).
func (r *Runner) ledJob(job *domain.Job, kind string, i int) {
	if lane, ok := r.laneOf(job); ok {
		r.led.Enter(lane, r.occJob(job, kind, i))
	}
}

// idleKind is why the main lane has nothing to do: halted, paused, held by a reservation,
// or an empty queue.
func (r *Runner) idleKind(work context.Context) string {
	if _, halted, _ := r.store.GetSetting(work, keyHalted); halted {
		return domain.UsageIdleHalted
	}
	if _, paused, _ := r.store.GetSetting(work, keyPaused); paused {
		return domain.UsageIdlePaused
	}
	if rv, err := r.resv.current(work); err == nil && rv != nil {
		return domain.UsageIdleReserved
	}
	return domain.UsageIdleEmpty
}

// ledIdleMain records that no job holds the main lane. With force it takes the lane from a
// job's interval too (the job has left it); without, a lane a job holds is left alone.
// Only the runner's own goroutine calls it.
func (r *Runner) ledIdleMain(work context.Context, force bool) {
	o := Occupant{Kind: r.idleKind(work)}
	o.ServerKind, o.ServerDetail = r.serverNow()
	if force {
		r.led.Enter(r.led.mainLane(), o)
	} else {
		r.led.Idle(r.led.mainLane(), o)
	}
}

// ledHeld records the paused job that holds the server and so keeps the lane.
func (r *Runner) ledHeld(work context.Context) {
	if r.heldBy == nil {
		r.ledIdleMain(work, false)
		return
	}
	r.ledJob(r.heldBy, domain.UsagePausedHold, -1)
}

// ledAfterJob puts the main lane back to idle when a job's run ends and the job still has
// the lane. A paused job that holds the server keeps it.
func (r *Runner) ledAfterJob(work context.Context, job *domain.Job) {
	if job.Spec.LaneName() != domain.LaneMain {
		return
	}
	if cur, ok := r.led.Current(r.led.mainLane()); ok && cur.JobID == job.ID && cur.Kind != domain.UsagePausedHold {
		r.ledIdleMain(work, true)
	}
}

// ledMachineWork records that the machine's server is being changed with no job in the
// main lane (a state or the baseline is installed). While a job holds the lane its own
// interval says it.
func (r *Runner) ledMachineWork(kind, detail string) {
	k := domain.UsageStateChange
	if kind == "baseline" {
		k = domain.UsageRestore // the baseline coming back with no job: an idle restore
	}
	cur, ok := r.led.Current(r.led.mainLane())
	if ok && cur.JobID != "" {
		return
	}
	r.led.Enter(r.led.mainLane(), Occupant{Kind: k, ServerKind: kind, ServerDetail: detail})
}

// ledIdleSlot records that a background slot has no job. Without force a slot a job holds
// is left alone.
func (r *Runner) ledIdleSlot(lane string, slot int, paused, halted bool, rv *domain.Reservation, force bool) {
	if slot >= cloudSlotBase {
		return // a cloud pool's slot is not this machine's
	}
	kind := domain.UsageIdleEmpty
	switch {
	case halted:
		kind = domain.UsageIdleHalted
	case paused:
		kind = domain.UsageIdlePaused
	case rv != nil && rv.HoldBackground:
		kind = domain.UsageIdleReserved
	}
	o := Occupant{Kind: kind, ServerKind: "any"}
	if force {
		r.led.Enter(r.led.slotLaneOf(lane, slot), o)
	} else {
		r.led.Idle(r.led.slotLaneOf(lane, slot), o)
	}
}
