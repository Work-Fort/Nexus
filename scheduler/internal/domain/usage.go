package domain

import (
	"context"
	"time"
)

// The kinds of interval the usage ledger records. Every instant of every lane of a machine
// is in exactly one interval, so the kinds together say what the lane was doing, or why it
// did nothing.
const (
	// Busy: a job holds the lane (the main lane: and the machine's model server).
	UsageInstall      = "install"       // the job's server is installed and verified (before its first step)
	UsageStep         = "step"          // a step runs (or is prepared: clocks, disk check)
	UsageWaitResource = "wait_resource" // the job waits for a resource it needs, server installed
	UsageCollect      = "collect"       // the job's results are collected
	UsageRestore      = "restore"       // a server is taken down or the baseline restored: after a job (its own), or with no job
	UsagePausedHold   = "paused_hold"   // a paused job still holds the server: nothing else may run
	UsageSetup        = "setup"         // a background job holds its slot between its start and its first step
	UsageWorker       = "worker"        // the lane holds a peer's worker (a lease: the worker is installed, runs, and is taken down)
	// Busy without a job: the machine's server is being changed.
	UsageStateChange = "state_change" // a state is installed with no job
	// Idle, with the reason.
	UsageIdleEmpty    = "idle_empty"    // nothing to run
	UsageIdlePaused   = "idle_paused"   // the queue is paused
	UsageIdleHalted   = "idle_halted"   // the queue is halted
	UsageIdleReserved = "idle_reserved" // a reservation holds the lane and has no job on it
	UsageIdleUnknown  = "idle_unknown"  // not busy, but the record cannot say why (backfilled time, a gap in the record)
	// Not watched.
	UsageDaemonDown = "daemon_down" // the daemon was not running
)

// Job kinds the ledger knows by name. Any other kind is one the configuration names.
const (
	KindOther  = "other"  // a job or tool with no kind
	KindVerify = "verify" // reserved: a label a person may give a job; the daemon never assigns it
)

// UsageClass is what a kind counts as in a report.
type UsageClass string

const (
	UsageBusy UsageClass = "busy"
	UsageIdle UsageClass = "idle"
	UsageDown UsageClass = "down"
)

// UsageKinds lists every interval kind.
func UsageKinds() []string {
	return []string{UsageInstall, UsageStep, UsageWaitResource, UsageCollect, UsageRestore, UsagePausedHold, UsageSetup, UsageWorker,
		UsageStateChange, UsageIdleEmpty, UsageIdlePaused, UsageIdleHalted, UsageIdleReserved, UsageIdleUnknown, UsageDaemonDown}
}

// ClassOf says whether a kind is busy time, idle time or time the daemon was down. An
// unknown kind counts as idle_unknown would.
func ClassOf(kind string) UsageClass {
	switch kind {
	case UsageInstall, UsageStep, UsageWaitResource, UsageCollect, UsageRestore, UsagePausedHold, UsageSetup, UsageWorker, UsageStateChange:
		return UsageBusy
	case UsageDaemonDown:
		return UsageDown
	}
	return UsageIdle
}

// Lanes of a machine in the ledger. The main lane has slot 0; the background lane's slots
// are 1 to limits.background_slots.
const UsageMainLane = "main"

// How an interval came to be.
const (
	UsageSourceLive      = "live"      // written as it happened
	UsageSourceRecovered = "recovered" // closed at startup after a crash, or written by the recovery
	UsageSourceBackfill  = "backfill"  // rebuilt from the job records
)

// Where an interval's job kind came from.
const (
	KindFromJob     = "job"     // the job's own "kind" field
	KindFromTool    = "tool"    // the usage.kinds mapping of the step's tool
	KindFromDefault = "default" // neither: "other"
)

// UsageLane identifies one lane of one machine.
type UsageLane struct {
	Machine string `json:"machine"`
	Lane    string `json:"lane"`
	Slot    int    `json:"slot"`
}

// UsageInterval is one row of the ledger. EndMS is nil while the interval is open.
type UsageInterval struct {
	ID           int64  `json:"id"`
	Machine      string `json:"machine"`
	Lane         string `json:"lane"`
	Slot         int    `json:"slot"`
	Kind         string `json:"kind"`
	JobID        string `json:"job_id,omitempty"`
	Owner        string `json:"owner,omitempty"`
	Step         string `json:"step,omitempty"`
	Tool         string `json:"tool,omitempty"`
	JobKind      string `json:"job_kind,omitempty"`
	KindSource   string `json:"kind_source,omitempty"`
	ServerKind   string `json:"server_kind,omitempty"`
	ServerDetail string `json:"server_detail,omitempty"`
	StartMS      int64  `json:"start_ms"`
	EndMS        *int64 `json:"end_ms,omitempty"`
	Source       string `json:"source"`
	Approx       bool   `json:"approx,omitempty"`
	ApproxReason string `json:"approx_reason,omitempty"`
	Alerted      bool   `json:"alerted,omitempty"`
}

// LaneKey is the lane the interval belongs to.
func (i UsageInterval) LaneKey() UsageLane {
	return UsageLane{Machine: i.Machine, Lane: i.Lane, Slot: i.Slot}
}

// Start and End as times; End is the zero time for an open interval.
func (i UsageInterval) Start() time.Time { return time.UnixMilli(i.StartMS).UTC() }
func (i UsageInterval) End() time.Time {
	if i.EndMS == nil {
		return time.Time{}
	}
	return time.UnixMilli(*i.EndMS).UTC()
}

// UsageFilter selects intervals that overlap a time range (milliseconds; zero means no
// bound). Machine, Lane and Slot (-1: any) narrow it further.
type UsageFilter struct {
	Machine string
	Lane    string
	Slot    int // -1: every slot
	FromMS  int64
	ToMS    int64
	JobID   string
	// Offset and Limit page the result, ordered by machine, lane, slot and start (Limit 0: no limit).
	Offset int
	Limit  int
}

// UsageStore keeps the occupancy ledger.
type UsageStore interface {
	// UsageTransition ends a lane's open interval at atMS and, in the same transaction,
	// starts next at atMS (next is nil: the lane is left with no open interval). The end is
	// not set before the start: an earlier atMS is raised to the open interval's start. An
	// open interval that would be left with no length is removed instead of closed. It
	// returns the interval it closed, nil when none was open. It also records atMS as the
	// last time the ledger was alive.
	UsageTransition(ctx context.Context, lane UsageLane, atMS int64, next *UsageInterval) (closed *UsageInterval, err error)
	// UsageOpen lists the open intervals of a machine.
	UsageOpen(ctx context.Context, machine string) ([]UsageInterval, error)
	// UsageClose ends an open interval by id at endMS and sets its source and approximation.
	UsageClose(ctx context.Context, id, endMS int64, source string, approx bool, reason string) error
	// UsageInsert stores a closed interval (recovery, backfill). It is refused when it
	// would overlap another interval of the lane.
	UsageInsert(ctx context.Context, iv *UsageInterval) error
	// UsageUpdate rewrites a stored interval's kind, job fields, end, source and approximation
	// (the recovery relabels a daemon_down interval that a taken-over step turned out to cover).
	UsageUpdate(ctx context.Context, iv *UsageInterval) error
	UsageList(ctx context.Context, f UsageFilter) ([]UsageInterval, error)
	// UsageBackfill replaces the machine's backfilled rows (source "backfill") by the rows
	// build returns, in one transaction. build is given the start of the first row of each
	// lane that is not a backfilled one (the lane's cutoff). Afterwards check is given every
	// row of the machine, in lane and time order; an error from build or check rolls
	// everything back and leaves the ledger as it was. Rows of any other source are never
	// changed.
	UsageBackfill(ctx context.Context, machine string, build func(firstLive map[UsageLane]int64) ([]UsageInterval, error), check func([]UsageInterval) error) error
	// UsageMeta reads a small named value of the ledger; UsageSetMeta writes one.
	UsageMeta(ctx context.Context, key string) (string, bool, error)
	UsageSetMeta(ctx context.Context, key, value string) error
	// UsageSetAlerted marks an open or closed interval as having posted its idle alert.
	UsageSetAlerted(ctx context.Context, id int64) error
	// UsageHeartbeat records that the ledger was alive at atMS; UsageLastHeartbeat reads it
	// (0 when never).
	UsageHeartbeat(ctx context.Context, atMS int64) error
	UsageLastHeartbeat(ctx context.Context) (int64, error)
	// UsageSaveReading stores a reading of the energy counter.
	UsageSaveReading(ctx context.Context, r EnergyReading) error
	// UsageReadings lists the readings of a machine ("": every machine) from fromMS to toMS
	// (0: no bound), in time order.
	UsageReadings(ctx context.Context, machine string, fromMS, toMS int64) ([]EnergyReading, error)
	// UsageFirstReading is the time of the machine's first reading; false when it has none.
	UsageFirstReading(ctx context.Context, machine string) (int64, bool, error)
}
