package service

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// metaBackfillDone is the usage_meta key that says the startup backfill ran (its value is
// the time, in milliseconds).
const metaBackfillDone = "backfill_done"

// BackfillLane is what the backfill wrote for one lane.
type BackfillLane struct {
	Lane         string  `json:"lane"`
	Slot         int     `json:"slot"`
	Rows         int     `json:"rows"`
	Jobs         int     `json:"jobs"`
	FromUTC      string  `json:"from_utc"`
	ToUTC        string  `json:"to_utc"`
	BusyS        float64 `json:"busy_s"`
	IdleUnknownS float64 `json:"idle_unknown_s"`
}

// BackfillReport says what a backfill did.
type BackfillReport struct {
	Machine string         `json:"machine"`
	Jobs    int            `json:"jobs"`  // jobs with a recorded start
	Rows    int            `json:"rows"`  // rows written (every one is approximate)
	Lanes   []BackfillLane `json:"lanes"` // by lane
	Skipped []string       `json:"skipped,omitempty"`
	// Open: for each lane that has no live row yet, the instant its backfilled rows end (now).
	Open map[domain.UsageLane]int64 `json:"-"`
}

// A segment is a stretch of one lane that a job's record says the job used.
type segment struct {
	lane     domain.UsageLane
	from, to int64
	kind     string
	job      *domain.Job
	step     int // index of the step, or -1
	reason   string
	late     bool // placed after every other segment (a pause that only the current state of a job shows)
}

// buildBackfill turns the job records into intervals that tile each lane up to its cutoff.
//
// Only what a job record says is used, and a record can only say so much: a job's start and
// end, each step's last start and end, how long the install took, the waits for resources,
// and, for a job paused now, when it was paused. Pauses of jobs that went on, and the time
// between jobs, are not recorded anywhere; that time is idle_unknown, never busy. Where two
// records claim the same time, the shorter record wins and the other is cut around it (a
// step of a job that was paused and resumed spans the jobs that ran in between). Every row is
// marked approximate.
func buildBackfill(cfg UsageConfig, machine string, slots int, jobs []*domain.Job, firstLive map[domain.UsageLane]int64, now int64) ([]domain.UsageInterval, *BackfillReport) {
	rep := &BackfillReport{Machine: machine, Open: map[domain.UsageLane]int64{}}
	cut := func(l domain.UsageLane) int64 {
		if at, ok := firstLive[l]; ok {
			return at
		}
		return now
	}
	var started []*domain.Job
	for _, j := range jobs {
		if j.StartedAt != nil {
			started = append(started, j)
		}
	}
	sort.SliceStable(started, func(i, j int) bool {
		if !started[i].StartedAt.Equal(*started[j].StartedAt) {
			return started[i].StartedAt.Before(*started[j].StartedAt)
		}
		return started[i].ID < started[j].ID
	})
	rep.Jobs = len(started)
	mainLane := domain.UsageLane{Machine: machine, Lane: domain.UsageMainLane}
	slotEnd := map[int]int64{} // background slots: when each was last held
	var segs []segment
	jobsIn := map[domain.UsageLane]map[string]bool{}
	for _, j := range started {
		if j.Spec.IsBuild() || j.Spec.Place != nil {
			continue // builds came after the ledger, and a head's placed job runs on a member
		}
		lane := mainLane
		start := j.StartedAt.UnixMilli()
		bg := j.Spec.LaneName() == domain.LaneBackground
		end := int64(0)
		if j.FinishedAt != nil {
			end = j.FinishedAt.UnixMilli()
		}
		if bg {
			// the lowest slot that was free when the job began
			n := 1
			for slotEnd[n] > start {
				n++
			}
			lane = domain.UsageLane{Machine: machine, Lane: domain.LaneBackground, Slot: n}
		}
		cutoff := cut(lane)
		if end == 0 || end > cutoff {
			end = cutoff
		}
		if start >= end {
			if start >= cutoff {
				rep.Skipped = append(rep.Skipped, j.ID+": it began after the live record of its lane did")
			} else {
				rep.Skipped = append(rep.Skipped, j.ID+": its record has no length")
			}
			continue
		}
		if bg {
			slotEnd[lane.Slot] = end
		}
		if jobsIn[lane] == nil {
			jobsIn[lane] = map[string]bool{}
		}
		jobsIn[lane][j.ID] = true
		add := func(from, to int64, kind string, step int, reason string, late bool) {
			from, to = max(from, start), min(to, end)
			if to > from {
				segs = append(segs, segment{lane: lane, from: from, to: to, kind: kind, job: j, step: step, reason: reason, late: late})
			}
		}
		firstStep, lastEnd := int64(0), int64(0)
		for i := range j.Run.Steps {
			st := &j.Run.Steps[i]
			if st.StartedAt == nil {
				continue
			}
			a := st.StartedAt.UnixMilli()
			b, reason := end, "backfill: the step has no recorded end; it is taken to last until its job ended"
			if st.FinishedAt != nil {
				b, reason = min(st.FinishedAt.UnixMilli(), end), "backfill: the step's recorded start and end"
				if st.Resumes > 0 {
					reason = "backfill: the step ran again after a pause; its recorded span may include time the job was paused"
				}
			}
			if firstStep == 0 || a < firstStep {
				firstStep = a
			}
			lastEnd = max(lastEnd, b)
			add(a, b, domain.UsageStep, stepIndex(j, st.Name, i), reason, false)
		}
		if bg {
			if firstStep > start {
				add(start, firstStep, domain.UsageSetup, -1, "backfill: from the job's start to its first step", false)
			}
		} else if j.Run.RestartSeconds > 0 {
			to := start + int64(j.Run.RestartSeconds*1000)
			if firstStep > 0 {
				to = min(to, firstStep)
			}
			add(start, to, domain.UsageInstall, -1, "backfill: the recorded time of installing the server", false)
		}
		for _, w := range j.Run.ResourceWaits {
			a := w.Since.UnixMilli()
			add(a, a+int64(w.Seconds*1000), domain.UsageWaitResource, -1, "backfill: the recorded wait for a resource", false)
		}
		if !bg && j.FinishedAt != nil && lastEnd > 0 && lastEnd < end {
			add(lastEnd, end, domain.UsageCollect, -1, "backfill: from the last step's end to the job's end: collecting results and restoring the server, which the record does not tell apart", false)
		}
		if p := j.Run.Pause; p != nil && j.FinishedAt == nil && p.Server == domain.ServerHold && !bg {
			add(p.At.UnixMilli(), end, domain.UsagePausedHold, -1, "backfill: the job is paused and holds the server since the recorded time of the pause", true)
		}
	}
	// resolve overlaps lane by lane: the shorter record first, a pause last
	byLane := map[domain.UsageLane][]segment{}
	for _, sg := range segs {
		byLane[sg.lane] = append(byLane[sg.lane], sg)
	}
	var lanes []domain.UsageLane
	for l := range byLane {
		lanes = append(lanes, l)
	}
	sort.Slice(lanes, func(i, j int) bool {
		if lanes[i].Lane != lanes[j].Lane {
			return lanes[i].Lane < lanes[j].Lane
		}
		return lanes[i].Slot < lanes[j].Slot
	})
	var out []domain.UsageInterval
	for _, l := range lanes {
		ss := byLane[l]
		sort.SliceStable(ss, func(i, j int) bool {
			if ss[i].late != ss[j].late {
				return !ss[i].late
			}
			di, dj := ss[i].to-ss[i].from, ss[j].to-ss[j].from
			if di != dj {
				return di < dj
			}
			return ss[i].from < ss[j].from
		})
		type span struct{ a, b int64 }
		var taken []span // disjoint, sorted
		var rows []domain.UsageInterval
		for _, sg := range ss {
			from := sg.from
			pieces := 0
			emit := func(a, b int64) {
				if b <= a {
					return
				}
				pieces++
				rows = append(rows, rowOf(cfg, l, sg, a, b))
			}
			var added []span
			for _, t := range taken {
				if t.b <= from {
					continue
				}
				if t.a >= sg.to {
					break
				}
				if t.a > from {
					emit(from, t.a)
					added = append(added, span{from, t.a})
				}
				from = max(from, t.b)
			}
			if from < sg.to {
				emit(from, sg.to)
				added = append(added, span{from, sg.to})
			}
			if pieces > 1 || (pieces == 1 && (added[0].a != sg.from || added[0].b != sg.to)) {
				for i := len(rows) - pieces; i < len(rows); i++ {
					rows[i].ApproxReason += "; cut around the record of another job on the same lane"
				}
			}
			taken = append(taken, added...)
			sort.Slice(taken, func(i, j int) bool { return taken[i].a < taken[j].a })
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].StartMS < rows[j].StartMS })
		// tile: what no record explains is idle_unknown, from the lane's first row to its cutoff
		var tiled []domain.UsageInterval
		at := rows[0].StartMS
		stop := cut(l)
		for _, r := range rows {
			if r.StartMS > at {
				tiled = append(tiled, unknownRow(l, at, r.StartMS))
			}
			tiled = append(tiled, r)
			at = *r.EndMS
		}
		if at < stop {
			tiled = append(tiled, unknownRow(l, at, stop))
		}
		bl := BackfillLane{Lane: l.Lane, Slot: l.Slot, Rows: len(tiled), Jobs: len(jobsIn[l]),
			FromUTC: time.UnixMilli(tiled[0].StartMS).UTC().Format(time.RFC3339), ToUTC: time.UnixMilli(*tiled[len(tiled)-1].EndMS).UTC().Format(time.RFC3339)}
		for _, r := range tiled {
			ms := float64(*r.EndMS-r.StartMS) / 1000
			if domain.ClassOf(r.Kind) == domain.UsageBusy {
				bl.BusyS += ms
			} else {
				bl.IdleUnknownS += ms
			}
		}
		if _, live := firstLive[l]; !live {
			rep.Open[l] = stop
		}
		rep.Lanes = append(rep.Lanes, bl)
		out = append(out, tiled...)
	}
	rep.Rows = len(out)
	return out, rep
}

func stepIndex(j *domain.Job, name string, fallback int) int {
	for i, s := range j.Spec.Steps {
		if domain.StepName(i, s) == name {
			return i
		}
	}
	if fallback < len(j.Spec.Steps) {
		return fallback
	}
	return -1
}

func rowOf(cfg UsageConfig, l domain.UsageLane, sg segment, a, b int64) domain.UsageInterval {
	j := sg.job
	kind, src := cfg.kindOf(j, sg.step)
	sk, sd := serverOfJob(j)
	iv := domain.UsageInterval{Machine: l.Machine, Lane: l.Lane, Slot: l.Slot, Kind: sg.kind, JobID: j.ID, Owner: j.Owner,
		JobKind: kind, KindSource: src, ServerKind: sk, ServerDetail: sd, StartMS: a, EndMS: &b, Source: domain.UsageSourceBackfill,
		Approx: true, ApproxReason: sg.reason}
	if sg.step >= 0 && sg.step < len(j.Spec.Steps) {
		iv.Step, iv.Tool = domain.StepName(sg.step, j.Spec.Steps[sg.step]), j.Spec.Steps[sg.step].Tool
	}
	return iv
}

func unknownRow(l domain.UsageLane, a, b int64) domain.UsageInterval {
	return domain.UsageInterval{Machine: l.Machine, Lane: l.Lane, Slot: l.Slot, Kind: domain.UsageIdleUnknown, StartMS: a, EndMS: &b,
		Source: domain.UsageSourceBackfill, Approx: true,
		ApproxReason: "backfill: no job record says what the lane did, or whether the daemon was running"}
}

// allJobs reads every job, page by page.
func allJobs(ctx context.Context, store domain.JobStore) ([]*domain.Job, error) {
	var all []*domain.Job
	for {
		page, total, err := store.ListJobs(ctx, domain.JobFilter{Limit: 500, Offset: len(all)})
		if err != nil {
			return nil, err
		}
		all = append(all, page...)
		if len(page) == 0 || len(all) >= total {
			return all, nil
		}
	}
}

// backfillUsage rebuilds the machine's backfilled rows from the job records: the rows of
// source "backfill" are replaced, rows of any other source are never touched, and each lane
// is filled only up to its first live row. The result is checked to tile before it is kept;
// if it does not, nothing changes and the error says where. Running it again gives the same rows.
func backfillUsage(ctx context.Context, store domain.Store, cfg UsageConfig, machine string, slots int, now time.Time) (*BackfillReport, error) {
	jobs, err := allJobs(ctx, store)
	if err != nil {
		return nil, fmt.Errorf("usage backfill: read the jobs: %w", err)
	}
	var rep *BackfillReport
	err = store.UsageBackfill(ctx, machine, func(first map[domain.UsageLane]int64) ([]domain.UsageInterval, error) {
		var rows []domain.UsageInterval
		rows, rep = buildBackfill(cfg, machine, slots, jobs, first, now.UnixMilli())
		return rows, nil
	}, func(all []domain.UsageInterval) error {
		if err := domain.CheckUsageTiling(all); err != nil {
			return fmt.Errorf("usage backfill: the rebuilt record does not tile, nothing was changed: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return rep, nil
}

// UsageBackfill rebuilds the ledger's history from the job records (see buildBackfill and
// backfillUsage). It can be run at any time and again.
func (s *Service) UsageBackfill(ctx context.Context) (*BackfillReport, error) {
	now := time.Now()
	if s.cfg.Now != nil {
		now = s.cfg.Now()
	}
	slots := 1
	if s.cfg.Policy.BackgroundSlots > 0 {
		slots = s.cfg.Policy.BackgroundSlots
	}
	rep, err := backfillUsage(ctx, s.store, s.cfg.Usage, s.cfg.MachineName, slots, now)
	if err != nil {
		return nil, err
	}
	_ = s.store.UsageSetMeta(ctx, metaBackfillDone, strconv.FormatInt(now.UnixMilli(), 10))
	return rep, nil
}

// usageBackfillOnce runs the backfill the first time a daemon starts with a ledger, before
// the ledger itself starts, and records that it did. A failure is logged and tried again at
// the next start; it never stops the daemon.
func usageBackfillOnce(ctx context.Context, store domain.Store, cfg UsageConfig, machine string, slots int, now time.Time, log *slog.Logger) *BackfillReport {
	if _, done, err := store.UsageMeta(ctx, metaBackfillDone); err != nil || done {
		if err != nil {
			log.Error("usage backfill: read the guard", "error", errText(err))
		}
		return nil
	}
	rep, err := backfillUsage(ctx, store, cfg, machine, slots, now)
	if err != nil {
		log.Error("usage backfill failed; the history stays out of the ledger until it is run again (nexus usage backfill)", "error", errText(err))
		return nil
	}
	if err := store.UsageSetMeta(ctx, metaBackfillDone, strconv.FormatInt(now.UnixMilli(), 10)); err != nil {
		log.Error("usage backfill: record that it ran", "error", errText(err))
	}
	log.Info("usage ledger: history rebuilt from the job records, every row approximate", "jobs", rep.Jobs, "rows", rep.Rows)
	return rep
}
