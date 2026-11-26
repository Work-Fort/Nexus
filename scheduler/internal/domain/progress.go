package domain

import (
	"encoding/json"
	"math"
	"sort"
	"strings"
	"time"
)

// ProgressFile is the name of the file a step's tool may write in its output directory
// to say how far it is: {"done": N, "total": M, "unit": "spans", "updated": <epoch>} and,
// optionally, "current": "<short id>". unit says what done and total count (ProgressUnits). The tool writes it to a temporary name and renames
// it, so a reader never sees half a file.
const ProgressFile = "progress.json"

// Limits on a progress file.
const (
	MaxProgressBytes = 4096
	// MaxProgressTotal is 2^53-1: the greatest whole number a JavaScript reader keeps exactly,
	// and enough for a byte count of a large download.
	MaxProgressTotal = 1<<53 - 1
)

// ProgressUnits are the units a progress file is documented to name: "items" (the default),
// "bytes", "MiB" and "tasks". The page shows "bytes" and "MiB" as sizes; any other unit is
// shown as the word it is.
var ProgressUnits = []string{"items", "bytes", "MiB", "tasks"}

// ProgressUnit returns the unit to keep for u: any short id-like word (at most 16 characters,
// such as "spans" or "tasks") as it is, and "items" for an absent unit or free text.
func ProgressUnit(u string) string {
	if u != "" && len(u) <= 16 && IDLike(u) {
		return u
	}
	return "items"
}

// StepProgress is what a step's tool last reported, with what the runner needs to work
// out a rate: the count at the runner's first reading and the times of the first reading
// and of the last change.
type StepProgress struct {
	Done    int    `json:"done"`
	Total   int    `json:"total"`
	Unit    string `json:"unit,omitempty"` // one of ProgressUnits
	Current string `json:"current,omitempty"`
	// Base is Done at the first reading (not 0 when the tool resumed finished work).
	Base   int       `json:"base"`
	BaseAt time.Time `json:"base_at"`
	At     time.Time `json:"at"` // when Done last changed, as the runner saw it
	// Moved: when Done or Current last changed, as the runner saw it. The stall check
	// (limits.stall_minutes) counts from it; the rate uses At.
	Moved time.Time `json:"moved"`
}

// ParseProgress reads a progress file's content. It reports false for anything that is
// not a sane report: the step then has no determinate progress. An absent unit means
// items; text other than short id-like strings and span names is
// dropped, as everywhere else.
func ParseProgress(raw []byte) (StepProgress, bool) {
	if len(raw) == 0 || len(raw) > MaxProgressBytes {
		return StepProgress{}, false
	}
	var in struct {
		Done    *float64 `json:"done"`
		Total   *float64 `json:"total"`
		Unit    string   `json:"unit"`
		Current string   `json:"current"`
	}
	if err := json.Unmarshal(raw, &in); err != nil || in.Done == nil || in.Total == nil {
		return StepProgress{}, false
	}
	done, total := *in.Done, *in.Total
	if total < 1 || total > MaxProgressTotal || done < 0 || done > total || done != math.Trunc(done) || total != math.Trunc(total) {
		return StepProgress{}, false
	}
	p := StepProgress{Done: int(done), Total: int(total), Unit: ProgressUnit(in.Unit)}
	if IDLike(in.Current) || ValidSpanName(in.Current) {
		p.Current = in.Current
	}
	return p, true
}

// Observe folds a new reading into the previous one (nil at the first reading).
func (p StepProgress) Observe(prev *StepProgress, now time.Time) StepProgress {
	if prev == nil || p.Done < prev.Base || p.Total != prev.Total {
		p.Base, p.BaseAt, p.At, p.Moved = p.Done, now, now, now // first reading, or the tool started over
		return p
	}
	p.Base, p.BaseAt, p.At, p.Moved = prev.Base, prev.BaseAt, prev.At, prev.Moved
	if p.Done != prev.Done {
		p.At = now
	}
	if p.Done != prev.Done || p.Current != prev.Current {
		p.Moved = now
	}
	if p.Moved.IsZero() { // a record without a change time: it has not been seen to move yet
		p.Moved = now
	}
	return p
}

// Fraction is Done over Total.
func (p StepProgress) Fraction() float64 {
	if p.Total <= 0 {
		return 0
	}
	return float64(p.Done) / float64(p.Total)
}

// Remaining estimates the seconds left from the step's own rate. It needs at least two
// units finished while the runner watched; before that there is no basis.
func (p StepProgress) Remaining(now time.Time) (float64, bool) {
	n := p.Done - p.Base
	if n < 2 || !p.At.After(p.BaseAt) {
		return 0, false
	}
	rate := p.At.Sub(p.BaseAt).Seconds() / float64(n)
	left := float64(p.Total-p.Done)*rate - now.Sub(p.At).Seconds()
	return max(left, 0), true
}

// UnitSeconds is the mean time of the units that finished while the runner watched the
// step: an estimate of how long one unit takes, never a promise. It needs at least two.
func (p StepProgress) UnitSeconds() *float64 {
	n := p.Done - p.Base
	if n < 2 || !p.At.After(p.BaseAt) {
		return nil
	}
	v := p.At.Sub(p.BaseAt).Seconds() / float64(n)
	return &v
}

// JobProgress is how far a running job is. Fraction is set only when the current step's
// tool reports its progress; a percentage is never made up.
type JobProgress struct {
	Step      int           `json:"step"` // the current step, counted from 1; 0 between steps
	StepName  string        `json:"step_name,omitempty"`
	Steps     int           `json:"steps"`
	StepsDone int           `json:"steps_done"`
	Fraction  *float64      `json:"fraction,omitempty"`
	Report    *StepProgress `json:"report,omitempty"` // the current step's own report
	// StepEtaSeconds: seconds left in the current step. EtaSeconds: seconds left in the
	// job. Each is set only when there is a basis for it.
	StepEtaSeconds *float64 `json:"step_eta_seconds,omitempty"`
	EtaSeconds     *float64 `json:"eta_seconds,omitempty"`
	// StalledSince: the current step is flagged stalled, and its progress last moved then
	// (see limits.stall_minutes). Absent otherwise.
	StalledSince *time.Time `json:"stalled_since,omitempty"`
}

// StepKey names the work of a step for comparing durations: the tool and its arguments.
// Two steps with the same key plan the same work.
func StepKey(s Step) string { return s.Tool + "\x00" + strings.Join(s.Args, "\x00") }

// History holds the durations seen so far: of finished steps by StepKey, and of server
// restarts.
type History struct {
	Steps    map[string][]float64
	Restarts []float64
}

// MinSamples is how many finished steps of the same kind an estimate needs.
const MinSamples = 3

// BuildHistory collects durations from finished jobs. Only steps that ended well count.
func BuildHistory(jobs []*Job) History {
	h := History{Steps: map[string][]float64{}}
	for _, j := range jobs {
		if j.Run.RestartSeconds > 0 {
			h.Restarts = append(h.Restarts, j.Run.RestartSeconds)
		}
		for i, rec := range j.Run.Steps {
			if i >= len(j.Spec.Steps) || rec.Outcome != OutcomeOK || rec.StartedAt == nil || rec.FinishedAt == nil {
				continue
			}
			key := StepKey(j.Spec.Steps[i])
			h.Steps[key] = append(h.Steps[key], rec.FinishedAt.Sub(*rec.StartedAt).Seconds())
		}
	}
	return h
}

func median(v []float64) float64 {
	s := append([]float64{}, v...)
	sort.Float64s(s)
	if n := len(s); n%2 == 1 {
		return s[n/2]
	} else {
		return (s[n/2-1] + s[n/2]) / 2
	}
}

// Step returns the usual duration of a step like s, when at least MinSamples are known.
func (h History) Step(s Step) (float64, bool) {
	v := h.Steps[StepKey(s)]
	if len(v) < MinSamples {
		return 0, false
	}
	return median(v), true
}

// Restart returns the usual duration of a server restart, when one has been seen.
func (h History) Restart() (float64, bool) {
	if len(h.Restarts) == 0 {
		return 0, false
	}
	return median(h.Restarts), true
}

// Job returns the usual duration of all of a job's steps, when every step has a basis.
func (h History) Job(spec JobSpec) (float64, bool) {
	total := 0.0
	for _, s := range spec.Steps {
		d, ok := h.Step(s)
		if !ok {
			return 0, false
		}
		total += d
	}
	return total, true
}

// ProgressOf works out how far an active job is.
func ProgressOf(j *Job, h History, now time.Time) *JobProgress {
	p := &JobProgress{Steps: len(j.Spec.Steps)}
	cur := -1
	for i, rec := range j.Run.Steps {
		switch {
		case rec.Final():
			p.StepsDone++
		case rec.Outcome == OutcomeRunning && cur < 0:
			cur = i
		}
	}
	// the time the steps after the current one will take, when history knows them all
	later, laterOK := 0.0, true
	for i, rec := range j.Run.Steps {
		if i == cur || rec.Final() || i >= len(j.Spec.Steps) {
			continue
		}
		d, ok := h.Step(j.Spec.Steps[i])
		later, laterOK = later+d, laterOK && ok
	}
	if cur < 0 {
		if laterOK && p.StepsDone < p.Steps {
			p.EtaSeconds = &later
		}
		return p
	}
	rec := j.Run.Steps[cur]
	p.Step, p.StepName = cur+1, rec.Name
	var stepLeft *float64
	if rec.Progress != nil {
		p.Report = rec.Progress
		f := (float64(p.StepsDone) + rec.Progress.Fraction()) / float64(max(p.Steps, 1))
		p.Fraction = &f
		if left, ok := rec.Progress.Remaining(now); ok {
			stepLeft = &left
		}
	}
	if stepLeft == nil && rec.StartedAt != nil && cur < len(j.Spec.Steps) {
		if d, ok := h.Step(j.Spec.Steps[cur]); ok {
			left := max(d-now.Sub(*rec.StartedAt).Seconds(), 0)
			stepLeft = &left
		}
	}
	p.StepEtaSeconds = stepLeft
	if rec.StalledSince != nil && !rec.StalledSince.IsZero() {
		p.StalledSince = rec.StalledSince
	}
	if stepLeft != nil && laterOK {
		total := *stepLeft + later
		p.EtaSeconds = &total
	}
	return p
}

// RunProgress is how far the queue is through its current run: from the moment it last
// went from empty and idle to having work, until it is empty again.
type RunProgress struct {
	Since    time.Time `json:"since"`
	Finished int       `json:"finished"` // jobs that ended in this run
	Running  int       `json:"running"`
	Pending  int       `json:"pending"`
	Total    int       `json:"total"`
	Fraction float64   `json:"fraction"`
	// EtaSeconds is set only when every remaining job, and every server restart ahead,
	// has a basis in history, and the queue is neither paused nor halted.
	EtaSeconds *float64 `json:"eta_seconds,omitempty"`
}
