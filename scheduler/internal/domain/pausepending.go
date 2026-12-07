package domain

import "time"

// Wait kinds of a pause that has been asked for and has not happened yet (PausePending.Wait).
const (
	PauseWaitInstall = "install" // the job is installing its server; it pauses before its first step
	PauseWaitUnit    = "unit"    // the tool finishes the unit it is on (it reports progress)
	PauseWaitStep    = "step"    // the tool reports no progress: the pause lands when the step ends
	PauseWaitTasks   = "tasks"   // the tool was asked by file to finish its running tasks and exit
)

// PausePending says what a graceful pause that was asked for waits for, so that a person
// can decide between waiting and pause-job --now. It is set only while the job is still
// running; it is gone once the job is paused or the pause is taken back.
//
// What the runner knows is what the tool reports: the step it runs, and, if the tool writes a
// progress file, how many units are done and (optionally) the id of the unit in flight. It
// does not know how long the unit in flight will take. CurrentTaskStartedAt is when the
// runner saw the last unit finish or the unit id change, so it is as exact as its polling.
type PausePending struct {
	Mode             string    `json:"mode"`   // graceful
	Server           string    `json:"server"` // hold or yield: what the pause does to the server once it lands
	PauseRequestedAt time.Time `json:"pause_requested_at"`
	Wait             string    `json:"wait"`           // PauseWait*
	Step             string    `json:"step,omitempty"` // the step that runs
	// CurrentTask: the id the tool gave the unit in flight, or the step's name when the tool
	// reports no progress; empty when the tool gave none (a tool that runs several tasks at once).
	CurrentTask          string     `json:"current_task,omitempty"`
	CurrentTaskStartedAt *time.Time `json:"current_task_started_at,omitempty"`
	// Done, Total and Unit: the tool's last progress report (Total 0: none).
	Done  int    `json:"done,omitempty"`
	Total int    `json:"total,omitempty"`
	Unit  string `json:"unit,omitempty"`
	// TaskSecondsEstimate is an estimate, not a promise: the mean time of the units of this
	// step that finished while the runner watched it (at least two). Units vary; the one in
	// flight may take far longer or less. Absent when there is no such basis.
	TaskSecondsEstimate *float64 `json:"task_seconds_estimate,omitempty"`
	// ForceAfterSeconds: for wait "tasks", the pause is made by signal after this long
	// from CurrentTaskStartedAt (the time the tool was asked).
	ForceAfterSeconds int `json:"force_after_seconds,omitempty"`
}

// PendingPause works out what a pause request waits for, for the running step rec (nil while
// the job installs). byFile and limit are the tool's pause mode and wait limit. It returns nil
// for a request that is not graceful: that one lands at the next poll.
func PendingPause(req PauseRequest, rec *StepResult, byFile bool, limit time.Duration) *PausePending {
	if req.Mode != PauseGraceful {
		return nil
	}
	p := &PausePending{Mode: req.Mode, Server: req.Server, PauseRequestedAt: req.At}
	if rec == nil {
		p.Wait = PauseWaitInstall
		return p
	}
	p.Step = rec.Name
	switch {
	case byFile:
		p.Wait = PauseWaitTasks
		p.CurrentTaskStartedAt = rec.PauseAsked
		p.ForceAfterSeconds = int(limit.Seconds())
	case rec.Progress != nil:
		pr := rec.Progress
		p.Wait = PauseWaitUnit
		p.CurrentTask = pr.Current
		if !pr.Moved.IsZero() {
			t := pr.Moved
			p.CurrentTaskStartedAt = &t
		}
		p.Done, p.Total, p.Unit = pr.Done, pr.Total, pr.Unit
		p.TaskSecondsEstimate = pr.UnitSeconds()
	default:
		p.Wait = PauseWaitStep
		p.CurrentTask = rec.Name
		p.CurrentTaskStartedAt = rec.StartedAt
	}
	return p
}
