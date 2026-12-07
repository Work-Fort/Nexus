package client

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// spanWords is a length of time as "1 h 12 min", "5 min" or "40 s".
func spanWords(d time.Duration) string {
	s := int(d.Round(time.Second).Seconds())
	switch {
	case s < 0:
		s = 0
	case s >= 3600:
		return fmt.Sprintf("%d h %d min", s/3600, s%3600/60)
	case s >= 60:
		return fmt.Sprintf("%d min", s/60)
	}
	return fmt.Sprintf("%d s", s)
}

// PauseLine is the line "nexus status" prints while a graceful pause was asked for and the
// job has not paused yet: since when, what it waits for and since when that has run, and the
// way to stop it now. job is the answer for a job or for the queue (both carry pause_pending).
// It returns "" when no pause is pending.
func PauseLine(job []byte, now time.Time) string {
	var j struct {
		P *domain.PausePending `json:"pause_pending"`
	}
	if json.Unmarshal(job, &j) != nil || j.P == nil {
		return ""
	}
	return pauseWords(j.P, now, false)
}

// PauseNote is the same note, compact, for a line of "nexus list": no estimate and no hint.
func PauseNote(p *domain.PausePending, now time.Time) string {
	if p == nil {
		return ""
	}
	return pauseWords(p, now, true)
}

func pauseWords(p *domain.PausePending, now time.Time, compact bool) string {
	clock := func(t time.Time) string { return t.Local().Format("15:04") }
	line := fmt.Sprintf("Pausing (%s) since %s, %s", p.Server, clock(p.PauseRequestedAt), spanWords(now.Sub(p.PauseRequestedAt)))
	started := ""
	if p.CurrentTaskStartedAt != nil {
		started = " started " + clock(*p.CurrentTaskStartedAt)
	}
	var wait string
	switch p.Wait {
	case domain.PauseWaitInstall:
		wait = "waiting for the install to finish"
	case domain.PauseWaitTasks:
		wait = "waiting for the running tasks of step " + p.Step + " to finish"
		if p.CurrentTaskStartedAt != nil {
			wait += ", asked " + clock(*p.CurrentTaskStartedAt)
		}
		if p.ForceAfterSeconds > 0 {
			wait += fmt.Sprintf(", stopped by signal after %s", spanWords(time.Duration(p.ForceAfterSeconds)*time.Second))
		}
	case domain.PauseWaitStep:
		wait = "waiting for step " + p.CurrentTask + " to end" + started + " (its tool reports no progress)"
	default:
		unit := strings.TrimSuffix(p.Unit, "s")
		if unit == "" || unit == "item" || unit == "byte" || unit == "MiB" {
			unit = "unit"
		}
		switch {
		case p.CurrentTask != "":
			wait = fmt.Sprintf("waiting for %s %s%s", unit, p.CurrentTask, started)
		case p.Total > 0:
			wait = fmt.Sprintf("waiting for %s %d of %d%s", unit, p.Done+1, p.Total, started)
		default:
			wait = "waiting for the unit in flight" + started
		}
		if p.CurrentTask != "" && p.Total > 0 {
			wait += fmt.Sprintf(" (%d of %d done)", p.Done, p.Total)
		}
		if p.TaskSecondsEstimate != nil && !compact {
			wait += fmt.Sprintf(" · estimate: units took about %s each so far", spanWords(time.Duration(*p.TaskSecondsEstimate*float64(time.Second))))
		}
	}
	if compact {
		return line + " · " + wait
	}
	return line + " · " + wait + " · use pause-job --now to stop it now"
}
