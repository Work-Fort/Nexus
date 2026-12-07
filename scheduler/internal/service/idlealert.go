package service

import (
	"context"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// idleWatch posts once when the main lane has been idle for usage.idle_alert_minutes with
// nothing to run (idle_empty: not a paused or halted queue, not a reservation holding the
// lane), and once more when that idle ends in work. It reads the ledger's open interval, so
// what it calls idle is what the ledger records. The post is marked on the interval
// (alerted) so that it is made once, and a daemon that restarts does not post it again for
// an interval it already posted.
func (r *Runner) idleWatch(ctx context.Context) {
	after := r.cfg.Usage.IdleAlert
	if after <= 0 || r.led == nil {
		return
	}
	poll := r.cfg.Usage.IdlePoll
	if poll <= 0 {
		poll = 30 * time.Second
	}
	t := time.NewTicker(poll)
	defer t.Stop()
	work := context.WithoutCancel(ctx)
	var posted int64   // the id of the idle interval an alert was posted for
	var postedAt int64 // when that interval began
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cur, ok := r.led.Current(r.led.mainLane())
		if !ok {
			continue
		}
		if posted != 0 && cur.ID != posted {
			// the interval the alert was posted for has ended
			if domain.ClassOf(cur.Kind) == domain.UsageBusy {
				idle := time.UnixMilli(cur.StartMS).Sub(time.UnixMilli(postedAt)).Round(time.Minute)
				r.notify(work, r.cfg.Policy.DefaultTopic, "main lane busy again", map[string]any{
					"machine": r.cfg.MachineName, "idle_minutes": int(idle.Minutes()), "job": cur.JobID, "owner": cur.Owner}, 3)
			}
			posted = 0
		}
		if cur.Kind != domain.UsageIdleEmpty || cur.Alerted || cur.ID == posted {
			continue
		}
		if r.now().Sub(time.UnixMilli(cur.StartMS)) < after {
			continue
		}
		minutes := int(r.now().Sub(time.UnixMilli(cur.StartMS)).Minutes())
		r.notify(work, r.cfg.Policy.DefaultTopic, "main lane idle", map[string]any{
			"machine": r.cfg.MachineName, "idle_minutes": minutes,
			"since": time.UnixMilli(cur.StartMS).UTC().Format(time.RFC3339),
			"note":  fmt.Sprintf("nothing has run on the main lane for %d minutes", minutes)}, 3)
		if err := r.store.UsageSetAlerted(work, cur.ID); err != nil {
			r.log.Warn("usage ledger: mark the idle alert", "error", errText(err))
		}
		r.led.markAlerted(r.led.mainLane(), cur.ID)
		posted, postedAt = cur.ID, cur.StartMS
	}
}
