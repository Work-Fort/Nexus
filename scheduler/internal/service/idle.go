package service

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Settings of the named states. A state is a database row; these only point at rows.
const (
	// keyStateDefault names the state the machine returns to when the queue's work ends.
	// Absent: the baseline unit is restored, as before states existed.
	keyStateDefault = "state_default"
	// keyStateWanted is what was applied by hand (a stateWish). It lasts until the next job.
	keyStateWanted = "state_wanted"
	// keyStateWhenIdle is a stateWish to carry out once, when the queue next empties.
	keyStateWhenIdle = "state_when_idle"
	// keyStateFailed remembers a state that could not be installed (a stateFailure), so
	// that it is not tried again and again. It is forgotten when the state is changed or
	// applied again.
	keyStateFailed = "state_failed"
)

// stateWish is a request to install a state, or (Baseline) the baseline unit.
type stateWish struct {
	Name     string    `json:"name,omitempty"`
	Baseline bool      `json:"baseline,omitempty"`
	By       string    `json:"by,omitempty"`
	At       time.Time `json:"at"`
}

// stateFailure is a state that could not be installed, with the unit it rendered to.
type stateFailure struct {
	Name string    `json:"name"`
	SHA  string    `json:"sha"`
	Code string    `json:"code"`
	At   time.Time `json:"at"`
}

func readWish(ctx context.Context, store domain.SettingStore, key string) *stateWish {
	raw, ok, err := store.GetSetting(ctx, key)
	if err != nil || !ok {
		return nil
	}
	var w stateWish
	if json.Unmarshal([]byte(raw), &w) != nil || (w.Name == "" && !w.Baseline) {
		return nil
	}
	return &w
}

func readFailure(ctx context.Context, store domain.SettingStore) *stateFailure {
	raw, ok, err := store.GetSetting(ctx, keyStateFailed)
	if err != nil || !ok {
		return nil
	}
	var f stateFailure
	if json.Unmarshal([]byte(raw), &f) != nil || f.Name == "" {
		return nil
	}
	return &f
}

// idleChoice is what the machine should run while the queue has no work: a state, or
// (st nil) the baseline unit.
type idleChoice struct {
	st   *domain.NamedState
	text string // the unit the state renders to
	sha  string
	by   string
}

// remember notes a unit's sha256 as written by this runner (the last twenty are kept).
func (r *Runner) remember(sha string) {
	ours := make([]string, 0, 20)
	for _, s := range r.ms.Ours {
		if s != sha {
			ours = append(ours, s)
		}
	}
	if len(ours) > 19 {
		ours = ours[len(ours)-19:]
	}
	r.ms.Ours = append(ours, sha)
}

// leaveState notes that a job takes the machine from the installed state.
func (r *Runner) leaveState(work context.Context, job string) {
	if r.ms.State == "" {
		return
	}
	_ = r.store.AddStateChange(work, domain.StateChange{Kind: domain.ChangeJob, From: r.ms.State, Job: job, By: "queue"})
	r.log.Info("the queue takes the machine from a state", "state", r.ms.State, "job", job)
	r.ms.State, r.ms.StateSHA, r.ms.StateSince = "", "", nil
}

// idleChoice decides what to run while the queue has no work: the state applied by hand,
// else the default state, else the baseline unit. A state that failed to install is
// passed over until it is changed or applied again.
func (r *Runner) idleChoice(work context.Context) (idleChoice, error) {
	wish := readWish(work, r.store, keyStateWanted)
	def, hasDef, _ := r.store.GetSetting(work, keyStateDefault)
	if wish == nil && !hasDef {
		return idleChoice{}, nil // no state is involved: nothing to read or render
	}
	if wish != nil && wish.Baseline {
		return idleChoice{by: wish.By}, nil
	}
	failed := readFailure(work, r.store)
	try := func(name, by string) (idleChoice, bool, error) {
		st, err := r.store.GetState(work, name)
		if errors.Is(err, domain.ErrNotFound) {
			return idleChoice{}, false, nil
		}
		if err != nil {
			return idleChoice{}, false, err
		}
		base, err := r.baselineText(work)
		if err != nil {
			return idleChoice{}, false, err
		}
		text, err := domain.RenderUnit(base, st.Server)
		if err != nil {
			return idleChoice{}, false, nil // does not render on this baseline: passed over
		}
		sha := domain.SHA256Text(text)
		if failed != nil && failed.Name == name && failed.SHA == sha {
			return idleChoice{}, false, nil
		}
		return idleChoice{st: st, text: text, sha: sha, by: by}, true, nil
	}
	if wish != nil {
		c, ok, err := try(wish.Name, wish.By)
		if err != nil || ok {
			return c, err
		}
		_ = r.store.DeleteSetting(work, keyStateWanted) // gone or failed: back to the default
	}
	if hasDef {
		c, ok, err := try(def, "queue")
		if err != nil || ok {
			return c, err
		}
	}
	return idleChoice{}, nil
}

// restoreIdle puts the machine into its configuration for the time without experiments:
// the state that was applied, else the default state, else the baseline unit. It is called
// where the queue's work ends (queue emptied or paused, after a failed or cancelled job,
// on a stop). It reports whether the server was restarted. Once the state is installed
// and verified, further calls do nothing: a state has no end and is never re-applied.
func (r *Runner) restoreIdle(work context.Context, force bool) (bool, error) {
	if r.cfg.BaselineUnmanaged {
		return false, nil // the baseline and its states are not this daemon's
	}
	// A state that was asked for "when the queue next empties" becomes the one to install
	// as soon as nothing is pending (also right after the last job, so that the default
	// is not installed first only to be replaced).
	if v, ok, _ := r.store.GetSetting(work, keyStateWhenIdle); ok {
		if counts, err := r.store.CountJobsIn(work, domain.LaneMain); err == nil && counts[domain.JobPending] == 0 {
			_ = r.store.SetSetting(work, keyStateWanted, v)
			_ = r.store.DeleteSetting(work, keyStateWhenIdle)
		}
	}
	c, err := r.idleChoice(work)
	if err != nil {
		return false, err
	}
	if c.st == nil {
		return r.restoreBaseline(work, force || r.ms.State != "")
	}
	if !force && r.ms.State == c.st.Name && r.ms.StateSHA == c.sha && !r.ms.DirtyRestart {
		return false, nil
	}
	return r.installState(work, c)
}

// installState writes a state's unit, restarts the server and verifies it: the unit's
// sha256, then the slots and context the unit itself asks for. A state that cannot be
// installed is marked as failed and the next choice is taken (in the end the baseline).
func (r *Runner) installState(work context.Context, c idleChoice) (bool, error) {
	if err := r.stopEngine(work); err != nil {
		return false, err
	}
	st := c.st
	sum, err := domain.SummarizeUnit(c.text)
	if err != nil {
		return r.stateFailed(work, c, domain.CodeInvalidJob, false)
	}
	from := r.ms.State
	restarted := false
	if c.sha != r.cfg.BaselineSHA {
		r.ledMachineWork("state", st.Name)
	}
	if c.sha == r.cfg.BaselineSHA {
		// a state without edits is the baseline unit under a name
		if restarted, err = r.restoreBaseline(work, true); err != nil {
			return false, err
		}
	} else {
		_, cur, err := r.remoteKind(work)
		if err != nil {
			return false, err // a unit changed by someone else is never written over
		}
		if cur != c.sha || r.ms.DirtyRestart || !r.srv.Healthy(work) {
			imageID, err := r.mach.ImageID(work, sum.Image)
			if err != nil {
				return false, err
			}
			if st.Server.ImageName != "" && imageID == "" {
				return r.stateFailed(work, c, domain.CodeImageAbsent, false) // a local image is never pulled
			}
			if st.Server.ImageTag != "" && imageID == "" {
				return r.stateFailed(work, c, domain.CodeImageMissing, false)
			}
			r.remember(c.sha)
			r.ms.Dirty, r.ms.DirtyRestart, r.ms.InstalledJob, r.ms.InstalledKey = true, true, "", st.Server.Key()
			r.ms.ImageID = imageID
			r.ms.State, r.ms.StateSHA, r.ms.StateSince = "", "", nil
			if err := r.saveMS(work); err != nil {
				return false, err
			}
			if err := r.mach.WriteUnit(work, c.text, domain.VolumeDirs(st.Server)); err != nil {
				return false, err
			}
			if sha, err := r.mach.UnitSHA(work); err != nil {
				return false, err
			} else if sha != c.sha {
				return r.stateFailed(work, c, domain.CodeInstallSHA, true)
			}
			since, err := r.mach.Now(work)
			if err != nil {
				return false, err
			}
			restartBegan := time.Now()
			if err := r.mach.RestartService(work); err != nil {
				return false, err
			}
			if err := r.companions(work, st.Server.StoppedCompanions()); err != nil {
				var failure *domain.JobFailure
				if errors.As(err, &failure) {
					return r.stateFailed(work, c, failure.Code, true)
				}
				return false, err
			}
			if why, _ := r.waitHealth(work, work, false); why != "" {
				r.rec.ServerRestart(why, 0)
				return r.stateFailed(work, c, why, true)
			}
			r.rec.ServerRestart("ok", time.Since(restartBegan).Seconds())
			r.ms.DirtyRestart, r.ms.ServerStopped, r.ms.Configured, r.ms.Since = false, false, r.journal(work, since).Configured, since
			restarted = true
		}
		if err := r.companions(work, st.Server.StoppedCompanions()); err != nil {
			var failure *domain.JobFailure
			if errors.As(err, &failure) {
				return r.stateFailed(work, c, failure.Code, true)
			}
			return false, err
		}
		// the server that answers must be running this unit
		if p, err := r.srv.Props(work); err != nil || (sum.Sessions > 0 && sum.Context > 0 && (p.TotalSlots != sum.Sessions || p.NCtx != sum.Context)) {
			return r.stateFailed(work, c, domain.CodePropsMismatch, true)
		}
		r.ms.Dirty, r.ms.InstalledJob, r.ms.InstalledKey = true, "", st.Server.Key()
	}
	// a state is never called installed while an engine's container exists
	if err := r.engineContainersLeft(work); err != nil {
		return false, err
	}
	now := time.Now().UTC()
	r.ms.State, r.ms.StateSHA, r.ms.StateSince, r.ms.InstalledSHA = st.Name, c.sha, &now, c.sha
	if err := r.saveMS(work); err != nil {
		return false, err
	}
	_ = r.store.DeleteSetting(work, keyStateFailed)
	_ = r.store.AddStateChange(work, domain.StateChange{Kind: domain.ChangeInstalled, From: from, To: st.Name, By: c.by})
	r.log.Info("state installed and verified", "state", st.Name, "sha", c.sha[:12], "slots", sum.Sessions, "n_ctx", sum.Context, "restarted", restarted)
	r.notify(work, r.cfg.Policy.DefaultTopic, "state installed "+st.Name, map[string]any{
		"state": st.Name, "sha": c.sha[:12], "slots": sum.Sessions, "n_ctx": sum.Context, "restarted": restarted}, 2)
	r.changes.bump()
	return restarted, nil
}

// stateFailed marks a state as not installable and goes on to the next choice. touched
// says that the unit may have been written or the server restarted for it.
func (r *Runner) stateFailed(work context.Context, c idleChoice, code string, touched bool) (bool, error) {
	b, _ := json.Marshal(stateFailure{Name: c.st.Name, SHA: c.sha, Code: code, At: time.Now().UTC()})
	if err := r.store.SetSetting(work, keyStateFailed, string(b)); err != nil {
		return false, err
	}
	_ = r.store.AddStateChange(work, domain.StateChange{Kind: domain.ChangeFailed, To: c.st.Name, By: c.by, Code: code})
	r.log.Error("state not installed", "state", c.st.Name, "code", code)
	r.notify(work, r.cfg.Policy.DefaultTopic, "state failed "+c.st.Name, map[string]any{"state": c.st.Name, "error": code}, 4)
	// If the unit was written the server may be down: make sure of the next choice.
	return r.restoreIdle(work, touched)
}

// companions brings the model server's companion units in line with the configuration
// that is being installed: those it wants stopped are stopped (and noted, before the
// stop, as ours to start again); those this runner stopped earlier and that are no longer
// to be stopped are started again. Each is verified afterwards. A unit that does not
// follow is an error: a FatalError when one could not be started again (the machine is
// not as it should be), a JobFailure when one could not be stopped.
func (r *Runner) companions(work context.Context, stop []string) error {
	want := map[string]bool{}
	for _, unit := range stop {
		want[unit] = true
	}
	// start again what an earlier configuration stopped
	var still []string
	for _, unit := range r.ms.StoppedCompanions {
		if want[unit] {
			still = append(still, unit)
			continue
		}
		if err := r.mach.StartCompanion(work, unit); err != nil {
			return err
		}
		if active, err := r.mach.CompanionActive(work, unit); err != nil {
			return err
		} else if !active {
			r.log.Error("companion unit did not start again", "unit", unit)
			return fatal(domain.CodeCompanionRestore)
		}
		r.log.Info("companion unit started again", "unit", unit)
	}
	if len(still) != len(r.ms.StoppedCompanions) {
		r.ms.StoppedCompanions = still
		if err := r.saveMS(work); err != nil {
			return err
		}
	}
	for _, unit := range stop {
		if !slices.Contains(r.cfg.Policy.Companions, unit) {
			return &domain.JobFailure{Code: domain.CodeCompanionStop} // no longer allowed by the configuration
		}
		if !slices.Contains(r.ms.StoppedCompanions, unit) {
			r.ms.StoppedCompanions = append(r.ms.StoppedCompanions, unit)
			if err := r.saveMS(work); err != nil {
				return err
			}
		}
		// a restart of the model server may have started it again: look before stopping
		if active, err := r.mach.CompanionActive(work, unit); err != nil {
			return err
		} else if !active {
			continue
		}
		if err := r.mach.StopCompanion(work, unit); err != nil {
			return err
		}
		if active, err := r.mach.CompanionActive(work, unit); err != nil {
			return err
		} else if active {
			r.log.Error("companion unit did not stop", "unit", unit)
			return &domain.JobFailure{Code: domain.CodeCompanionStop}
		}
		r.log.Info("companion unit stopped", "unit", unit)
	}
	return nil
}
