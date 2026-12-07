package service

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// wishName is how a wish shows in the queue state: the state's name, "-" for the baseline unit.
func wishName(w *stateWish) string {
	switch {
	case w == nil:
		return ""
	case w.Baseline:
		return "-"
	}
	return w.Name
}

// StateView is a state with what it renders to on this machine's baseline unit.
type StateView struct {
	domain.NamedState
	Default   bool `json:"default"`
	Installed bool `json:"installed"`
	FromSeed  bool `json:"from_seed"`
	// What the state's unit is and asks for. Empty and zero when the baseline unit text
	// is not known yet (RenderError then says so).
	SHA256      string `json:"sha256,omitempty"`
	Slots       int    `json:"slots,omitempty"`
	Context     int    `json:"context,omitempty"`
	Image       string `json:"image,omitempty"`
	RenderError string `json:"render_error,omitempty"`
	FailedCode  string `json:"failed_code,omitempty"` // it could not be installed as it is now
}

// StateDetail adds the rendered unit and its diff against the baseline.
type StateDetail struct {
	StateView
	Unit           string `json:"unit,omitempty"`
	Diff           string `json:"diff,omitempty"`
	BaselineSHA256 string `json:"baseline_sha256"`
}

// StateList is one page of states and the pointers at them.
type StateList struct {
	States    []StateView `json:"states"`
	Total     int         `json:"total"`
	Default   string      `json:"default,omitempty"`
	Installed string      `json:"installed,omitempty"`
	Wanted    string      `json:"wanted,omitempty"`
	WhenIdle  string      `json:"when_idle,omitempty"`
}

func (s *Service) viewState(ctx context.Context, st *domain.NamedState, base string, def string, ms domain.MachineState, failed *stateFailure) (StateView, string) {
	v := StateView{NamedState: *st, Default: st.Name == def, Installed: ms.State == st.Name, FromSeed: st.Seed != ""}
	if base == "" {
		v.RenderError = "baseline_unknown"
		return v, ""
	}
	unit, err := domain.RenderUnit(base, st.Server)
	if err != nil {
		v.RenderError = "does_not_render"
		return v, ""
	}
	v.SHA256 = domain.SHA256Text(unit)
	if sum, err := domain.SummarizeUnit(unit); err == nil {
		v.Slots, v.Context, v.Image = sum.Sessions, sum.Context, sum.Image
	}
	if failed != nil && failed.Name == st.Name && failed.SHA == v.SHA256 {
		v.FailedCode = failed.Code
	}
	return v, unit
}

// ListStates returns one page of states in name order. It works with none and with many.
func (s *Service) ListStates(ctx context.Context, limit, offset int) (*StateList, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	states, total, err := s.store.ListStates(ctx, limit, offset)
	if err != nil {
		return nil, err
	}
	ms, err := loadMachineState(ctx, s.store)
	if err != nil {
		return nil, err
	}
	out := &StateList{States: []StateView{}, Total: total, Installed: ms.State,
		Wanted: wishName(readWish(ctx, s.store, keyStateWanted)), WhenIdle: wishName(readWish(ctx, s.store, keyStateWhenIdle))}
	out.Default, _, _ = s.store.GetSetting(ctx, keyStateDefault)
	base := s.knownBaseline(ctx)
	failed := readFailure(ctx, s.store)
	for _, st := range states {
		v, _ := s.viewState(ctx, st, base, out.Default, ms, failed)
		out.States = append(out.States, v)
	}
	return out, nil
}

// GetState returns one state with its rendered unit and diff.
func (s *Service) GetState(ctx context.Context, name string) (*StateDetail, error) {
	st, err := s.store.GetState(ctx, name)
	if err != nil {
		return nil, err
	}
	ms, err := loadMachineState(ctx, s.store)
	if err != nil {
		return nil, err
	}
	def, _, _ := s.store.GetSetting(ctx, keyStateDefault)
	base := s.knownBaseline(ctx)
	d := &StateDetail{BaselineSHA256: s.cfg.BaselineSHA}
	var unit string
	d.StateView, unit = s.viewState(ctx, st, base, def, ms, readFailure(ctx, s.store))
	if unit != "" {
		d.Unit, d.Diff = unit, domain.UnifiedDiff(base, unit)
	}
	return d, nil
}

// StateSetResult says what storing a state did.
type StateSetResult struct {
	State   StateView `json:"state"`
	Created bool      `json:"created"`
	// RestartsNow: the state is installed, so the server restarts with the new unit now.
	RestartsNow bool `json:"restarts_now"`
}

func validBy(by string) (string, error) {
	if by == "" {
		return "", nil
	}
	if !domain.ValidOwner(by) {
		return "", &domain.ValidationError{Problems: []string{"by: a short name (letters, digits, dot, dash, underscore)"}}
	}
	return by, nil
}

// SetState creates or replaces a state from {"description", "server"}. The server block
// is checked exactly as a job's.
func (s *Service) SetState(ctx context.Context, name string, raw []byte, by string) (*StateSetResult, error) {
	if !domain.ValidStateName(name) {
		return nil, &domain.ValidationError{Problems: []string{"name: letters, digits, dot, dash and underscore, at most 48"}}
	}
	by, err := validBy(by)
	if err != nil {
		return nil, err
	}
	desc, server, err := domain.ParseStateDoc(raw, s.cfg.Policy)
	if err != nil {
		return nil, err
	}
	base := s.knownBaseline(ctx)
	if base != "" {
		if _, err := domain.RenderUnit(base, server); err != nil {
			return nil, err // the edits do not apply to this machine's unit
		}
	}
	st := &domain.NamedState{Name: name, Description: desc, Server: server}
	if old, err := s.store.GetState(ctx, name); err == nil {
		st.CreatedAt = old.CreatedAt
	}
	created, err := s.store.PutState(ctx, st)
	if err != nil {
		return nil, err
	}
	kind := domain.ChangeChanged
	if created {
		kind = domain.ChangeCreated
	}
	_ = s.store.AddStateChange(ctx, domain.StateChange{Kind: kind, To: name, By: by})
	ms, _ := loadMachineState(ctx, s.store)
	def, _, _ := s.store.GetSetting(ctx, keyStateDefault)
	res := &StateSetResult{Created: created}
	res.State, _ = s.viewState(ctx, st, base, def, ms, nil)
	res.RestartsNow = ms.State == name && res.State.SHA256 != ms.StateSHA && s.runner.snapshot().CurrentJob == ""
	s.log.Info("state stored", "state", name, "created", created)
	s.runner.wake()
	s.changes.bump()
	return res, nil
}

// RemoveState deletes a state. A state that something points at is not removed.
func (s *Service) RemoveState(ctx context.Context, name, by string) error {
	by, err := validBy(by)
	if err != nil {
		return err
	}
	if _, err := s.store.GetState(ctx, name); err != nil {
		return err
	}
	ms, err := loadMachineState(ctx, s.store)
	if err != nil {
		return err
	}
	def, _, _ := s.store.GetSetting(ctx, keyStateDefault)
	switch {
	case def == name:
		return domain.Refused("the state is the default: choose another default (or none) first")
	case ms.State == name:
		return domain.Refused("the state is installed: apply another state (or the baseline unit) first")
	case wishName(readWish(ctx, s.store, keyStateWanted)) == name:
		return domain.Refused("the state is being applied: apply another state (or the baseline unit) first")
	case wishName(readWish(ctx, s.store, keyStateWhenIdle)) == name:
		return domain.Refused("the state is to be applied when the queue empties: apply another one when idle first")
	}
	if err := s.store.DeleteState(ctx, name); err != nil {
		return err
	}
	_ = s.store.AddStateChange(ctx, domain.StateChange{Kind: domain.ChangeRemoved, From: name, By: by})
	s.log.Info("state removed", "state", name)
	s.changes.bump()
	return nil
}

// StateDefaultResult says what a change of the default does.
type StateDefaultResult struct {
	Default string `json:"default"` // "" when there is none: the baseline unit is restored
	// RestartsNow: the queue is idle and nothing was applied by hand, so the machine goes
	// to the new default now. Otherwise it does at the end of the queue's work.
	RestartsNow bool `json:"restarts_now"`
	// Applied: what was applied by hand and therefore stays until the next job ("-" for
	// the baseline unit). Applying the default by hand switches now.
	Applied string `json:"applied,omitempty"`
}

// SetDefaultState designates the state the machine returns to when the queue's work ends.
// An empty name designates none: the baseline unit is then restored.
func (s *Service) SetDefaultState(ctx context.Context, name, by string) (*StateDefaultResult, error) {
	by, err := validBy(by)
	if err != nil {
		return nil, err
	}
	if name != "" {
		if _, err := s.store.GetState(ctx, name); err != nil {
			return nil, err
		}
		if err := s.store.SetSetting(ctx, keyStateDefault, name); err != nil {
			return nil, err
		}
	} else if err := s.store.DeleteSetting(ctx, keyStateDefault); err != nil {
		return nil, err
	}
	if f := readFailure(ctx, s.store); f != nil && f.Name == name {
		_ = s.store.DeleteSetting(ctx, keyStateFailed) // designated again: try it again
	}
	_ = s.store.AddStateChange(ctx, domain.StateChange{Kind: domain.ChangeDefault, To: name, By: by})
	ms, _ := loadMachineState(ctx, s.store)
	res := &StateDefaultResult{Default: name, Applied: wishName(readWish(ctx, s.store, keyStateWanted))}
	idle, _ := s.idleNow(ctx)
	res.RestartsNow = idle && readWish(ctx, s.store, keyStateWanted) == nil && ms.State != name && (name != "" || ms.Dirty)
	s.log.Info("default state set", "state", name)
	s.runner.wake()
	s.changes.bump()
	return res, nil
}

// idleNow reports whether the machine is free for a state right now, and if not, why.
func (s *Service) idleNow(ctx context.Context) (bool, string) {
	if code, halted, _ := s.store.GetSetting(ctx, keyHalted); halted && code != "" {
		return false, "the runner is halted: look at the test machine and clear the halt first"
	}
	if s.runner.snapshot().CurrentJob != "" {
		return false, "a job is running: the queue has the machine. Ask again with when_idle (--when-idle) to switch when the queue next empties"
	}
	if held, _, err := s.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobPaused}, Lane: domain.LaneMain, Limit: 50}); err == nil {
		for _, j := range held {
			if j.Run.Pause == nil || j.Run.Pause.Server != domain.ServerYield {
				return false, "a paused job holds the server: resume or cancel it first, or ask again with when_idle (--when-idle)"
			}
		}
	}
	_, paused, _ := s.store.GetSetting(ctx, keyPaused)
	// Background jobs do not use the server, so they do not keep a state from taking it.
	if counts, err := s.store.CountJobsIn(ctx, domain.LaneMain); err == nil && !paused {
		if counts[domain.JobPending]+counts[domain.JobInstalling]+counts[domain.JobRunning]+counts[domain.JobCollecting]+counts[domain.JobRestoring] > 0 {
			return false, "jobs are queued: the queue has the machine. Ask again with when_idle (--when-idle) to switch when the queue next empties"
		}
	}
	return true, ""
}

// StateApplyResult says what an apply request does.
type StateApplyResult struct {
	State string `json:"state"` // "" for the baseline unit
	// Applying: the runner installs it now. WhenIdle: it is installed once, when the
	// queue next empties. Restarts: the server restarts for it (it is not installed yet).
	Applying bool `json:"applying"`
	WhenIdle bool `json:"when_idle"`
	Restarts bool `json:"restarts"`
	Default  bool `json:"default"` // it is the default anyway
}

// ApplyState switches the machine to a state (or, with an empty name, to the baseline
// unit) while the queue has no work. With whenIdle it is done once when the queue next
// empties instead of being refused while the queue works. What is applied stays until the
// next job; after the queue's work the machine returns to the default.
func (s *Service) ApplyState(ctx context.Context, name string, whenIdle bool, by string) (*StateApplyResult, error) {
	by, err := validBy(by)
	if err != nil {
		return nil, err
	}
	wish := stateWish{Name: name, Baseline: name == "", By: by, At: time.Now().UTC()}
	if name != "" {
		if _, err := s.store.GetState(ctx, name); err != nil {
			return nil, err
		}
	}
	ms, err := loadMachineState(ctx, s.store)
	if err != nil {
		return nil, err
	}
	def, _, _ := s.store.GetSetting(ctx, keyStateDefault)
	res := &StateApplyResult{State: name, Default: def == name}
	res.Restarts = ms.State != name || (name == "" && ms.Dirty)
	idle, why := s.idleNow(ctx)
	b, _ := json.Marshal(wish)
	switch {
	case idle:
		if f := readFailure(ctx, s.store); f != nil && f.Name == name {
			_ = s.store.DeleteSetting(ctx, keyStateFailed) // asked for again: try it again
		}
		if err := s.store.SetSetting(ctx, keyStateWanted, string(b)); err != nil {
			return nil, err
		}
		_ = s.store.DeleteSetting(ctx, keyStateWhenIdle)
		res.Applying = true
	case whenIdle:
		if err := s.store.SetSetting(ctx, keyStateWhenIdle, string(b)); err != nil {
			return nil, err
		}
		_ = s.store.AddStateChange(ctx, domain.StateChange{Kind: domain.ChangeQueued, To: name, By: by})
		res.WhenIdle = true
	default:
		return nil, domain.Refused(why)
	}
	s.log.Info("state apply requested", "state", name, "when_idle", res.WhenIdle)
	s.runner.wake()
	s.changes.bump()
	return res, nil
}

// StateChanges returns the newest lines of the log of state changes.
func (s *Service) StateChanges(ctx context.Context, limit int) ([]domain.StateChange, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	out, err := s.store.ListStateChanges(ctx, limit)
	if out == nil {
		out = []domain.StateChange{}
	}
	return out, err
}

// SeedOutcome is what an import did with one state of a seed.
type SeedOutcome struct {
	Name string `json:"name"`
	// created, updated, replaced, unchanged, or skipped with Why: exists (a state of that
	// name was made through the API), changed (it was changed through the API since it
	// was seeded), removed (it was removed through the API).
	Outcome string `json:"outcome"`
	Why     string `json:"why,omitempty"`
}

// ImportResult is what an import did.
type ImportResult struct {
	States  []SeedOutcome `json:"states"`
	Default string        `json:"default,omitempty"` // set, kept, or "" when the seed names none
}

const seedDefaultKey = "@default"

// ImportStates brings the states of a seed document into the database. Without replace it
// only adds: a state is created when no state of that name exists and that seed was not
// applied before, and a state that is still exactly as its seed made it follows a changed
// seed. A state that was changed or removed through the API is left as it is. With
// replace, the seed wins. After the import the states are ordinary rows.
func (s *Service) ImportStates(ctx context.Context, raw []byte, replace bool, by string) (*ImportResult, error) {
	by, err := validBy(by)
	if err != nil {
		return nil, err
	}
	seeds, def, err := domain.ParseSeed(raw, s.cfg.Policy)
	if err != nil {
		return nil, err
	}
	res := &ImportResult{States: []SeedOutcome{}}
	for _, seed := range seeds {
		hash := seed.Hash()
		applied, had, err := s.store.AppliedSeed(ctx, seed.Name)
		if err != nil {
			return nil, err
		}
		cur, err := s.store.GetState(ctx, seed.Name)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return nil, err
		}
		out := SeedOutcome{Name: seed.Name}
		switch {
		case replace:
			out.Outcome = "replaced"
			if cur == nil {
				out.Outcome = "created"
			} else if cur.Seed == hash {
				out.Outcome = "unchanged"
			}
		case !had && cur == nil:
			out.Outcome = "created"
		case !had:
			out.Outcome, out.Why = "skipped", "exists"
		case applied == hash && cur != nil && cur.Seed == hash:
			out.Outcome = "unchanged"
		case cur == nil:
			out.Outcome, out.Why = "skipped", "removed"
		case cur.Seed != applied:
			out.Outcome, out.Why = "skipped", "changed"
		case applied == hash:
			out.Outcome = "unchanged"
		default:
			out.Outcome = "updated"
		}
		if out.Outcome == "created" || out.Outcome == "updated" || out.Outcome == "replaced" {
			st := &domain.NamedState{Name: seed.Name, Description: seed.Description, Server: seed.Server, Seed: hash}
			if _, err := s.store.PutState(ctx, st); err != nil {
				return nil, err
			}
			kind := domain.ChangeChanged
			if out.Outcome == "created" {
				kind = domain.ChangeCreated
			}
			_ = s.store.AddStateChange(ctx, domain.StateChange{Kind: kind, To: seed.Name, By: by})
		}
		if out.Outcome != "skipped" {
			if err := s.store.MarkSeed(ctx, seed.Name, hash); err != nil {
				return nil, err
			}
		}
		res.States = append(res.States, out)
	}
	if def != nil {
		// the default of a seed is taken once, and only while no default is designated
		_, had, err := s.store.AppliedSeed(ctx, seedDefaultKey)
		if err != nil {
			return nil, err
		}
		_, hasDef, _ := s.store.GetSetting(ctx, keyStateDefault)
		res.Default = "kept"
		if replace || (!had && !hasDef) {
			if *def != "" {
				if _, err := s.store.GetState(ctx, *def); err != nil {
					return nil, &domain.ValidationError{Problems: []string{"default: no state of that name exists after the import"}}
				}
			}
			if _, err := s.SetDefaultState(ctx, *def, by); err != nil {
				return nil, err
			}
			res.Default = "set"
		}
		if err := s.store.MarkSeed(ctx, seedDefaultKey, *def); err != nil {
			return nil, err
		}
	}
	s.log.Info("states imported", "states", len(res.States), "replace", replace)
	s.runner.wake()
	s.changes.bump()
	return res, nil
}
