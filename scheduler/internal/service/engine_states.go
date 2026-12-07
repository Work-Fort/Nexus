package service

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// EngineStateView is an engine state with what it means on this daemon now.
type EngineStateView struct {
	domain.EngineState
	// EngineConfigured: the engine the state names is in the configuration.
	EngineConfigured bool `json:"engine_configured"`
	// Image is the image reference the state names ("" when its engine is not configured).
	Image string `json:"image,omitempty"`
	// PendingJobs counts the queued and paused jobs that were made from the state.
	PendingJobs int `json:"pending_jobs"`
}

// EngineStateList is one page of engine states.
type EngineStateList struct {
	States []EngineStateView `json:"states"`
	Total  int               `json:"total"`
}

func (s *Service) viewEngineState(st *domain.EngineState, pending map[string]int) EngineStateView {
	v := EngineStateView{EngineState: *st, PendingJobs: pending[st.Name]}
	if set := s.cfg.Policy.Engine(st.Server.Engine); set != nil {
		v.EngineConfigured, v.Image = true, domain.EngineImageRef(set, st.Server)
	}
	return v
}

// pendingByEngineState counts the jobs that wait or are paused, by the state they were made from.
func (s *Service) pendingByEngineState(ctx context.Context) (map[string]int, error) {
	jobs, _, err := s.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobPending, domain.JobPaused}, Limit: 500})
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, j := range jobs {
		if j.Spec.EngineState != nil {
			out[j.Spec.EngineState.Name]++
		}
	}
	return out, nil
}

// ListEngineStates returns one page of engine states in name order.
func (s *Service) ListEngineStates(ctx context.Context, limit, offset int) (*EngineStateList, error) {
	states, total, err := s.store.ListEngineStates(ctx, limit, offset)
	if err != nil {
		return nil, err
	}
	pending, err := s.pendingByEngineState(ctx)
	if err != nil {
		return nil, err
	}
	out := &EngineStateList{States: []EngineStateView{}, Total: total}
	for _, st := range states {
		out.States = append(out.States, s.viewEngineState(st, pending))
	}
	return out, nil
}

// GetEngineState returns one engine state.
func (s *Service) GetEngineState(ctx context.Context, name string) (*EngineStateView, error) {
	st, err := s.store.GetEngineState(ctx, name)
	if err != nil {
		return nil, err
	}
	pending, err := s.pendingByEngineState(ctx)
	if err != nil {
		return nil, err
	}
	v := s.viewEngineState(st, pending)
	return &v, nil
}

// EngineStateSetResult says what storing an engine state did.
type EngineStateSetResult struct {
	State   EngineStateView `json:"state"`
	Created bool            `json:"created"`
}

// SetEngineState creates or replaces an engine state: the document {description, server} is
// checked by the rules of a job's server block, then stored, and a check against the machine
// starts in the background.
func (s *Service) SetEngineState(ctx context.Context, name string, raw []byte) (*EngineStateSetResult, error) {
	if !domain.ValidEngineStateName(name) {
		return nil, &domain.ValidationError{What: "engine state", Problems: []string{"name: letters, digits, dot, dash and underscore, at most 48"}}
	}
	desc, server, err := domain.ParseEngineStateDoc(raw, s.cfg.Policy)
	if err != nil {
		return nil, err
	}
	st := &domain.EngineState{Name: name, Description: desc, Server: server, Hash: domain.EngineStateHash(server)}
	if old, err := s.store.GetEngineState(ctx, name); err == nil {
		st.CreatedAt = old.CreatedAt
	}
	created, err := s.store.PutEngineState(ctx, st)
	if err != nil {
		return nil, err
	}
	s.log.Info("engine state stored", "engine_state", name, "created", created)
	go s.verifyEngineStateLater(name, st.Hash)
	s.changes.bump()
	pending, _ := s.pendingByEngineState(ctx)
	return &EngineStateSetResult{State: s.viewEngineState(st, pending), Created: created}, nil
}

// RemoveEngineState deletes an engine state. Jobs made from it keep their settings.
func (s *Service) RemoveEngineState(ctx context.Context, name string) error {
	if err := s.store.DeleteEngineState(ctx, name); err != nil {
		return err
	}
	s.log.Info("engine state removed", "engine_state", name)
	s.changes.bump()
	return nil
}

// checkEngineServer says what is wrong with an engine's settings now: the rules of the
// configuration, the directories on the machine and the image in the machine's store.
// A machine that cannot be asked is a problem too, in words.
func (s *Service) checkEngineServer(ctx context.Context, spec domain.ServerSpec) []string {
	problems := domain.CheckEngineServer(spec, s.cfg.Policy)
	set := s.cfg.Policy.Engine(spec.Engine)
	if len(problems) > 0 || set == nil {
		return problems
	}
	c, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if set.JobDirMount() {
		more, err := engineDirProblems(c, s.runner.mach, set, spec)
		if err != nil {
			return append(problems, "the test machine could not be asked about the directories")
		}
		problems = append(problems, more...)
	}
	ref := domain.EngineImageRef(set, spec)
	switch id, err := s.runner.mach.ImageID(c, ref); {
	case err != nil:
		problems = append(problems, "the test machine could not be asked about the image")
	case id == "":
		problems = append(problems, "the image "+ref+" is not on the test machine")
	}
	return problems
}

// VerifyEngineState checks the state now and stores the result.
func (s *Service) VerifyEngineState(ctx context.Context, name string) (*EngineStateView, error) {
	st, err := s.store.GetEngineState(ctx, name)
	if err != nil {
		return nil, err
	}
	problems := s.checkEngineServer(ctx, st.Server)
	st.Verify = &domain.EngineVerify{At: time.Now().UTC(), OK: len(problems) == 0, Problems: problems}
	if _, err := s.store.SetEngineVerify(ctx, name, st.Hash, *st.Verify); err != nil {
		return nil, err
	}
	s.changes.bump()
	pending, _ := s.pendingByEngineState(ctx)
	v := s.viewEngineState(st, pending)
	return &v, nil
}

func (s *Service) verifyEngineStateLater(name, hash string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if st, err := s.store.GetEngineState(ctx, name); err != nil || st.Hash != hash {
		return
	}
	if _, err := s.VerifyEngineState(ctx, name); err != nil {
		s.log.Warn("engine state check failed", "engine_state", name, "err", err)
	}
}

// resolveJobDoc fills in a job document whose server block names an engine state: the block is
// replaced by the state's settings with the job's overrides on top, and the result is checked
// like any hand-written block. A document without engine_state comes back unchanged.
func (s *Service) resolveJobDoc(ctx context.Context, raw []byte) ([]byte, *domain.EngineStateRef, error) {
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil || doc == nil || doc["server"] == nil {
		return raw, nil, nil
	}
	name, ok, err := domain.ServerEngineState(doc["server"])
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return raw, nil, nil
	}
	st, err := s.store.GetEngineState(ctx, name)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, nil, &domain.ValidationError{Problems: []string{"server.engine_state: there is no engine state " + name}}
		}
		return nil, nil, err
	}
	server, overrides, err := domain.ResolveEngineServer(st, doc["server"])
	if err != nil {
		return nil, nil, err
	}
	doc["server"] = server
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, nil, err
	}
	return out, &domain.EngineStateRef{Name: st.Name, Hash: st.Hash, Overrides: overrides}, nil
}

// EngineStateResolved is what a job that names an engine state, with some overrides, would run.
type EngineStateResolved struct {
	Name      string             `json:"name"`
	Hash      string             `json:"hash"`
	Overrides json.RawMessage    `json:"overrides,omitempty"`
	Server    *domain.ServerSpec `json:"server,omitempty"`
	Render    *RenderResult      `json:"render,omitempty"`
	// Problems: why the job would be refused. Warnings: what would make it fail later.
	Problems []string `json:"problems,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// ResolveEngineState shows the settings a job gets from the state with the overrides (a server
// block's own keys, or empty) put on top, and what is wrong with them. It changes nothing.
func (s *Service) ResolveEngineState(ctx context.Context, name string, overrides []byte) (*EngineStateResolved, error) {
	st, err := s.store.GetEngineState(ctx, name)
	if err != nil {
		return nil, err
	}
	block := map[string]json.RawMessage{}
	if len(strings.TrimSpace(string(overrides))) > 0 {
		if json.Unmarshal(overrides, &block) != nil || block == nil {
			return nil, &domain.ValidationError{Problems: []string{"overrides: an object with image_tag, flags, env, config, models_dir, memory_gib"}}
		}
	}
	block["engine_state"], _ = json.Marshal(name)
	in, _ := json.Marshal(block)
	out := &EngineStateResolved{Name: name, Hash: st.Hash}
	resolved, ov, err := domain.ResolveEngineServer(st, in)
	if err != nil {
		if problems, ok := IsValidation(err); ok {
			out.Problems = problems
			return out, nil
		}
		return nil, err
	}
	out.Overrides = ov
	spec, problems := domain.ParseServerBlock(resolved, s.cfg.Policy)
	if len(problems) > 0 {
		sort.Strings(problems)
		out.Problems = problems
		return out, nil
	}
	out.Server = &spec
	if out.Render, err = s.renderEngine(spec, ""); err != nil {
		return nil, err
	}
	jobSpec := &domain.JobSpec{Server: spec}
	if err := s.engineDirsValidate(ctx, jobSpec); err != nil {
		if more, ok := IsValidation(err); ok {
			out.Problems = more
			return out, nil
		}
		return nil, err
	}
	out.Warnings = s.Warnings(ctx, jobSpec)
	return out, nil
}
