// SPDX-License-Identifier: Apache-2.0
package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/config"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// SetBuildsBootstrap sets the bootstrap builds block: its allowed_volumes and the isolation and
// runtime defaults bound what a build:profile holder without node:admin may write.
func (s *Service) SetBuildsBootstrap(b *config.BuildsConfig) {
	s.cfgMu.Lock()
	s.buildsBoot = b
	s.cfgMu.Unlock()
	if s.runner != nil {
		s.runner.buildsBoot.Store(b)
	}
}

// OnBuildProfilesChange registers fn to be told the stored builds section after every build
// profile write or delete, so the daemon applies it without a restart.
func (s *Service) OnBuildProfilesChange(fn func(json.RawMessage)) {
	s.cfgMu.Lock()
	s.buildsObs = append(s.buildsObs, fn)
	s.cfgMu.Unlock()
}

// callerIsNodeAdmin reports whether the caller holds node:admin. A call without a caller is the
// daemon's own or comes from a daemon without authentication: it is trusted.
func (s *Service) callerIsNodeAdmin(ctx context.Context) bool {
	p, ok := rootdomain.PrincipalFromContext(ctx)
	if !ok || s.authPolicy == nil {
		return true
	}
	return s.authPolicy().IsNodeAdmin(p)
}

// readBuildsLocked reads the stored builds section; without one, the bootstrap block.
func (s *Service) readBuildsLocked(ctx context.Context) (*config.BuildsConfig, error) {
	raw, ok, err := s.store.GetConfigSection(ctx, domain.ConfigSectionBuilds)
	if err != nil {
		return nil, err
	}
	var b config.BuildsConfig
	switch {
	case ok:
		if err := json.Unmarshal(raw, &b); err != nil {
			return nil, fmt.Errorf("stored builds section: %w", err)
		}
	case s.buildsBoot != nil:
		data, err := json.Marshal(s.buildsBoot)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, &b); err != nil {
			return nil, err
		}
	}
	if b.Profiles == nil {
		b.Profiles = map[string]*config.BuildProfileConfig{}
	}
	return &b, nil
}

// ListBuildProfiles returns the stored build profiles.
func (s *Service) ListBuildProfiles(ctx context.Context) (map[string]*config.BuildProfileConfig, error) {
	if err := s.requireProfileAccess(ctx); err != nil {
		return nil, err
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	b, err := s.readBuildsLocked(ctx)
	if err != nil {
		return nil, err
	}
	return b.Profiles, nil
}

// GetBuildProfile returns one stored build profile.
func (s *Service) GetBuildProfile(ctx context.Context, name string) (*config.BuildProfileConfig, error) {
	profiles, err := s.ListBuildProfiles(ctx)
	if err != nil {
		return nil, err
	}
	p, ok := profiles[name]
	if !ok || p == nil {
		return nil, fmt.Errorf("build profile %q: %w", name, rootdomain.ErrNotFound)
	}
	return p, nil
}

// guardProfileLocked refuses a caller without node:admin a change to profile name whose old
// (existing) or new body has anything only node:admin may set.
func (s *Service) guardProfileLocked(ctx context.Context, name string, old, next *config.BuildProfileConfig) error {
	if s.callerIsNodeAdmin(ctx) {
		return nil
	}
	boot := s.buildsBoot
	if old != nil {
		if why := boot.ProfileNeedsNodeAdmin(name, old); len(why) > 0 {
			return forbidden("build profile %s has settings only node:admin may set (%s): only node:admin may change or delete it", name, strings.Join(why, ", "))
		}
	}
	if next != nil {
		if why := boot.ProfileNeedsNodeAdmin(name, next); len(why) > 0 {
			return forbidden("build:profile may not set %s on build profile %s: that needs node:admin", strings.Join(why, ", "), name)
		}
	}
	return nil
}

// PutBuildProfile creates or replaces build profile name and applies it at once.
func (s *Service) PutBuildProfile(ctx context.Context, name string, raw json.RawMessage) error {
	if err := s.requireProfileAccess(ctx); err != nil {
		return err
	}
	if !domain.ValidBuildName(name) {
		return fmt.Errorf("build profile name %q: lower case letters, digits, '_' and '-', starting with a letter, at most 32: %w", name, rootdomain.ErrValidation)
	}
	var next config.BuildProfileConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&next); err != nil {
		return fmt.Errorf("build profile %s: %v: %w", name, err, rootdomain.ErrValidation)
	}
	return s.writeBuildProfile(ctx, name, &next)
}

// DeleteBuildProfile removes build profile name and applies it at once.
func (s *Service) DeleteBuildProfile(ctx context.Context, name string) error {
	if err := s.requireProfileAccess(ctx); err != nil {
		return err
	}
	return s.writeBuildProfile(ctx, name, nil)
}

func (s *Service) writeBuildProfile(ctx context.Context, name string, next *config.BuildProfileConfig) error {
	s.cfgMu.Lock()
	b, err := s.readBuildsLocked(ctx)
	if err != nil {
		s.cfgMu.Unlock()
		return err
	}
	old := b.Profiles[name]
	if next == nil && old == nil {
		s.cfgMu.Unlock()
		return fmt.Errorf("build profile %q: %w", name, rootdomain.ErrNotFound)
	}
	if err := s.guardProfileLocked(ctx, name, old, next); err != nil {
		s.cfgMu.Unlock()
		return err
	}
	if next == nil {
		delete(b.Profiles, name)
	} else {
		b.Profiles[name] = next
	}
	body, err := json.Marshal(b)
	if err != nil {
		s.cfgMu.Unlock()
		return err
	}
	snap, err := s.readDBSnapshotLocked(ctx)
	if err != nil {
		s.cfgMu.Unlock()
		return err
	}
	snap.Builds = body
	if err := s.validateProposedSnapshot(snap); err != nil {
		s.cfgMu.Unlock()
		return err
	}
	if err := s.store.PutConfigSection(ctx, domain.ConfigSectionBuilds, body); err != nil {
		s.cfgMu.Unlock()
		return err
	}
	obs := append([]func(json.RawMessage){}, s.buildsObs...)
	s.cfgMu.Unlock()
	s.applyBuildProfiles(b)
	for _, fn := range obs {
		fn(body)
	}
	return nil
}

// applyBuildProfiles swaps the live policy's build profiles for b's, like a reload: running
// builds keep what they resolved, new submissions and later steps see the change.
func (s *Service) applyBuildProfiles(b *config.BuildsConfig) {
	cur := s.policy()
	if cur == nil || s.runner == nil || s.runner.pol == nil {
		return
	}
	set := (&config.Config{Builds: b}).BuildSettings()
	next := *cur
	if cur.Builds != nil {
		// slots, workspaces and retention are built once at start: only the profiles change
		bs := *cur.Builds
		bs.Profiles = set.Profiles
		set = &bs
	}
	next.Builds = set
	s.ReloadPolicy(&next)
}
