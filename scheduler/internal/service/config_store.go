// SPDX-License-Identifier: Apache-2.0
package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

var configKeyRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,38}$`)

func isValidConfigSection(sec string) bool {
	switch sec {
	case domain.ConfigSectionClusterLinks, domain.ConfigSectionBaseline, domain.ConfigSectionGPUClocks,
		domain.ConfigSectionCluster, domain.ConfigSectionPeers, domain.ConfigSectionListen,
		domain.ConfigSectionBuilds, domain.ConfigSectionMemory, domain.ConfigSectionCloudPools,
		domain.ConfigSectionExec:
		return true
	default:
		return false
	}
}

func validateJSONPayload(raw json.RawMessage, wantArray bool) (json.RawMessage, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || !json.Valid([]byte(trimmed)) {
		return nil, fmt.Errorf("invalid JSON payload: %w", rootdomain.ErrValidation)
	}
	if wantArray {
		if !strings.HasPrefix(trimmed, "[") {
			return nil, fmt.Errorf("expected JSON array: %w", rootdomain.ErrValidation)
		}
	} else if !strings.HasPrefix(trimmed, "{") {
		return nil, fmt.Errorf("expected JSON object: %w", rootdomain.ErrValidation)
	}
	return json.RawMessage(trimmed), nil
}

func (s *Service) readDBSnapshotLocked(ctx context.Context) (domain.DBConfigSnapshot, error) {
	tools, err := s.store.ListConfigTools(ctx)
	if err != nil {
		return domain.DBConfigSnapshot{}, err
	}
	engines, err := s.store.ListConfigEngines(ctx)
	if err != nil {
		return domain.DBConfigSnapshot{}, err
	}
	snap := domain.DBConfigSnapshot{Tools: tools, Engines: engines}
	if raw, ok, err := s.store.GetConfigSection(ctx, domain.ConfigSectionClusterLinks); err != nil {
		return domain.DBConfigSnapshot{}, err
	} else if ok {
		snap.ClusterLinks = raw
	}
	if raw, ok, err := s.store.GetConfigSection(ctx, domain.ConfigSectionBaseline); err != nil {
		return domain.DBConfigSnapshot{}, err
	} else if ok {
		snap.Baseline = raw
	}
	if raw, ok, err := s.store.GetConfigSection(ctx, domain.ConfigSectionGPUClocks); err != nil {
		return domain.DBConfigSnapshot{}, err
	} else if ok {
		snap.GPUClocks = raw
	}
	if raw, ok, err := s.store.GetConfigSection(ctx, domain.ConfigSectionCluster); err != nil {
		return domain.DBConfigSnapshot{}, err
	} else if ok {
		snap.Cluster = raw
	}
	if raw, ok, err := s.store.GetConfigSection(ctx, domain.ConfigSectionPeers); err != nil {
		return domain.DBConfigSnapshot{}, err
	} else if ok {
		snap.Peers = raw
	}
	if raw, ok, err := s.store.GetConfigSection(ctx, domain.ConfigSectionListen); err != nil {
		return domain.DBConfigSnapshot{}, err
	} else if ok {
		snap.Listen = raw
	}
	if raw, ok, err := s.store.GetConfigSection(ctx, domain.ConfigSectionBuilds); err != nil {
		return domain.DBConfigSnapshot{}, err
	} else if ok {
		snap.Builds = raw
	}
	if raw, ok, err := s.store.GetConfigSection(ctx, domain.ConfigSectionMemory); err != nil {
		return domain.DBConfigSnapshot{}, err
	} else if ok {
		snap.Memory = raw
	}
	if raw, ok, err := s.store.GetConfigSection(ctx, domain.ConfigSectionCloudPools); err != nil {
		return domain.DBConfigSnapshot{}, err
	} else if ok {
		snap.CloudPools = raw
	}
	if raw, ok, err := s.store.GetConfigSection(ctx, domain.ConfigSectionExec); err != nil {
		return domain.DBConfigSnapshot{}, err
	} else if ok {
		snap.Exec = raw
	}
	// With consensus, cloud_pools and exec are cluster-wide: use the replicated copies.
	if raw, found, ok, err := s.replicatedCloudPools(); err != nil {
		return domain.DBConfigSnapshot{}, err
	} else if ok {
		snap.CloudPools = nil
		if found {
			snap.CloudPools = raw
		}
	}
	if raw, found, ok, err := s.replicatedSection(domain.ConfigSectionExec); err != nil {
		return domain.DBConfigSnapshot{}, err
	} else if ok {
		snap.Exec = nil
		if found {
			snap.Exec = raw
		}
	}
	return snap, nil
}

func (s *Service) validateProposedSnapshot(snap domain.DBConfigSnapshot) error {
	if s.validateDBConfig == nil {
		return nil
	}
	if err := s.validateDBConfig(snap); err != nil {
		return fmt.Errorf("%w: %v", rootdomain.ErrValidation, err)
	}
	return nil
}

// GetDBConfig returns the full dynamic configuration snapshot currently stored in SQLite.
func (s *Service) GetDBConfig(ctx context.Context) (domain.DBConfigSnapshot, error) {
	if err := s.requireConfigAccess(ctx); err != nil {
		return domain.DBConfigSnapshot{}, err
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.readDBSnapshotLocked(ctx)
}

// ListConfigTools returns all tool definitions persisted in SQLite.
func (s *Service) ListConfigTools(ctx context.Context) (map[string]json.RawMessage, error) {
	if err := s.requireConfigAccess(ctx); err != nil {
		return nil, err
	}
	return s.store.ListConfigTools(ctx)
}

// PutConfigTool validates and persists a named tool definition in SQLite.
func (s *Service) PutConfigTool(ctx context.Context, name string, payload json.RawMessage) error {
	if err := s.requireConfigAccess(ctx); err != nil {
		return err
	}
	if !configKeyRE.MatchString(name) {
		return fmt.Errorf("invalid tool name %q: %w", name, rootdomain.ErrValidation)
	}
	clean, err := validateJSONPayload(payload, false)
	if err != nil {
		return err
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	snap, err := s.readDBSnapshotLocked(ctx)
	if err != nil {
		return err
	}
	if snap.Tools == nil {
		snap.Tools = map[string]json.RawMessage{}
	}
	snap.Tools[name] = clean
	if err := s.validateProposedSnapshot(snap); err != nil {
		return err
	}
	return s.store.PutConfigTool(ctx, name, clean)
}

// DeleteConfigTool removes a tool definition from SQLite after validating the resulting config.
func (s *Service) DeleteConfigTool(ctx context.Context, name string) error {
	if err := s.requireConfigAccess(ctx); err != nil {
		return err
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	snap, err := s.readDBSnapshotLocked(ctx)
	if err != nil {
		return err
	}
	if _, exists := snap.Tools[name]; !exists {
		return fmt.Errorf("tool %q: %w", name, domain.ErrNotFound)
	}
	delete(snap.Tools, name)
	if err := s.validateProposedSnapshot(snap); err != nil {
		return err
	}
	return s.store.DeleteConfigTool(ctx, name)
}

// ListConfigEngines returns all engine definitions persisted in SQLite.
func (s *Service) ListConfigEngines(ctx context.Context) (map[string]json.RawMessage, error) {
	if err := s.requireConfigAccess(ctx); err != nil {
		return nil, err
	}
	return s.store.ListConfigEngines(ctx)
}

// PutConfigEngine validates and persists a named engine definition in SQLite.
func (s *Service) PutConfigEngine(ctx context.Context, name string, payload json.RawMessage) error {
	if err := s.requireConfigAccess(ctx); err != nil {
		return err
	}
	if !configKeyRE.MatchString(name) {
		return fmt.Errorf("invalid engine name %q: %w", name, rootdomain.ErrValidation)
	}
	clean, err := validateJSONPayload(payload, false)
	if err != nil {
		return err
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	snap, err := s.readDBSnapshotLocked(ctx)
	if err != nil {
		return err
	}
	if snap.Engines == nil {
		snap.Engines = map[string]json.RawMessage{}
	}
	snap.Engines[name] = clean
	if err := s.validateProposedSnapshot(snap); err != nil {
		return err
	}
	return s.store.PutConfigEngine(ctx, name, clean)
}

// DeleteConfigEngine removes an engine definition from SQLite after validating the resulting config.
func (s *Service) DeleteConfigEngine(ctx context.Context, name string) error {
	if err := s.requireConfigAccess(ctx); err != nil {
		return err
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	snap, err := s.readDBSnapshotLocked(ctx)
	if err != nil {
		return err
	}
	if _, exists := snap.Engines[name]; !exists {
		return fmt.Errorf("engine %q: %w", name, domain.ErrNotFound)
	}
	delete(snap.Engines, name)
	if err := s.validateProposedSnapshot(snap); err != nil {
		return err
	}
	return s.store.DeleteConfigEngine(ctx, name)
}

// GetConfigSection returns one SQLite-backed config section (cluster_links, baseline, or gpu_clocks).
func (s *Service) GetConfigSection(ctx context.Context, section string) (json.RawMessage, bool, error) {
	if err := s.requireConfigAccess(ctx); err != nil {
		return nil, false, err
	}
	if !isValidConfigSection(section) {
		return nil, false, fmt.Errorf("unknown config section %q: %w", section, rootdomain.ErrValidation)
	}
	if isReplicatedSection(section) {
		if raw, found, ok, err := s.replicatedSection(section); ok {
			return raw, found, err
		}
	}
	return s.store.GetConfigSection(ctx, section)
}

// PutConfigSection validates and persists a SQLite-backed config section.
func (s *Service) PutConfigSection(ctx context.Context, section string, payload json.RawMessage) error {
	if err := s.requireConfigAccess(ctx); err != nil {
		return err
	}
	if !isValidConfigSection(section) {
		return fmt.Errorf("unknown config section %q: %w", section, rootdomain.ErrValidation)
	}
	wantArray := section == domain.ConfigSectionClusterLinks || section == domain.ConfigSectionListen
	clean, err := validateJSONPayload(payload, wantArray)
	if err != nil {
		return err
	}
	if section == domain.ConfigSectionExec {
		if clean, err = cleanExecSection(clean); err != nil {
			return err
		}
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	snap, err := s.readDBSnapshotLocked(ctx)
	if err != nil {
		return err
	}
	switch section {
	case domain.ConfigSectionClusterLinks:
		snap.ClusterLinks = clean
	case domain.ConfigSectionBaseline:
		snap.Baseline = clean
	case domain.ConfigSectionGPUClocks:
		snap.GPUClocks = clean
	case domain.ConfigSectionCluster:
		snap.Cluster = clean
	case domain.ConfigSectionPeers:
		snap.Peers = clean
	case domain.ConfigSectionListen:
		snap.Listen = clean
	case domain.ConfigSectionBuilds:
		snap.Builds = clean
	case domain.ConfigSectionMemory:
		snap.Memory = clean
	case domain.ConfigSectionCloudPools:
		snap.CloudPools = clean
	case domain.ConfigSectionExec:
		snap.Exec = clean
	}
	if isReplicatedSection(section) {
		prev, prevFound, replicated, err := s.replicatedSection(section)
		if err != nil {
			return err
		}
		if replicated {
			if err := s.validateProposedSnapshot(snap); err != nil {
				return err
			}
			// The FSM's config observer notifies every node, this one included.
			return s.proposeSection(ctx, section, prev, prevFound, clean)
		}
	}
	if err := s.validateProposedSnapshot(snap); err != nil {
		return err
	}
	if err := s.store.PutConfigSection(ctx, section, clean); err != nil {
		return err
	}
	if section == domain.ConfigSectionCloudPools {
		s.NotifyCloudPools(clean)
	}
	return nil
}

// ImportDBConfig validates and writes multiple DB-backed configuration sections at once.
func (s *Service) ImportDBConfig(ctx context.Context, in domain.DBConfigSnapshot, overwrite bool) (domain.DBConfigSnapshot, error) {
	if err := s.requireConfigAccess(ctx); err != nil {
		return domain.DBConfigSnapshot{}, err
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()

	cur, err := s.readDBSnapshotLocked(ctx)
	if err != nil {
		return domain.DBConfigSnapshot{}, err
	}
	target, err := mergeDBSnapshots(cur, in, overwrite)
	if err != nil {
		return domain.DBConfigSnapshot{}, err
	}
	if err := s.validateProposedSnapshot(target); err != nil {
		return domain.DBConfigSnapshot{}, err
	}
	if err := s.applyDBSnapshot(ctx, cur, target); err != nil {
		return domain.DBConfigSnapshot{}, err
	}
	if !bytes.Equal(cur.CloudPools, target.CloudPools) {
		s.NotifyCloudPools(target.CloudPools)
	}
	now := time.Now().UTC()
	target.UpdatedAt = &now
	return target, nil
}

func mergeDBSnapshots(cur, in domain.DBConfigSnapshot, overwrite bool) (domain.DBConfigSnapshot, error) {
	target := domain.DBConfigSnapshot{
		Tools:        map[string]json.RawMessage{},
		Engines:      map[string]json.RawMessage{},
		ClusterLinks: cur.ClusterLinks,
		Baseline:     cur.Baseline,
		GPUClocks:    cur.GPUClocks,
		Cluster:      cur.Cluster,
		Peers:        cur.Peers,
		Listen:       cur.Listen,
		Builds:       cur.Builds,
		Memory:       cur.Memory,
		CloudPools:   cur.CloudPools,
		Exec:         cur.Exec,
	}
	if !overwrite {
		for k, v := range cur.Tools {
			target.Tools[k] = v
		}
		for k, v := range cur.Engines {
			target.Engines[k] = v
		}
	}
	for k, v := range in.Tools {
		if !configKeyRE.MatchString(k) {
			return domain.DBConfigSnapshot{}, fmt.Errorf("invalid tool name %q: %w", k, rootdomain.ErrValidation)
		}
		clean, err := validateJSONPayload(v, false)
		if err != nil {
			return domain.DBConfigSnapshot{}, err
		}
		if _, exists := target.Tools[k]; exists && !overwrite {
			return domain.DBConfigSnapshot{}, fmt.Errorf("tool %q already exists (pass overwrite=true): %w", k, rootdomain.ErrValidation)
		}
		target.Tools[k] = clean
	}
	for k, v := range in.Engines {
		if !configKeyRE.MatchString(k) {
			return domain.DBConfigSnapshot{}, fmt.Errorf("invalid engine name %q: %w", k, rootdomain.ErrValidation)
		}
		clean, err := validateJSONPayload(v, false)
		if err != nil {
			return domain.DBConfigSnapshot{}, err
		}
		if _, exists := target.Engines[k]; exists && !overwrite {
			return domain.DBConfigSnapshot{}, fmt.Errorf("engine %q already exists (pass overwrite=true): %w", k, rootdomain.ErrValidation)
		}
		target.Engines[k] = clean
	}
	if len(in.ClusterLinks) > 0 {
		clean, err := validateJSONPayload(in.ClusterLinks, true)
		if err != nil {
			return domain.DBConfigSnapshot{}, err
		}
		if len(cur.ClusterLinks) > 0 && !overwrite {
			return domain.DBConfigSnapshot{}, fmt.Errorf("cluster_links already set (pass overwrite=true): %w", rootdomain.ErrValidation)
		}
		target.ClusterLinks = clean
	} else if overwrite {
		target.ClusterLinks = nil
	}
	if len(in.Baseline) > 0 {
		clean, err := validateJSONPayload(in.Baseline, false)
		if err != nil {
			return domain.DBConfigSnapshot{}, err
		}
		if len(cur.Baseline) > 0 && !overwrite {
			return domain.DBConfigSnapshot{}, fmt.Errorf("baseline already set (pass overwrite=true): %w", rootdomain.ErrValidation)
		}
		target.Baseline = clean
	} else if overwrite {
		target.Baseline = nil
	}
	if len(in.GPUClocks) > 0 {
		clean, err := validateJSONPayload(in.GPUClocks, false)
		if err != nil {
			return domain.DBConfigSnapshot{}, err
		}
		if len(cur.GPUClocks) > 0 && !overwrite {
			return domain.DBConfigSnapshot{}, fmt.Errorf("gpu_clocks already set (pass overwrite=true): %w", rootdomain.ErrValidation)
		}
		target.GPUClocks = clean
	} else if overwrite {
		target.GPUClocks = nil
	}
	for _, extra := range []struct {
		name      string
		inVal     json.RawMessage
		curVal    json.RawMessage
		wantArray bool
		dst       *json.RawMessage
	}{
		{"cluster", in.Cluster, cur.Cluster, false, &target.Cluster},
		{"peers", in.Peers, cur.Peers, false, &target.Peers},
		{"listen", in.Listen, cur.Listen, true, &target.Listen},
		{"builds", in.Builds, cur.Builds, false, &target.Builds},
		{"memory", in.Memory, cur.Memory, false, &target.Memory},
		{"cloud_pools", in.CloudPools, cur.CloudPools, false, &target.CloudPools},
		{"exec", in.Exec, cur.Exec, false, &target.Exec},
	} {
		if len(extra.inVal) > 0 {
			clean, err := validateJSONPayload(extra.inVal, extra.wantArray)
			if err != nil {
				return domain.DBConfigSnapshot{}, err
			}
			if extra.name == domain.ConfigSectionExec {
				if clean, err = cleanExecSection(clean); err != nil {
					return domain.DBConfigSnapshot{}, err
				}
			}
			if len(extra.curVal) > 0 && !overwrite {
				return domain.DBConfigSnapshot{}, fmt.Errorf("%s already set (pass overwrite=true): %w", extra.name, rootdomain.ErrValidation)
			}
			*extra.dst = clean
		} else if overwrite {
			*extra.dst = nil
		}
	}
	return target, nil
}

func (s *Service) applyDBSnapshot(ctx context.Context, cur, target domain.DBConfigSnapshot) error {
	for name := range cur.Tools {
		if _, keep := target.Tools[name]; !keep {
			if err := s.store.DeleteConfigTool(ctx, name); err != nil {
				return err
			}
		}
	}
	for name, raw := range target.Tools {
		if err := s.store.PutConfigTool(ctx, name, raw); err != nil {
			return err
		}
	}
	for name := range cur.Engines {
		if _, keep := target.Engines[name]; !keep {
			if err := s.store.DeleteConfigEngine(ctx, name); err != nil {
				return err
			}
		}
	}
	for name, raw := range target.Engines {
		if err := s.store.PutConfigEngine(ctx, name, raw); err != nil {
			return err
		}
	}
	for _, sec := range []struct {
		key string
		cur json.RawMessage
		val json.RawMessage
	}{
		{domain.ConfigSectionClusterLinks, cur.ClusterLinks, target.ClusterLinks},
		{domain.ConfigSectionBaseline, cur.Baseline, target.Baseline},
		{domain.ConfigSectionGPUClocks, cur.GPUClocks, target.GPUClocks},
		{domain.ConfigSectionCluster, cur.Cluster, target.Cluster},
		{domain.ConfigSectionPeers, cur.Peers, target.Peers},
		{domain.ConfigSectionListen, cur.Listen, target.Listen},
		{domain.ConfigSectionBuilds, cur.Builds, target.Builds},
		{domain.ConfigSectionMemory, cur.Memory, target.Memory},
		{domain.ConfigSectionCloudPools, cur.CloudPools, target.CloudPools},
		{domain.ConfigSectionExec, cur.Exec, target.Exec},
	} {
		if sec.key == domain.ConfigSectionExec {
			if done, err := s.importReplicatedExec(ctx, sec.val); err != nil {
				return err
			} else if done {
				continue
			}
		}
		if len(sec.val) > 0 {
			if err := s.store.PutConfigSection(ctx, sec.key, sec.val); err != nil {
				return err
			}
		} else if len(sec.cur) > 0 {
			if err := s.store.DeleteConfigSection(ctx, sec.key); err != nil {
				return err
			}
		}
	}
	return nil
}
