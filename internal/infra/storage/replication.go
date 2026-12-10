// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// BtrfsStreamRunner abstracts local read-only snapshot creation and `btrfs send/receive`
// over USB4/LAN links for deterministic replication tests.
type BtrfsStreamRunner interface {
	CreateROSnapshot(ctx context.Context, subvolPath, snapPath string) error
	SendReceive(ctx context.Context, snapPath, parentSnapPath string, target domain.ReplicationTarget) (int64, error)
	DeleteSnapshot(ctx context.Context, snapPath string) error
}

// ReplicationResult describes one completed drive sync cycle across configured targets.
type ReplicationResult struct {
	SnapshotPath   string
	ParentSnapshot string
	BytesSent      map[string]int64
	Pruned         []string
}

type targetSyncState struct {
	LastSynced string   `json:"last_synced"`
	History    []string `json:"history,omitempty"`
}

// BtrfsReplicator drives periodic full + incremental `btrfs send/receive` replication and
// retains enough snapshot history to avoid breaking future incremental parents.
type BtrfsReplicator struct {
	Runner    BtrfsStreamRunner
	StatePath string

	mu     sync.Mutex
	loaded bool
	state  map[string]map[string]*targetSyncState // driveID -> targetNode -> state
}

func (r *BtrfsReplicator) ensureLoadedLocked() error {
	if r.loaded {
		return nil
	}
	r.loaded = true
	if r.state == nil {
		r.state = make(map[string]map[string]*targetSyncState)
	}
	if r.StatePath == "" {
		return nil
	}
	raw, err := os.ReadFile(r.StatePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read replication state %s: %w", r.StatePath, err)
	}
	if len(raw) == 0 {
		return nil
	}
	var diskState map[string]map[string]*targetSyncState
	if err := json.Unmarshal(raw, &diskState); err != nil {
		return fmt.Errorf("parse replication state %s: %w", r.StatePath, err)
	}
	if diskState != nil {
		r.state = diskState
	}
	return nil
}

func (r *BtrfsReplicator) persistLocked() error {
	if r.StatePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(r.StatePath), 0o755); err != nil {
		return fmt.Errorf("mkdir replication state dir: %w", err)
	}
	data, err := json.MarshalIndent(r.state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal replication state: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(r.StatePath), ".repl-state-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, r.StatePath)
}

// SyncDrive takes a read-only snapshot at snapDir/snapName, streams incremental deltas from
// the last synced parent per target (full stream on first sync), and prunes expired snapshots
// while preserving each target's active incremental parent.
func (r *BtrfsReplicator) SyncDrive(ctx context.Context, policy domain.ReplicationPolicy, sourceSubvol, snapDir, snapName string) (ReplicationResult, error) {
	if r.Runner == nil {
		return ReplicationResult{}, fmt.Errorf("btrfs stream runner is required")
	}
	if err := policy.Validate(); err != nil {
		return ReplicationResult{}, err
	}

	snapPath := filepath.Join(snapDir, snapName)
	if err := r.Runner.CreateROSnapshot(ctx, sourceSubvol, snapPath); err != nil {
		return ReplicationResult{}, fmt.Errorf("create ro snapshot %s: %w", snapPath, err)
	}

	r.mu.Lock()
	if err := r.ensureLoadedLocked(); err != nil {
		r.mu.Unlock()
		return ReplicationResult{}, err
	}
	driveState := r.state[policy.DriveID]
	if driveState == nil {
		driveState = make(map[string]*targetSyncState)
		r.state[policy.DriveID] = driveState
	}
	parents := make(map[string]string, len(policy.Targets))
	for _, tgt := range policy.Targets {
		if ts := driveState[tgt.NodeName]; ts != nil {
			parents[tgt.NodeName] = ts.LastSynced
		}
	}
	r.mu.Unlock()

	res := ReplicationResult{
		SnapshotPath: snapPath,
		BytesSent:    make(map[string]int64, len(policy.Targets)),
	}
	for _, tgt := range policy.Targets {
		parent := parents[tgt.NodeName]
		if res.ParentSnapshot == "" && parent != "" {
			res.ParentSnapshot = parent
		}
		n, err := r.Runner.SendReceive(ctx, snapPath, parent, tgt)
		if err != nil {
			return res, fmt.Errorf("replicate %s to %s: %w", snapPath, tgt.NodeName, err)
		}
		res.BytesSent[tgt.NodeName] = n
	}

	retain := policy.RetainSnapshots
	if retain <= 0 {
		retain = 3
	}

	var toPrune []string
	r.mu.Lock()
	activeParents := make(map[string]bool)
	for _, tgt := range policy.Targets {
		ts := driveState[tgt.NodeName]
		if ts == nil {
			ts = &targetSyncState{}
			driveState[tgt.NodeName] = ts
		}
		ts.LastSynced = snapPath
		ts.History = append(ts.History, snapPath)
		activeParents[ts.LastSynced] = true
	}
	// Candidate pruning based on the first target's snapshot history while preserving active parents.
	primaryHist := driveState[policy.Targets[0].NodeName]
	for len(primaryHist.History) > retain {
		oldest := primaryHist.History[0]
		if activeParents[oldest] {
			break
		}
		primaryHist.History = primaryHist.History[1:]
		toPrune = append(toPrune, oldest)
	}
	persistErr := r.persistLocked()
	r.mu.Unlock()

	for _, old := range toPrune {
		if err := r.Runner.DeleteSnapshot(ctx, old); err == nil {
			res.Pruned = append(res.Pruned, old)
		}
	}
	if persistErr != nil {
		return res, persistErr
	}
	return res, nil
}
