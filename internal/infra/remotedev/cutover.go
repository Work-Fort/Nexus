// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"time"
)

// CutoverState is the replicated two-phase remote-device cutover state.
type CutoverState struct {
	CutoverID      string
	State          string // "", "preparing" or "active"
	PreparingIndex uint64
}

// CutoverDriver runs the remote-device ownership cutover on one node. Every node backfills its
// pre-existing tunnels into the cluster and records its coverage barrier once the cutover is
// preparing; the leader proposes prepare when every replica understands the ownership ops and
// activate when every node is covered. The replicated state machine enforces both barriers;
// the driver only avoids proposing refused steps.
type CutoverDriver struct {
	Manager *Manager
	SelfID  string
	Witness bool
	State   func() (CutoverState, error)
	// Readiness reports whether prepare / activate (for cutoverID) would be admitted now.
	Readiness func(cutoverID string) (prepare, activate bool, err error)
	// Covered reports whether this node's coverage barrier for cutoverID is committed.
	Covered func(cutoverID string) (bool, error)
	// AppliedIndex is this node's applied Raft index.
	AppliedIndex func() uint64
	IsLeader     func() bool
	Prepare      func(ctx context.Context, cutoverID string) error
	Activate     func(ctx context.Context, cutoverID string) error
	// RecordCoverage commits this node's coverage barrier (through the leader).
	RecordCoverage func(ctx context.Context, cutoverID string, coveredAt uint64) error
	NewID          func() string
}

// Step runs one pass of the driver and reports whether the cutover is active.
func (d *CutoverDriver) Step(ctx context.Context) bool {
	st, err := d.State()
	if err != nil {
		return false
	}
	switch st.State {
	case "active":
		return true
	case "":
		if d.IsLeader() {
			if prep, _, err := d.Readiness(""); err == nil && prep {
				_ = d.Prepare(ctx, d.NewID())
			}
		}
		return false
	}
	// preparing
	if !d.Witness {
		if ok, err := d.Covered(st.CutoverID); err == nil && !ok {
			if d.Manager == nil || d.Manager.BackfillOwnership(ctx) {
				at := d.AppliedIndex()
				if at < st.PreparingIndex {
					at = st.PreparingIndex
				}
				_ = d.RecordCoverage(ctx, st.CutoverID, at)
			}
		}
	}
	if d.IsLeader() {
		if _, act, err := d.Readiness(st.CutoverID); err == nil && act {
			_ = d.Activate(ctx, st.CutoverID)
		}
	}
	return false
}

// Run steps the driver every interval until the cutover is active or ctx ends.
func (d *CutoverDriver) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		sctx, cancel := context.WithTimeout(ctx, interval*4)
		active := d.Step(sctx)
		cancel()
		if active {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
