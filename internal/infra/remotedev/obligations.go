// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// CleanupObligation is the device node's durable record of a bridge it asked a VM host to bind.
// It is written BEFORE POST /bridges is dispatched and removed only after the VM host answers a
// verified teardown (204 No Content), so an owner that restarts mid-create or mid-lease drives
// every pending or active VM host to verified teardown and never resumes the old session.
type CleanupObligation struct {
	DeviceKey         string `json:"device_key,omitempty"`
	DeviceID          string `json:"device_id"`
	SessionID         string `json:"session_id,omitempty"`
	RegistrationEpoch uint64 `json:"registration_epoch,omitempty"`
	LeaseID           string `json:"lease_id"`
	LeaseGeneration   uint64 `json:"lease_generation"`
	VMNodeID          string `json:"vm_node_id"`
	VMID              string `json:"vm_id"`
	VMInstanceID      string `json:"vm_instance_id"`
	// JobID and AttemptID name the job attempt of a create-time attach
	// (instead of VMID and VMInstanceID).
	JobID      string `json:"job_id,omitempty"`
	AttemptID  string `json:"attempt_id,omitempty"`
	RecordedAt        int64  `json:"recorded_at_unix_ms"`
}

func (o CleanupObligation) bind() RemoteBind {
	return RemoteBind{LeaseID: o.LeaseID, Generation: o.LeaseGeneration, DeviceID: o.DeviceID,
		VMNodeID: o.VMNodeID, VMID: o.VMID, VMInstanceID: o.VMInstanceID, JobID: o.JobID, AttemptID: o.AttemptID}
}

// VerifiedUnbinder is implemented by a RemoteBridge that can prove teardown: UnbindVerified
// returns nil only when the VM host answered 204 No Content (verified, idempotent teardown).
// Any other answer, a bare 404 or 409 included, is an error.
type VerifiedUnbinder interface {
	UnbindVerified(ctx context.Context, b RemoteBind, reason string) error
}

// ObligationStore persists cleanup obligations atomically in one JSON file.
type ObligationStore struct {
	path string
	now  func() time.Time

	mu   sync.Mutex
	obls map[string]CleanupObligation // by lease id
}

// OpenObligationStore loads the obligations at path ("" keeps them in memory only).
func OpenObligationStore(path string, now func() time.Time) (*ObligationStore, error) {
	if now == nil {
		now = time.Now
	}
	s := &ObligationStore{path: path, now: now, obls: map[string]CleanupObligation{}}
	if path == "" {
		return s, nil
	}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, fmt.Errorf("remote device cleanup obligations: %w", err)
	}
	var list []CleanupObligation
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("remote device cleanup obligations: %w", err)
	}
	for _, o := range list {
		s.obls[o.LeaseID] = o
	}
	return s, nil
}

func (s *ObligationStore) saveLocked() error {
	if s.path == "" {
		return nil
	}
	b, err := json.Marshal(s.listLocked())
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *ObligationStore) listLocked() []CleanupObligation {
	list := make([]CleanupObligation, 0, len(s.obls))
	for _, o := range s.obls {
		list = append(list, o)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].LeaseID < list[j].LeaseID })
	return list
}

// Record persists o durably; the caller must not dispatch the bind if it fails.
func (s *ObligationStore) Record(o CleanupObligation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o.RecordedAt == 0 {
		o.RecordedAt = s.now().UnixMilli()
	}
	prev, had := s.obls[o.LeaseID]
	s.obls[o.LeaseID] = o
	if err := s.saveLocked(); err != nil {
		if had {
			s.obls[o.LeaseID] = prev
		} else {
			delete(s.obls, o.LeaseID)
		}
		return err
	}
	return nil
}

// Clear removes the obligation for leaseID at generation gen after verified teardown.
func (s *ObligationStore) Clear(leaseID string, gen uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.obls[leaseID]
	if !ok || o.LeaseGeneration != gen {
		return nil
	}
	delete(s.obls, leaseID)
	if err := s.saveLocked(); err != nil {
		s.obls[leaseID] = o
		return err
	}
	return nil
}

// List returns every outstanding obligation.
func (s *ObligationStore) List() []CleanupObligation {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listLocked()
}

// Pending reports whether any obligation for deviceKey and sessionID is outstanding. A session is
// released in Raft only when this is false.
func (s *ObligationStore) Pending(deviceKey, sessionID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.obls {
		if o.DeviceKey == deviceKey && o.SessionID == sessionID {
			return true
		}
	}
	return false
}

// SetObligations makes the manager record a cleanup obligation before every cross-node bind and
// clear it only after verified teardown. Without it, unbinds stay best effort.
func (m *Manager) SetObligations(s *ObligationStore) {
	m.mu.Lock()
	m.obligations = s
	m.mu.Unlock()
}

// verifiedUnbindAttempts bounds the in-process retries of a verified unbind; an obligation that
// is still outstanding afterwards is driven by ReconcileObligations.
const verifiedUnbindAttempts = 5

// ReconcileObligations drives every outstanding obligation (typically left by a restart) to
// verified teardown on its VM host and clears it. It never resumes the old lease or session. It
// returns the obligations that are still outstanding (VM host unreachable or not verified).
func (m *Manager) ReconcileObligations(ctx context.Context) []CleanupObligation {
	m.mu.Lock()
	s, br := m.obligations, m.bridge
	m.mu.Unlock()
	if s == nil {
		return nil
	}
	vu, _ := br.(VerifiedUnbinder)
	var left []CleanupObligation
	for _, o := range s.List() {
		m.mu.Lock()
		_, live := m.leases[o.LeaseID]
		m.mu.Unlock()
		if live {
			continue // this run's own lease: its release drives the teardown
		}
		if vu == nil {
			left = append(left, o)
			continue
		}
		if err := vu.UnbindVerified(ctx, o.bind(), "device node restarted"); err != nil {
			m.opts.Log.Warn("remote device bridge cleanup not verified yet", "lease", o.LeaseID, "vm_node", o.VMNodeID, "err", err)
			left = append(left, o)
			continue
		}
		if err := s.Clear(o.LeaseID, o.LeaseGeneration); err != nil {
			left = append(left, o)
		}
	}
	return left
}

// unbindVerified tears rb down on its VM host with verified evidence and clears the obligation.
// It retries a few times with backoff; an unverified teardown keeps the obligation.
func (m *Manager) unbindVerified(ctx context.Context, s *ObligationStore, vu VerifiedUnbinder, rb RemoteBind, reason string) {
	delay := 100 * time.Millisecond
	for i := 0; i < verifiedUnbindAttempts; i++ {
		err := vu.UnbindVerified(ctx, rb, reason)
		if err == nil {
			if cerr := s.Clear(rb.LeaseID, rb.Generation); cerr != nil {
				m.opts.Log.Warn("remote device cleanup obligation not cleared", "lease", rb.LeaseID, "err", cerr)
			}
			return
		}
		if i == verifiedUnbindAttempts-1 {
			m.opts.Log.Warn("remote device bridge teardown not verified; obligation kept", "lease", rb.LeaseID, "vm_node", rb.VMNodeID, "err", err)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay *= 2
	}
}
