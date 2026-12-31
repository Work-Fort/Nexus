// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// MaxPolicyBytes caps the size of a runtime policy document.
const MaxPolicyBytes = 2 << 20

// PolicyInvalidError is a policy document that does not parse or validate.
// Code is "assertion_failed" when the document parses but one of its assertion tests
// fails, and empty otherwise.
type PolicyInvalidError struct {
	Reason string
	Code   string
}

func (e *PolicyInvalidError) Error() string { return "invalid policy: " + e.Reason }

// PolicyWrite is a request to store a new runtime policy revision.
type PolicyWrite struct {
	RawPolicy string
	// Actor is recorded as the revision's updated_by.
	Actor   string
	Comment string
	// ExpectedRevision, when set, must be the active revision (0 = none yet), else
	// domain.ErrPolicyConflict.
	ExpectedRevision *int64
	// DryRun validates (and checks the tier) without storing anything.
	DryRun bool
	// Tier is the caller's admin tier: delegated admins may not grant, change or revoke
	// super-admin rights; everything else is theirs to change.
	Tier rootdomain.AdminTier
	// CallerNames are the names a policy may use for the caller (the policy identities of the
	// caller).
	CallerNames []string
}

// callerNames returns CallerNames, or Actor when no names were given (a write forwarded by a
// node that does not send them yet).
func (w PolicyWrite) callerNames() []string {
	if len(w.CallerNames) > 0 {
		return w.CallerNames
	}
	if a := strings.TrimSpace(w.Actor); a != "" {
		return []string{a}
	}
	return nil
}

// PolicySetResult reports a stored (or, for a dry run, validated) revision.
type PolicySetResult struct {
	DryRun bool `json:"dry_run,omitempty"`
	domain.PolicyRevision
}

func (s *Service) policyFSM() (domain.ClusterCoordinator, rootdomain.ClusterStateReader) {
	return s.clusterKeyFSM()
}

func policyFromCluster(rec rootdomain.ClusterPolicyRevision) domain.PolicyRevision {
	t, _ := time.Parse(time.RFC3339Nano, rec.CreatedAt)
	return domain.PolicyRevision{
		Revision: rec.Revision, RawPolicy: rec.RawPolicy, SHA256: rec.SHA256,
		UpdatedBy: rec.UpdatedBy, Comment: rec.Comment, CreatedAt: t,
	}
}

func (s *Service) policyUnavailable() error {
	return fmt.Errorf("runtime policy store unavailable: %w", rootdomain.ErrUnavailable)
}

// ActivePolicy returns the active runtime policy revision (domain.ErrNotFound when none).
func (s *Service) ActivePolicy(ctx context.Context) (domain.PolicyRevision, error) {
	if _, fsm := s.policyFSM(); fsm != nil {
		rec, ok, err := fsm.ActivePolicy()
		if err != nil {
			return domain.PolicyRevision{}, err
		}
		if !ok {
			return domain.PolicyRevision{}, fmt.Errorf("no runtime policy revision stored: %w", domain.ErrNotFound)
		}
		return policyFromCluster(rec), nil
	}
	if s.policyStore == nil {
		return domain.PolicyRevision{}, s.policyUnavailable()
	}
	return s.policyStore.GetActivePolicy(ctx)
}

// PolicyRevisions lists runtime policy revisions newest first (metadata only).
func (s *Service) PolicyRevisions(ctx context.Context) ([]domain.PolicyRevision, error) {
	if _, fsm := s.policyFSM(); fsm != nil {
		recs, err := fsm.ListPolicyRevisions()
		if err != nil {
			return nil, err
		}
		out := make([]domain.PolicyRevision, 0, len(recs))
		for _, r := range recs {
			out = append(out, policyFromCluster(r))
		}
		return out, nil
	}
	if s.policyStore == nil {
		return nil, s.policyUnavailable()
	}
	return s.policyStore.ListPolicyRevisions(ctx)
}

// PolicyRevision returns one runtime policy revision including its raw document.
func (s *Service) PolicyRevision(ctx context.Context, revision int64) (domain.PolicyRevision, error) {
	if _, fsm := s.policyFSM(); fsm != nil {
		rec, ok, err := fsm.PolicyRevision(revision)
		if err != nil {
			return domain.PolicyRevision{}, err
		}
		if !ok {
			return domain.PolicyRevision{}, fmt.Errorf("policy revision %d: %w", revision, domain.ErrNotFound)
		}
		return policyFromCluster(rec), nil
	}
	if s.policyStore == nil {
		return domain.PolicyRevision{}, s.policyUnavailable()
	}
	return s.policyStore.GetPolicyRevision(ctx, revision)
}

// SetPolicy validates w.RawPolicy and appends it as the next revision (replicated through Raft
// when consensus is on), then the live policy engine is swapped without a restart. Invalid
// documents return *PolicyInvalidError and leave the active policy untouched.
func (s *Service) SetPolicy(ctx context.Context, w PolicyWrite) (PolicySetResult, error) {
	raw := []byte(w.RawPolicy)
	if strings.TrimSpace(w.RawPolicy) == "" {
		return PolicySetResult{}, &PolicyInvalidError{Reason: "raw_policy is empty"}
	}
	if len(raw) > MaxPolicyBytes {
		return PolicySetResult{}, &PolicyInvalidError{Reason: fmt.Sprintf("policy exceeds %d bytes", MaxPolicyBytes)}
	}
	if s.policyRules == nil {
		return PolicySetResult{}, s.policyUnavailable()
	}
	// The document's assertion tests run on every validate, save and rollback (all come
	// through here), and a failing one refuses the write.
	if assertionFailed, err := s.policyRules.Validate(raw); err != nil {
		inv := &PolicyInvalidError{Reason: err.Error()}
		if assertionFailed {
			inv.Code = "assertion_failed"
		}
		return PolicySetResult{}, inv
	}
	if w.Tier == rootdomain.TierNone {
		return PolicySetResult{}, &domain.ForbiddenError{Reason: "changing the runtime policy needs an admin"}
	}
	rn, fsm := s.policyFSM()
	if fsm == nil && s.policyStore == nil {
		return PolicySetResult{}, s.policyUnavailable()
	}

	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	active, err := s.ActivePolicy(ctx)
	hasActive := err == nil
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return PolicySetResult{}, err
	}
	var latest int64
	if hasActive {
		latest = active.Revision
	}
	if w.ExpectedRevision != nil && *w.ExpectedRevision != latest {
		return PolicySetResult{}, fmt.Errorf("active revision is %d, expected %d: %w", latest, *w.ExpectedRevision, domain.ErrPolicyConflict)
	}
	if w.Tier == rootdomain.TierDelegated {
		current := []byte(active.RawPolicy)
		if !hasActive && s.policyHolder != nil {
			// The first revision replaces the legacy policy, super-admins included.
			current = s.policyHolder.LegacyPolicy()
		}
		if err := s.policyRules.CheckDelegatedChange(current, raw, s.bootstrapAdmins, w.callerNames()); err != nil {
			return PolicySetResult{}, &domain.ForbiddenError{Reason: "delegated admins may not change super-admin rights: " + err.Error()}
		}
	}

	now := time.Now().UTC()
	if s.cfg.Now != nil {
		now = s.cfg.Now().UTC()
	}
	rev := domain.PolicyRevision{
		RawPolicy: w.RawPolicy,
		SHA256:    s.policyRules.Digest(raw),
		UpdatedBy: strings.TrimSpace(w.Actor),
		Comment:   strings.TrimSpace(w.Comment),
		CreatedAt: now,
	}
	if rev.UpdatedBy == "" {
		rev.UpdatedBy = "anonymous"
	}
	if w.DryRun {
		rev.Revision = latest + 1
		return PolicySetResult{DryRun: true, PolicyRevision: rev}, nil
	}
	// Pin the write to the revision it was checked against, so a concurrent change between the
	// check and the commit is a conflict rather than a silent overwrite.
	pin := latest

	if rn != nil && fsm != nil {
		payload, err := json.Marshal(rootdomain.SetPolicyPayload{
			RawPolicy: rev.RawPolicy, SHA256: rev.SHA256, UpdatedBy: rev.UpdatedBy, Comment: rev.Comment,
			CreatedAt: now.Format(time.RFC3339Nano), ExpectedRevision: &pin,
		})
		if err != nil {
			return PolicySetResult{}, err
		}
		if _, err := rn.Propose(ctx, rootdomain.CoordinationCommand{Op: rootdomain.OpSetPolicy, Payload: payload}); err != nil {
			return PolicySetResult{}, fmt.Errorf("replicate policy via raft: %w", err)
		}
		stored, ok, err := fsm.ActivePolicy()
		if err != nil {
			return PolicySetResult{}, err
		}
		if !ok || stored.Revision != pin+1 || stored.SHA256 != rev.SHA256 || stored.CreatedAt != now.Format(time.RFC3339Nano) {
			return PolicySetResult{}, fmt.Errorf("policy changed concurrently: %w", domain.ErrPolicyConflict)
		}
		// the ClusterFSM observer has swapped the live engine on this node already
		stored.RawPolicy = ""
		return PolicySetResult{PolicyRevision: policyFromCluster(stored)}, nil
	}

	saved, err := s.policyStore.PutPolicyRevision(ctx, rev, &pin)
	if err != nil {
		return PolicySetResult{}, err
	}
	if s.policyHolder != nil {
		if err := s.policyHolder.SetRevision(saved.Revision, raw); err != nil {
			return PolicySetResult{}, err
		}
	}
	saved.RawPolicy = ""
	return PolicySetResult{PolicyRevision: saved}, nil
}

// RollbackPolicy re-validates an earlier revision and appends it as a new revision, keeping
// the history immutable.
func (s *Service) RollbackPolicy(ctx context.Context, revision int64, w PolicyWrite) (PolicySetResult, error) {
	if revision <= 0 {
		return PolicySetResult{}, fmt.Errorf("revision must be positive: %w", rootdomain.ErrValidation)
	}
	target, err := s.PolicyRevision(ctx, revision)
	if err != nil {
		return PolicySetResult{}, err
	}
	w.RawPolicy = target.RawPolicy
	if strings.TrimSpace(w.Comment) == "" {
		w.Comment = fmt.Sprintf("rollback to revision %d", revision)
	}
	return s.SetPolicy(ctx, w)
}

// LoadActivePolicy swaps the stored active revision (if any) into the live holder; the daemon
// calls it at startup.
func (s *Service) LoadActivePolicy(ctx context.Context) (bool, error) {
	if s.policyHolder == nil {
		return false, nil
	}
	active, err := s.ActivePolicy(ctx)
	if errors.Is(err, domain.ErrNotFound) || errors.Is(err, rootdomain.ErrUnavailable) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := s.policyHolder.SetRevision(active.Revision, []byte(active.RawPolicy)); err != nil {
		return false, fmt.Errorf("active policy revision %d is invalid: %w", active.Revision, err)
	}
	return true, nil
}
