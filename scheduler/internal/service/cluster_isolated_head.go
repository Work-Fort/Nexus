package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Isolated placement v2, head side (single-authority static head only). The coordinator never
// writes Raft ClusterFSM state: its intent and per-generation history live in isolated storage.
// Every decision is a compare-and-set of the head intent persisted BEFORE any network call.

// IsolatedHeadStore is the head's durable intent and cross-member generation history.
type IsolatedHeadStore interface {
	IsolatedHeadIntent(ctx context.Context, id string) (domain.IsolatedHeadIntent, error)
	CASIsolatedHeadIntent(ctx context.Context, id string, basedOn, next domain.IsolatedHeadIntent) error
	RecordIsolatedHistory(ctx context.Context, e domain.IsolatedHistoryEntry) error
	IsolatedHistory(ctx context.Context, headJob string, gen uint64) ([]domain.IsolatedHistoryEntry, error)
}

// Head coordinator refusals.
var (
	// ErrIsolatedNoCapability: the member did not conclusively advertise the needed capability.
	ErrIsolatedNoCapability = errors.New("isolated head: member does not advertise the required isolated capability")
	// ErrIsolatedDispatchDenied: the generation history does not authorize another dispatch.
	ErrIsolatedDispatchDenied = errors.New("isolated head: dispatch not authorized by the generation history")
	// ErrIsolatedAnswerRejected: a typed answer failed the head's binding/consistency checks; the
	// attempt stays uncertain.
	ErrIsolatedAnswerRejected = errors.New("isolated head: member answer rejected; attempt stays uncertain")
)

// IsolatedHeadCoordinator dispatches, resolves, cancels and requeues isolated head jobs.
type IsolatedHeadCoordinator struct {
	store IsolatedHeadStore
	peers domain.IsolatedClusterPeers
	head  string
	role  func() string
}

// NewIsolatedHeadCoordinator builds a coordinator; role reports the live cluster.role.
func NewIsolatedHeadCoordinator(store IsolatedHeadStore, peers domain.IsolatedClusterPeers, head string, role func() string) *IsolatedHeadCoordinator {
	return &IsolatedHeadCoordinator{store: store, peers: peers, head: head, role: role}
}

// SetIsolatedHead attaches the head's isolated placement coordinator (nil: none).
func (s *Service) SetIsolatedHead(c *IsolatedHeadCoordinator) { s.isoHead = c }

// IsolatedHead returns the attached isolated head coordinator, or nil.
func (s *Service) IsolatedHead() *IsolatedHeadCoordinator { return s.isoHead }

// NewIsolatedHead builds a coordinator for this service's machine and cluster role.
func (s *Service) NewIsolatedHead(store IsolatedHeadStore, peers domain.IsolatedClusterPeers) *IsolatedHeadCoordinator {
	return NewIsolatedHeadCoordinator(store, peers, s.cfg.MachineName, func() string {
		if cl := s.policy().Cluster; cl != nil {
			return cl.Role
		}
		return ""
	})
}

func (c *IsolatedHeadCoordinator) static() error {
	if c.role == nil {
		return domain.ErrIsolatedAutoHead
	}
	return domain.RequireStaticHead(c.role())
}

// Dispatch places the next attempt of headJob's current generation on member: capability
// discovery, authorization against the whole generation history, CAS of the intent, history
// write, then (only then) the Admit call.
func (c *IsolatedHeadCoordinator) Dispatch(ctx context.Context, headJob, member string, raw []byte, iso domain.IsolationReq) (domain.IsolatedHeadIntent, error) {
	if err := c.static(); err != nil {
		return domain.IsolatedHeadIntent{}, err
	}
	caps, err := c.peers.Capabilities(ctx, member)
	if err != nil {
		return domain.IsolatedHeadIntent{}, fmt.Errorf("%w: %v", ErrIsolatedNoCapability, err)
	}
	if !capabilityCovers(caps, iso) {
		return domain.IsolatedHeadIntent{}, ErrIsolatedNoCapability
	}
	in, err := c.store.IsolatedHeadIntent(ctx, headJob)
	if err != nil {
		return in, err
	}
	hist, err := c.store.IsolatedHistory(ctx, headJob, in.HeadGeneration)
	if err != nil {
		return in, err
	}
	if err := AuthorizeIsolatedDispatch(in, hist); err != nil {
		return in, err
	}
	next, err := domain.PlanIsolatedDispatch(in, c.head, member, domain.JobDigest(raw), iso)
	if err != nil {
		return in, err
	}
	if err := c.store.CASIsolatedHeadIntent(ctx, headJob, in, next); err != nil {
		return in, err
	}
	b := *next.Binding
	if err := c.store.RecordIsolatedHistory(ctx, domain.IsolatedHistoryEntry{Binding: b}); err != nil {
		return next, err // intent says uncertain; nothing was sent
	}
	res, err := c.peers.AdmitIsolated(ctx, member, b, raw)
	if err != nil {
		return next, err // ambiguous: stays uncertain
	}
	conclusive := false
	switch res.Outcome {
	case domain.AdmitAdmitted, domain.AdmitAlreadyAdmitted, domain.AdmitFenced,
		domain.AdmitRefusedCapacity, domain.AdmitRefusedCapability:
		conclusive = true
	}
	if !conclusive {
		return next, fmt.Errorf("%w: admit outcome %s", ErrIsolatedAnswerRejected, res.Outcome)
	}
	return c.fold(ctx, next, string(res.Outcome), res.Attempt, res.OtherAttempts)
}

// Resolve resolves-or-fences the current uncertain attempt.
func (c *IsolatedHeadCoordinator) Resolve(ctx context.Context, headJob string) (domain.IsolatedHeadIntent, error) {
	if err := c.static(); err != nil {
		return domain.IsolatedHeadIntent{}, err
	}
	in, err := c.store.IsolatedHeadIntent(ctx, headJob)
	if err != nil || in.Binding == nil {
		return in, err
	}
	res, err := c.peers.ResolveOrFenceIsolated(ctx, in.Target, *in.Binding)
	if err != nil {
		return in, err
	}
	if res.Outcome == domain.ResolveMismatch || res.Outcome == "" {
		return in, fmt.Errorf("%w: resolve outcome %q", ErrIsolatedAnswerRejected, res.Outcome)
	}
	return c.fold(ctx, in, string(res.Outcome), res.Attempt, res.OtherAttempts)
}

// Cancel records the operator cancel (CAS) before sending a binding-verified cancel.
func (c *IsolatedHeadCoordinator) Cancel(ctx context.Context, headJob string) (domain.IsolatedHeadIntent, error) {
	if err := c.static(); err != nil {
		return domain.IsolatedHeadIntent{}, err
	}
	in, err := c.store.IsolatedHeadIntent(ctx, headJob)
	if err != nil {
		return in, err
	}
	next := in
	next.CancelRequested = true
	next.Version++
	if err := c.store.CASIsolatedHeadIntent(ctx, headJob, in, next); err != nil {
		return in, err
	}
	if next.Binding == nil {
		return next, nil
	}
	res, err := c.peers.CancelIsolated(ctx, next.Target, *next.Binding)
	if err != nil {
		return next, err
	}
	if res.Outcome == domain.CancelMismatch || res.Attempt == nil || !res.Attempt.Binding.Equal(*next.Binding) {
		return next, fmt.Errorf("%w: cancel outcome %q", ErrIsolatedAnswerRejected, res.Outcome)
	}
	if err := c.recordOthers(ctx, next, res.OtherAttempts); err != nil {
		return next, err
	}
	return next, c.store.RecordIsolatedHistory(ctx, domain.IsolatedHistoryEntry{Binding: *next.Binding, Outcome: string(res.Outcome), Resolved: res.Attempt})
}

// Requeue starts a new generation (CAS); refused while any attempt is unresolved.
func (c *IsolatedHeadCoordinator) Requeue(ctx context.Context, headJob string) (domain.IsolatedHeadIntent, error) {
	if err := c.static(); err != nil {
		return domain.IsolatedHeadIntent{}, err
	}
	in, err := c.store.IsolatedHeadIntent(ctx, headJob)
	if err != nil {
		return in, err
	}
	hist, err := c.store.IsolatedHistory(ctx, headJob, in.HeadGeneration)
	if err != nil {
		return in, err
	}
	for _, e := range hist {
		if e.Resolved == nil {
			return in, domain.ErrIsolatedUnresolved
		}
	}
	next, err := domain.PlanIsolatedRequeue(in)
	if err != nil {
		return in, err
	}
	return next, c.store.CASIsolatedHeadIntent(ctx, headJob, in, next)
}

// fold validates a typed answer for the current attempt against the stored binding and history,
// records it, and clears uncertainty by CAS. Any check failure leaves the attempt uncertain.
func (c *IsolatedHeadCoordinator) fold(ctx context.Context, in domain.IsolatedHeadIntent, outcome string, a *domain.StoredIsolatedAttempt, others []domain.StoredIsolatedAttempt) (domain.IsolatedHeadIntent, error) {
	if in.Binding == nil || a == nil || !a.Binding.Equal(*in.Binding) {
		return in, fmt.Errorf("%w: attempt does not match the stored binding", ErrIsolatedAnswerRejected)
	}
	if err := checkAttemptConsistent(*a); err != nil {
		return in, err
	}
	if err := c.recordOthers(ctx, in, others); err != nil {
		return in, err
	}
	if err := c.store.RecordIsolatedHistory(ctx, domain.IsolatedHistoryEntry{Binding: *in.Binding, Outcome: outcome, Resolved: a}); err != nil {
		return in, err
	}
	next := in
	next.Uncertain = false
	next.Version++
	if err := c.store.CASIsolatedHeadIntent(ctx, in.HeadJob, in, next); err != nil {
		return in, err
	}
	return next, nil
}

// recordOthers checks every other_attempts entry against the head's stored history of this
// generation (exact binding, no duplicates, consistent status) before adopting any of them.
func (c *IsolatedHeadCoordinator) recordOthers(ctx context.Context, in domain.IsolatedHeadIntent, others []domain.StoredIsolatedAttempt) error {
	hist, err := c.store.IsolatedHistory(ctx, in.HeadJob, in.HeadGeneration)
	if err != nil {
		return err
	}
	if err := ValidateOtherAttempts(hist, in.Binding, others); err != nil {
		return err
	}
	for i := range others {
		o := others[i]
		if err := c.store.RecordIsolatedHistory(ctx, domain.IsolatedHistoryEntry{Binding: o.Binding, Outcome: "reported", Resolved: &o}); err != nil {
			return err
		}
	}
	return nil
}

// ValidateOtherAttempts: every entry must carry a complete binding equal to a binding the head
// dispatched in this generation (never the current attempt itself), appear once, and be
// internally consistent.
func ValidateOtherAttempts(hist []domain.IsolatedHistoryEntry, current *domain.IsolatedBinding, others []domain.StoredIsolatedAttempt) error {
	seen := map[uint32]bool{}
	for _, o := range others {
		if seen[o.Binding.Attempt] || (current != nil && o.Binding.Attempt == current.Attempt) {
			return fmt.Errorf("%w: duplicate other attempt %d", ErrIsolatedAnswerRejected, o.Binding.Attempt)
		}
		seen[o.Binding.Attempt] = true
		known := false
		for _, e := range hist {
			if e.Binding.Equal(o.Binding) {
				known = true
				break
			}
		}
		if !known {
			return fmt.Errorf("%w: other attempt %d matches no stored head intent", ErrIsolatedAnswerRejected, o.Binding.Attempt)
		}
		if err := checkAttemptConsistent(o); err != nil {
			return err
		}
	}
	return nil
}

// checkAttemptConsistent rejects contradictory attempt records.
func checkAttemptConsistent(a domain.StoredIsolatedAttempt) error {
	state := strings.ToLower(a.JobState)
	switch a.Status {
	case domain.IsolatedFencedNeverAdmitted:
		if a.JobState != "" || a.FailedPreExecution || a.SinkReceipt != "" || a.VerifiedHypervisor != "" || a.IsolationEvidence != "" {
			return fmt.Errorf("%w: fenced attempt %d carries admitted-only fields", ErrIsolatedAnswerRejected, a.Binding.Attempt)
		}
	case domain.IsolatedAdmitted:
		if a.FailedPreExecution && (state != domain.JobFailed.String() || a.SinkReceipt != "" || a.VerifiedHypervisor != "") {
			return fmt.Errorf("%w: attempt %d failed before execution yet ran", ErrIsolatedAnswerRejected, a.Binding.Attempt)
		}
	default:
		return fmt.Errorf("%w: attempt %d has unknown status %q", ErrIsolatedAnswerRejected, a.Binding.Attempt, a.Status)
	}
	return nil
}

// AuthorizeIsolatedDispatch decides whether another attempt of the generation may be dispatched,
// over the whole cross-member history: no operator cancel, nothing unresolved, no live or
// completed attempt, no member-cancelled attempt, every admitted failure provably side-effect
// free (verified cleanup and failed-before-execution or the head's replay_safe intent), and the
// count of admitted failures within the retry budget. Fences never consume or reset the budget.
func AuthorizeIsolatedDispatch(in domain.IsolatedHeadIntent, hist []domain.IsolatedHistoryEntry) error {
	if in.CancelRequested {
		return fmt.Errorf("%w: operator cancel requested", ErrIsolatedDispatchDenied)
	}
	if in.Uncertain {
		return domain.ErrIsolatedUnresolved
	}
	failures := 0
	for _, e := range hist {
		r := e.Resolved
		if r == nil {
			return domain.ErrIsolatedUnresolved
		}
		if r.Status == domain.IsolatedFencedNeverAdmitted {
			continue
		}
		switch strings.ToLower(r.JobState) {
		case domain.JobFailed.String():
			if r.CleanupStatus != domain.CleanupVerified || !(r.FailedPreExecution || in.ReplaySafe) {
				return fmt.Errorf("%w: attempt %d on %s is not provably side-effect free", ErrIsolatedDispatchDenied, e.Binding.Attempt, e.Binding.Member)
			}
			failures++
		case domain.JobCancelled.String():
			return fmt.Errorf("%w: attempt %d on %s was cancelled", ErrIsolatedDispatchDenied, e.Binding.Attempt, e.Binding.Member)
		default:
			return fmt.Errorf("%w: attempt %d on %s is live or completed", ErrIsolatedDispatchDenied, e.Binding.Attempt, e.Binding.Member)
		}
	}
	if failures > in.RetriesLeft {
		return fmt.Errorf("%w: retry budget exhausted (%d failures, %d retries)", ErrIsolatedDispatchDenied, failures, in.RetriesLeft)
	}
	return nil
}

func capabilityCovers(caps []domain.IsolatedCapability, iso domain.IsolationReq) bool {
	for _, c := range caps {
		if c.Profile == iso.Profile && (iso.RequiredVMM == "" || iso.RequiredVMM == c.VMM) {
			return true
		}
	}
	return false
}
