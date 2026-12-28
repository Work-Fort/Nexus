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
	// IsolatedHeadJob returns the persisted (immutable) raw head job and its isolation.
	IsolatedHeadJob(ctx context.Context, id string) ([]byte, domain.IsolationReq, error)
	// CASIsolatedHeadIntent persists next only if the stored intent is still basedOn, and writes
	// entries to the generation history in the same transaction.
	CASIsolatedHeadIntent(ctx context.Context, id string, basedOn, next domain.IsolatedHeadIntent, entries ...domain.IsolatedHistoryEntry) error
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
	// ErrIsolatedRequeueDenied: an attempt of the current generation is live, completed, or ended
	// without verified cleanup; no new generation.
	ErrIsolatedRequeueDenied = errors.New("isolated head: requeue not authorized by the generation history")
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
// discovery (every field of the advertised capability), authorization against the whole
// generation history, the raw job rewritten to the attempt's member job id, then one
// transaction that CASes the intent and records the binding, and only then the Admit call.
func (c *IsolatedHeadCoordinator) Dispatch(ctx context.Context, headJob, member string, raw []byte, iso domain.IsolationReq) (domain.IsolatedHeadIntent, error) {
	if err := c.static(); err != nil {
		return domain.IsolatedHeadIntent{}, err
	}
	// The head job is immutable: dispatch only the persisted bytes and isolation. A caller that
	// supplies a different payload or profile (a changed retry) is refused before any send.
	storedRaw, storedIso, err := c.store.IsolatedHeadJob(ctx, headJob)
	if err != nil {
		return domain.IsolatedHeadIntent{}, err
	}
	if (raw != nil && domain.JobDigest(raw) != domain.JobDigest(storedRaw)) || iso != storedIso {
		return domain.IsolatedHeadIntent{}, domain.ErrIsolatedInputChanged
	}
	raw = storedRaw
	caps, err := c.peers.Capabilities(ctx, member)
	if err != nil {
		return domain.IsolatedHeadIntent{}, fmt.Errorf("%w: %v", ErrIsolatedNoCapability, err)
	}
	if !domain.IsolatedCapabilitiesCover(caps, iso) {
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
	memberID := domain.IsolatedMemberJobID(c.head, headJob, in.HeadGeneration, in.Attempt+1)
	memberRaw, err := domain.IsolatedMemberRaw(raw, memberID)
	if err != nil {
		return in, err
	}
	next, err := domain.PlanIsolatedDispatch(in, c.head, member, domain.JobDigest(memberRaw), iso)
	if err != nil {
		return in, err
	}
	if next.Binding.MemberJobID != memberID {
		return in, fmt.Errorf("isolated head: planned member job id %s, rewrote %s", next.Binding.MemberJobID, memberID)
	}
	b := *next.Binding
	if err := c.store.CASIsolatedHeadIntent(ctx, headJob, in, next, domain.IsolatedHistoryEntry{Binding: b}); err != nil {
		return in, err // nothing was sent
	}
	res, err := c.peers.AdmitIsolated(ctx, member, b, memberRaw)
	if err != nil {
		return next, err // ambiguous: stays uncertain
	}
	switch res.Outcome {
	case domain.AdmitAdmitted, domain.AdmitAlreadyAdmitted, domain.AdmitFenced,
		domain.AdmitRefusedCapacity, domain.AdmitRefusedCapability:
	default: // CONFLICT_* and unknown outcomes say nothing conclusive about this attempt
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
	switch res.Outcome {
	case domain.ResolveFencedNeverAdmitted, domain.ResolveAdmittedActive, domain.ResolveAdmittedCompleted, domain.ResolveAdmittedTerminal:
	default:
		return in, fmt.Errorf("%w: resolve outcome %q", ErrIsolatedAnswerRejected, res.Outcome)
	}
	return c.fold(ctx, in, string(res.Outcome), res.Attempt, res.OtherAttempts)
}

// Cancel records the operator cancel (CAS) before sending a binding-verified cancel, then folds
// the member's typed answer into the intent like any other conclusive answer: FENCED_NEVER_ADMITTED
// resolves the attempt as never run, ALREADY_COMPLETED adopts the completion (with its receipt),
// ALREADY_TERMINAL and CANCEL_REQUESTED record the admitted attempt. MISMATCH, an unknown
// outcome, or an attempt that contradicts the outcome changes nothing.
func (c *IsolatedHeadCoordinator) Cancel(ctx context.Context, headJob string) (domain.IsolatedHeadIntent, error) {
	if err := c.static(); err != nil {
		return domain.IsolatedHeadIntent{}, err
	}
	in, err := c.store.IsolatedHeadIntent(ctx, headJob)
	if err != nil {
		return in, err
	}
	next := in
	if !in.CancelRequested {
		next.CancelRequested = true
		next.Version++
		if err := c.store.CASIsolatedHeadIntent(ctx, headJob, in, next); err != nil {
			return in, err
		}
	}
	if next.Binding == nil {
		return next, nil
	}
	res, err := c.peers.CancelIsolated(ctx, next.Target, *next.Binding)
	if err != nil {
		return next, err
	}
	switch res.Outcome {
	case domain.CancelRequested, domain.CancelAlreadyTerminal, domain.CancelAlreadyCompleted, domain.CancelFencedNeverAdmitted:
	default:
		return next, fmt.Errorf("%w: cancel outcome %q", ErrIsolatedAnswerRejected, res.Outcome)
	}
	return c.fold(ctx, next, string(res.Outcome), res.Attempt, res.OtherAttempts)
}

// Requeue starts a new generation (CAS); refused unless every attempt of the current generation
// is conclusively settled (see AuthorizeIsolatedRequeue).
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
	if err := AuthorizeIsolatedRequeue(in, hist); err != nil {
		return in, err
	}
	next, err := domain.PlanIsolatedRequeue(in)
	if err != nil {
		return in, err
	}
	return next, c.store.CASIsolatedHeadIntent(ctx, headJob, in, next)
}

// fold validates a typed answer for the current attempt against the stored binding, the
// outcome and the history, then in ONE transaction CASes the intent (uncertainty cleared,
// completion adopted) and records the attempt and every validated other attempt. Any check
// failure leaves the attempt uncertain and writes nothing.
func (c *IsolatedHeadCoordinator) fold(ctx context.Context, in domain.IsolatedHeadIntent, outcome string, a *domain.StoredIsolatedAttempt, others []domain.StoredIsolatedAttempt) (domain.IsolatedHeadIntent, error) {
	if in.Binding == nil || a == nil || !a.Binding.Equal(*in.Binding) {
		return in, fmt.Errorf("%w: attempt does not match the stored binding", ErrIsolatedAnswerRejected)
	}
	if err := checkAttemptConsistent(*a); err != nil {
		return in, err
	}
	if !domain.IsolatedOutcomeConsistent(outcome, *a) {
		return in, fmt.Errorf("%w: outcome %s contradicts attempt %d (status %s, state %q)", ErrIsolatedAnswerRejected, outcome, a.Binding.Attempt, a.Status, a.JobState)
	}
	hist, err := c.store.IsolatedHistory(ctx, in.HeadJob, in.HeadGeneration)
	if err != nil {
		return in, err
	}
	for _, e := range hist {
		if e.Binding.Equal(a.Binding) {
			if err := domain.IsolatedHistoryMonotonic(e.Resolved, a); err != nil {
				return in, fmt.Errorf("%w: %v", ErrIsolatedAnswerRejected, err)
			}
		}
	}
	if err := ValidateOtherAttempts(hist, in.Binding, in.Target, others); err != nil {
		return in, err
	}
	entries := []domain.IsolatedHistoryEntry{{Binding: *in.Binding, Outcome: outcome, Resolved: a}}
	next := in
	// CANCEL_REQUESTED: the member accepted the cancel but the attempt is still stopping; its
	// final outcome is unknown, so it stays uncertain until a later resolve sees it terminal.
	next.Uncertain = outcome == string(domain.CancelRequested)
	next.Version++
	adopt := func(r domain.StoredIsolatedAttempt) {
		if domain.IsolatedAttemptCompleted(r) && !next.Completed {
			next.Completed, next.CompletedAttempt, next.SinkReceipt = true, r.Binding.Attempt, r.SinkReceipt
		}
	}
	adopt(*a)
	for i := range others {
		o := others[i]
		entries = append(entries, domain.IsolatedHistoryEntry{Binding: o.Binding, Outcome: "reported", Resolved: &o})
		adopt(o)
	}
	if err := c.store.CASIsolatedHeadIntent(ctx, in.HeadJob, in, next, entries...); err != nil {
		return in, err
	}
	return next, nil
}

// ValidateOtherAttempts: every entry must be owned by the answering member (a member only
// speaks for its own ledger), carry a complete binding equal to a binding the head dispatched in
// this generation (never the current attempt itself), appear once, be internally consistent,
// and never regress what the head already recorded for that attempt.
func ValidateOtherAttempts(hist []domain.IsolatedHistoryEntry, current *domain.IsolatedBinding, answeringMember string, others []domain.StoredIsolatedAttempt) error {
	seen := map[uint32]bool{}
	for _, o := range others {
		if answeringMember == "" || o.Binding.Member != answeringMember {
			return fmt.Errorf("%w: member %q reported attempt %d owned by %q", ErrIsolatedAnswerRejected, answeringMember, o.Binding.Attempt, o.Binding.Member)
		}
		if seen[o.Binding.Attempt] || (current != nil && o.Binding.Attempt == current.Attempt) {
			return fmt.Errorf("%w: duplicate other attempt %d", ErrIsolatedAnswerRejected, o.Binding.Attempt)
		}
		seen[o.Binding.Attempt] = true
		known := false
		for _, e := range hist {
			if e.Binding.Equal(o.Binding) {
				known = true
				if err := domain.IsolatedHistoryMonotonic(e.Resolved, &o); err != nil {
					return fmt.Errorf("%w: %v", ErrIsolatedAnswerRejected, err)
				}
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

// AuthorizeIsolatedRequeue decides whether the head may start a new generation, over the whole
// cross-member history of the current one. It refuses while the intent is uncertain or already
// completed, and while any attempt is unresolved, stopping (its last answer was CANCEL_REQUESTED),
// live (admitted and not terminal), completed (done: never rerun), or terminal without verified
// cleanup. Fenced (never admitted) attempts never block a requeue.
func AuthorizeIsolatedRequeue(in domain.IsolatedHeadIntent, hist []domain.IsolatedHistoryEntry) error {
	if in.Uncertain {
		return domain.ErrIsolatedUnresolved
	}
	if in.Completed {
		return fmt.Errorf("%w: %v", ErrIsolatedRequeueDenied, domain.ErrIsolatedCompleted)
	}
	for _, e := range hist {
		r := e.Resolved
		if r == nil {
			return domain.ErrIsolatedUnresolved
		}
		if r.Status == domain.IsolatedFencedNeverAdmitted {
			continue
		}
		if r.Status != domain.IsolatedAdmitted {
			return fmt.Errorf("%w: attempt %d on %s has unknown status %q", ErrIsolatedRequeueDenied, e.Binding.Attempt, e.Binding.Member, r.Status)
		}
		if e.Outcome == string(domain.CancelRequested) {
			return fmt.Errorf("%w: attempt %d on %s is stopping (cancel requested, not yet terminal)", domain.ErrIsolatedUnresolved, e.Binding.Attempt, e.Binding.Member)
		}
		state := strings.ToLower(r.JobState)
		switch {
		case state == domain.JobDone.String():
			return fmt.Errorf("%w: attempt %d on %s completed", ErrIsolatedRequeueDenied, e.Binding.Attempt, e.Binding.Member)
		case !domain.IsolatedStateTerminal(state):
			return fmt.Errorf("%w: attempt %d on %s is live (state %q)", ErrIsolatedRequeueDenied, e.Binding.Attempt, e.Binding.Member, r.JobState)
		case r.CleanupStatus != domain.CleanupVerified:
			return fmt.Errorf("%w: attempt %d on %s ended without verified cleanup (%q)", ErrIsolatedRequeueDenied, e.Binding.Attempt, e.Binding.Member, r.CleanupStatus)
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
	if in.Completed {
		return fmt.Errorf("%w: %v", ErrIsolatedDispatchDenied, domain.ErrIsolatedCompleted)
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
			if !domain.IsolatedRetryableErrorCode(r.ErrorCode) {
				return fmt.Errorf("%w: attempt %d on %s failed with error code %q, which the head does not retry", ErrIsolatedDispatchDenied, e.Binding.Attempt, e.Binding.Member, r.ErrorCode)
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
