package domain

import (
	"errors"
	"fmt"
	"strings"
)

// Head side of isolated placement (single-authority static head). The head keeps one durable
// intent per head job; every transition is a compare-and-set on (id, head_generation, version)
// written BEFORE any network call (dispatch, cancel, requeue), so a concurrent cancel, requeue
// and dispatch resolve to exactly one decision.

// IsolatedHeadIntent is the head's persisted intent for one isolated head job.
type IsolatedHeadIntent struct {
	HeadJob         string
	HeadGeneration  uint64
	Version         uint64
	Attempt         uint32 // the current attempt of this generation (0: none dispatched yet)
	Target          string // the member of the current attempt
	Uncertain       bool   // the current attempt's outcome is not known conclusively
	CancelRequested bool
	ReplaySafe      bool // head intent only; never taken from a member's answer
	RetriesLeft     int
	Binding         *IsolatedBinding // the binding of the current attempt (stored before dispatch)
	// Completed: an attempt of this generation completed (done, with a sink receipt) and the
	// head adopted it against its own stored binding; nothing more is dispatched.
	Completed        bool   `json:",omitempty"`
	CompletedAttempt uint32 `json:",omitempty"`
	SinkReceipt      string `json:",omitempty"`
}

// Head decision errors.
var (
	// ErrIsolatedUnresolved: the current attempt is uncertain; no new target, no new generation.
	ErrIsolatedUnresolved = errors.New("isolated head: the current attempt is unresolved; resolve or fence it first")
	// ErrIsolatedCASConflict: another decision won the compare-and-set.
	ErrIsolatedCASConflict = errors.New("isolated head: the intent changed under this decision (compare-and-set lost)")
	// ErrIsolatedNoReplacement: the resolved attempt may not be replaced automatically.
	ErrIsolatedNoReplacement = errors.New("isolated head: the attempt may not be replaced automatically")
)

// IsolatedAnswerKind classifies a member's answer to a v2 call as the head received it.
type IsolatedAnswerKind int

const (
	// AnswerConclusive: a typed v2 answer that decoded strictly and whose attempt matches the
	// stored binding on all 7 fields and the isolation.
	AnswerConclusive IsolatedAnswerKind = iota
	// AnswerAmbiguous: timeout, transport error, unreachable peer, 5xx, untyped/legacy 404 or
	// 409, unknown fields, an attempt that does not match the stored binding, operator
	// cancellation, or a plain placed-jobs list. It never clears uncertainty.
	AnswerAmbiguous
)

// PlanIsolatedDispatch is the head's next intent before dispatching attempt N+1 to member: it
// refuses while the current attempt is uncertain, and records the new binding as uncertain (the
// dispatch has not been answered yet). The caller persists it by CAS before sending.
func PlanIsolatedDispatch(in IsolatedHeadIntent, head, member string, digest string, iso IsolationReq) (IsolatedHeadIntent, error) {
	if in.Uncertain {
		return in, ErrIsolatedUnresolved
	}
	if in.CancelRequested {
		return in, fmt.Errorf("isolated head: %s is cancelled", in.HeadJob)
	}
	if in.Completed {
		return in, ErrIsolatedCompleted
	}
	out := in
	out.Attempt++
	out.Target = member
	out.Uncertain = true
	out.Version++
	b := IsolatedBinding{Head: head, HeadJob: in.HeadJob, HeadGeneration: in.HeadGeneration, Member: member,
		MemberJobID: IsolatedMemberJobID(head, in.HeadJob, in.HeadGeneration, out.Attempt), Attempt: out.Attempt,
		JobDigest: digest, Isolation: iso}
	out.Binding = &b
	return out, nil
}

// PlanIsolatedRequeue starts a new head generation; refused while the prior one is unresolved
// or already completed (a completed job is never rerun).
func PlanIsolatedRequeue(in IsolatedHeadIntent) (IsolatedHeadIntent, error) {
	if in.Uncertain {
		return in, ErrIsolatedUnresolved
	}
	if in.Completed {
		return in, ErrIsolatedCompleted
	}
	out := in
	out.HeadGeneration++
	out.Attempt = 0
	out.Target = ""
	out.Binding = nil
	out.CancelRequested = false
	out.Completed, out.CompletedAttempt, out.SinkReceipt = false, 0, ""
	out.Version++
	return out, nil
}

// ApplyIsolatedResolution folds a resolve-or-fence answer into the intent. An ambiguous answer,
// a MISMATCH, an unknown outcome, an attempt whose binding or status contradicts the outcome, or
// an other_attempts entry that is not a consistent record of this head job's generation changes
// nothing: the attempt stays uncertain (quarantined, fail closed). A conclusive one clears
// uncertainty; replacement is then allowed only by ReplacementAllowed (other_attempts override a
// fence or refusal for attempt N).
func ApplyIsolatedResolution(in IsolatedHeadIntent, kind IsolatedAnswerKind, outcome string, a *StoredIsolatedAttempt, others []StoredIsolatedAttempt) (IsolatedHeadIntent, bool) {
	if kind != AnswerConclusive || in.Binding == nil || a == nil || !a.Binding.Equal(*in.Binding) || !IsolatedAttemptConsistent(*a) {
		return in, false
	}
	for _, o := range others {
		if o.Binding.Head != in.Binding.Head || o.Binding.HeadJob != in.HeadJob || o.Binding.HeadGeneration != in.HeadGeneration ||
			o.Binding.Attempt == in.Binding.Attempt || !IsolatedAttemptConsistent(o) {
			return in, false
		}
	}
	state := strings.ToLower(a.JobState)
	switch outcome {
	case string(ResolveFencedNeverAdmitted):
		if a.Status != IsolatedFencedNeverAdmitted {
			return in, false
		}
	case string(ResolveAdmittedActive):
		if a.Status != IsolatedAdmitted || IsolatedStateTerminal(state) {
			return in, false
		}
		out := in
		out.Version++
		out.Uncertain = false // the attempt is known live; it stays the target
		return out, false
	case string(ResolveAdmittedCompleted):
		if a.Status != IsolatedAdmitted || state != JobDone.String() {
			return in, false
		}
	case string(ResolveAdmittedTerminal):
		if a.Status != IsolatedAdmitted || !IsolatedStateTerminal(state) || state == JobDone.String() {
			return in, false
		}
	default: // MISMATCH and anything unknown never clear uncertainty
		return in, false
	}
	out := in
	out.Version++
	out.Uncertain = false
	// replay_safe is the head's own intent, never the member's echo
	view := *a
	view.ReplaySafe = in.ReplaySafe
	return out, ReplacementAllowed(outcome, &view, others, in.RetriesLeft > 0, in.CancelRequested)
}

// CheckIsolatedCAS reports whether a stored intent still is the one a decision was based on.
func CheckIsolatedCAS(stored, basedOn IsolatedHeadIntent) error {
	if stored.HeadGeneration != basedOn.HeadGeneration || stored.Version != basedOn.Version {
		return ErrIsolatedCASConflict
	}
	return nil
}

// RequireStaticHead refuses isolated placement and takeover unless this node is the static head
// (cluster.role == "head"). "auto" (elected head), "member", an empty role and any unknown role
// are refused: only a single static authority may place isolated work in this slice.
func RequireStaticHead(role string) error {
	switch role {
	case ClusterHead:
		return nil
	case ClusterAuto:
		return ErrIsolatedAutoHead
	default:
		return fmt.Errorf("%w (cluster role %q is not the static head)", ErrIsolatedNotStaticHead, role)
	}
}

// ErrIsolatedNotStaticHead: this node is not the static head (member, empty or unknown role).
var ErrIsolatedNotStaticHead = errors.New("isolated head: isolated placement requires the static head role")

// ErrIsolatedNotHeadJob: the isolated job is a member's attempt, not a head job of this machine.
var ErrIsolatedNotHeadJob = errors.New("isolated head: not a head job of this machine")

// ErrIsolatedInputChanged: a dispatch carried a job payload or isolation profile that differs
// from the head job persisted at creation; the head job is immutable.
var ErrIsolatedInputChanged = errors.New("isolated head: job payload or isolation differs from the persisted head job")
