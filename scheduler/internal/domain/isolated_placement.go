package domain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Isolated placement (v2): a single-authority (static) head places a job that carries an
// "isolation" requirement on a member through the typed v2 routes. Every attempt is bound to an
// immutable 7-tuple plus the isolation requirement; the member keeps a durable attempt ledger in
// storage that legacy binaries never read (isolated_* tables, never jobs or cluster_jobs), so a
// downgrade cannot see, run, cancel or requeue an isolated job.

// IsolationReq mirrors workfort.nexus.v1.IsolationRequirement inside the domain (the domain stays
// free of wire types): Profile is the enum's number.
type IsolationReq struct {
	Profile           int32  `json:"profile"`
	RequiredVMM       string `json:"required_vmm,omitempty"`
	InferenceEndpoint string `json:"inference_endpoint,omitempty"`
}

// IsolatedBinding is the immutable binding of one isolated placement attempt.
type IsolatedBinding struct {
	Head           string       `json:"head"`
	HeadJob        string       `json:"head_job"`
	HeadGeneration uint64       `json:"head_generation"`
	Member         string       `json:"member"`
	MemberJobID    string       `json:"member_job_id"`
	Attempt        uint32       `json:"attempt"`
	JobDigest      string       `json:"job_digest"`
	Isolation      IsolationReq `json:"isolation"`
}

// IsolatedAttemptStatus is the ledger status of an attempt.
type IsolatedAttemptStatus string

const (
	IsolatedAdmitted            IsolatedAttemptStatus = "admitted"
	IsolatedFencedNeverAdmitted IsolatedAttemptStatus = "fenced_never_admitted"
)

// Cleanup status values (workfort.nexus.v1.IsolationCleanupStatus names, lower-case).
const (
	CleanupUnknown  = "unknown"
	CleanupPending  = "pending"
	CleanupFailed   = "failed"
	CleanupVerified = "verified"
)

// StoredIsolatedAttempt is one row of the attempt ledger joined with its isolated job.
type StoredIsolatedAttempt struct {
	Binding            IsolatedBinding       `json:"binding"`
	Status             IsolatedAttemptStatus `json:"status"`
	JobState           string                `json:"job_state,omitempty"`
	ErrorCode          string                `json:"error_code,omitempty"`
	FailedPreExecution bool                  `json:"failed_pre_execution,omitempty"`
	CleanupStatus      string                `json:"cleanup_status,omitempty"`
	ReplaySafe         bool                  `json:"replay_safe,omitempty"`
	IsolationEvidence  string                `json:"isolation_evidence,omitempty"` // opaque JSON evidence
	SinkReceipt        string                `json:"sink_receipt,omitempty"`       // opaque JSON receipt
	VerifiedHypervisor string                `json:"verified_hypervisor,omitempty"`
}

// Equal reports whether two bindings match on all 7 fields and the isolation requirement.
func (b IsolatedBinding) Equal(o IsolatedBinding) bool { return b == o }

// IsolatedMemberJobID derives the bounded (<= 48 chars, a valid job id) head-scoped member job id
// of an attempt: the same head_job on two heads, or two generations, never collide, and a
// 48-character head job id never overflows the id limit.
func IsolatedMemberJobID(head, headJob string, gen uint64, attempt uint32) string {
	sum := sha256.Sum256([]byte(head + "\x00" + headJob + "\x00" + fmt.Sprint(gen)))
	return fmt.Sprintf("iso-%s.p%d", hex.EncodeToString(sum[:])[:24], attempt)
}

// JobDigest is "sha256:<hex>" over the verbatim raw job bytes.
func JobDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Typed refusals of the v2 routes (the HTTP adapter maps them to status codes).
var (
	// ErrIsolatedHeadMismatch: binding.head is not the authenticated peer (403).
	ErrIsolatedHeadMismatch = errors.New("isolated placement: binding head is not the authenticated peer")
	// ErrIsolatedAutoHead: isolated placement and takeover need a static head (cluster.role auto refuses).
	ErrIsolatedAutoHead = errors.New("isolated placement: refused under cluster.role auto (single-authority static head only)")
	// ErrIsolatedAmbiguous: an id exists both in the isolated tables and in legacy jobs
	// (e.g. created by an older binary after a downgrade); lookups and control fail closed (409).
	ErrIsolatedAmbiguous = errors.New("isolated placement: job id is ambiguous between isolated and legacy storage")
	// ErrIsolatedLegacyRoute: the legacy placement route refuses jobs carrying "isolation" (422).
	ErrIsolatedLegacyRoute = errors.New("legacy placement refuses a job with an isolation requirement; use /v1/cluster/placements/v2/isolated")
)

// RawJobHasIsolation reports whether a raw job JSON object carries a top-level "isolation" key.
func RawJobHasIsolation(raw []byte) bool {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	_, ok := m["isolation"]
	return ok
}

// isolatedRawJob is the strict parse of an isolated raw job: only these keys are accepted.
type isolatedRawJob struct {
	ID        string        `json:"id"`
	Isolation *IsolationReq `json:"isolation"`
	Network   string        `json:"network,omitempty"`
}

// isolatedForbiddenKeys may never appear in an isolated raw job: no host access, no shared
// devices, no shared caches, no workspace reuse.
var isolatedForbiddenKeys = []string{"host_shares", "volumes", "gpu", "npu", "rdma", "devices", "cache", "caches", "workspace_reuse", "keep_workspace"}

// ValidateIsolatedBinding is the member's Gate 1 check of an admission (identity, digest,
// isolation, bounded ids and the strict raw-job rules). machine is this node's name.
func ValidateIsolatedBinding(b IsolatedBinding, raw []byte, machine string) error {
	var probs []string
	if b.Member != machine {
		probs = append(probs, fmt.Sprintf("binding.member %q is not this machine", b.Member))
	}
	if b.Head == "" || len(b.Head) > 63 || !ValidID(b.HeadJob) || b.HeadGeneration < 1 || b.Attempt < 1 {
		probs = append(probs, "binding: head, head_job, head_generation >= 1 and attempt >= 1 are required")
	}
	if want := IsolatedMemberJobID(b.Head, b.HeadJob, b.HeadGeneration, b.Attempt); b.MemberJobID != want {
		probs = append(probs, fmt.Sprintf("binding.member_job_id must be %q", want))
	}
	if JobDigest(raw) != b.JobDigest {
		probs = append(probs, "binding.job_digest does not match sha256(raw_job)")
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		probs = append(probs, "raw_job: not a JSON object: "+err.Error())
		return &ValidationError{Problems: probs}
	}
	for _, k := range isolatedForbiddenKeys {
		if _, ok := keys[k]; ok {
			probs = append(probs, fmt.Sprintf("raw_job.%s: not allowed for an isolated job", k))
		}
	}
	var j isolatedRawJob
	dec := json.NewDecoder(bytes.NewReader(raw))
	_ = dec.Decode(&j) // keys checked above; unknown non-forbidden keys are the job's own
	if j.ID != b.MemberJobID {
		probs = append(probs, "raw_job.id must equal binding.member_job_id")
	}
	if j.Network != "" && j.Network != "none" {
		probs = append(probs, "raw_job.network: an isolated job has network none")
	}
	if j.Isolation == nil {
		probs = append(probs, "raw_job.isolation: required")
	} else if *j.Isolation != b.Isolation {
		probs = append(probs, "raw_job.isolation does not equal binding.isolation")
	}
	if len(probs) > 0 {
		return &ValidationError{Problems: probs}
	}
	return nil
}

// AdmitIsolatedOutcome etc. mirror the v2 wire enums (names without prefixes).
type AdmitIsolatedOutcome string
type ResolveIsolatedOutcome string
type CancelIsolatedOutcome string

const (
	AdmitAdmitted             AdmitIsolatedOutcome = "ADMITTED"
	AdmitAlreadyAdmitted      AdmitIsolatedOutcome = "ALREADY_ADMITTED"
	AdmitRefusedCapacity      AdmitIsolatedOutcome = "REFUSED_CAPACITY"
	AdmitRefusedCapability    AdmitIsolatedOutcome = "REFUSED_CAPABILITY"
	AdmitFenced               AdmitIsolatedOutcome = "FENCED"
	AdmitConflictPriorAttempt AdmitIsolatedOutcome = "CONFLICT_PRIOR_ATTEMPT"
	AdmitConflictMismatch     AdmitIsolatedOutcome = "CONFLICT_MISMATCH"

	ResolveFencedNeverAdmitted ResolveIsolatedOutcome = "FENCED_NEVER_ADMITTED"
	ResolveAdmittedActive      ResolveIsolatedOutcome = "ADMITTED_ACTIVE"
	ResolveAdmittedCompleted   ResolveIsolatedOutcome = "ADMITTED_COMPLETED"
	ResolveAdmittedTerminal    ResolveIsolatedOutcome = "ADMITTED_TERMINAL"
	ResolveMismatch            ResolveIsolatedOutcome = "MISMATCH"

	CancelRequested           CancelIsolatedOutcome = "CANCEL_REQUESTED"
	CancelAlreadyTerminal     CancelIsolatedOutcome = "ALREADY_TERMINAL"
	CancelAlreadyCompleted    CancelIsolatedOutcome = "ALREADY_COMPLETED"
	CancelFencedNeverAdmitted CancelIsolatedOutcome = "FENCED_NEVER_ADMITTED"
	CancelMismatch            CancelIsolatedOutcome = "MISMATCH"
)

// IsolatedAdmitResult is the member's answer to an admission.
type IsolatedAdmitResult struct {
	Outcome       AdmitIsolatedOutcome
	Attempt       *StoredIsolatedAttempt
	OtherAttempts []StoredIsolatedAttempt
	Reason        string
}

// IsolatedResolveResult is the member's answer to resolve-or-fence.
type IsolatedResolveResult struct {
	Outcome       ResolveIsolatedOutcome
	Attempt       *StoredIsolatedAttempt
	OtherAttempts []StoredIsolatedAttempt
	Reason        string
}

// IsolatedCancelResult is the member's answer to a binding-verified cancel.
type IsolatedCancelResult struct {
	Outcome       CancelIsolatedOutcome
	Attempt       *StoredIsolatedAttempt
	OtherAttempts []StoredIsolatedAttempt
	Reason        string
}

// IsolatedAdmitCheck is evaluated inside the ledger transaction after the replay/conflict
// branches: a non-empty outcome (REFUSED_CAPABILITY / REFUSED_CAPACITY) durably fences the
// attempt instead of admitting it.
type IsolatedAdmitCheck func() (AdmitIsolatedOutcome, string)

// IsolatedLedger is the member's durable attempt ledger. Every method runs in one
// BEGIN IMMEDIATE transaction, so Admit, ResolveOrFence and Cancel are serialized.
type IsolatedLedger interface {
	AdmitIsolated(ctx context.Context, b IsolatedBinding, raw []byte, replaySafe bool, check IsolatedAdmitCheck) (*IsolatedAdmitResult, error)
	ResolveOrFenceIsolated(ctx context.Context, b IsolatedBinding) (*IsolatedResolveResult, error)
	CancelIsolated(ctx context.Context, b IsolatedBinding) (*IsolatedCancelResult, error)
	// FinishIsolated records an isolated job's terminal state and evidence.
	FinishIsolated(ctx context.Context, memberJobID, state, errorCode string, failedPreExecution bool, cleanupStatus string) error
	// IsolatedJobState looks an isolated job up by id; ErrIsolatedAmbiguous when legacy jobs
	// hold the same id, ErrNotFound when neither does.
	IsolatedJobState(ctx context.Context, id string) (string, error)
}

// ReplacementAllowed is the head's automatic-retry rule for a resolved attempt: replacement is
// allowed only after a conclusive never-admitted/refused answer with no conflicting other
// attempts, or a terminal attempt whose cleanup is verified AND that provably had no side
// effects (failed before execution, or explicitly replay-safe) while retries remain and no
// cancel was requested. Cleanup alone never proves zero side effects.
func ReplacementAllowed(outcome string, a *StoredIsolatedAttempt, others []StoredIsolatedAttempt, retriesLeft bool, cancelRequested bool) bool {
	for _, o := range others {
		if o.Status == IsolatedAdmitted && !isolatedFailedTerminal(o) {
			return false // a live or completed prior attempt overrides this fence/refusal
		}
	}
	switch outcome {
	case string(ResolveFencedNeverAdmitted), string(AdmitRefusedCapacity), string(AdmitRefusedCapability):
		return true
	case string(ResolveAdmittedTerminal):
		if a == nil || !retriesLeft || cancelRequested || a.CleanupStatus != CleanupVerified {
			return false
		}
		return a.FailedPreExecution || a.ReplaySafe
	}
	return false
}

// isolatedFailedTerminal: a prior attempt that ended without completing (failed or cancelled).
func isolatedFailedTerminal(a StoredIsolatedAttempt) bool {
	s := strings.ToLower(a.JobState)
	return s == JobFailed.String() || s == JobCancelled.String()
}

// IsolatedStateTerminal reports whether a stored isolated job state name is terminal.
func IsolatedStateTerminal(name string) bool {
	s, err := ParseJobState(name)
	return err == nil && s.Terminal()
}

// CodeIsolationUnavailable is the error code of an isolated job refused at Gate 2: its
// isolation was not available before execution; it never falls back to another runtime.
const CodeIsolationUnavailable = "isolation_unavailable"

// ErrIsolationUnavailable: Gate 2 found the isolated capability gone; the job failed closed.
var ErrIsolationUnavailable = errors.New("isolated job: isolation unavailable before execution; failed closed")
