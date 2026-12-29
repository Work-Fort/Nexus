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

// Isolation profile numbers (workfort.nexus.v1.IsolationProfile).
const (
	IsolationProfileKataOffline   int32 = 1
	IsolationProfileKataInference int32 = 2
)

var isolationProfileNames = map[string]int32{
	"ISOLATION_PROFILE_KATA_OFFLINE":   IsolationProfileKataOffline,
	"ISOLATION_PROFILE_KATA_INFERENCE": IsolationProfileKataInference,
}

// isolatedAllowedKeys are the only top-level raw-job keys an isolated job may carry. Anything
// else (device_classes, remote_devices, lease, build, host shares, volumes, caches, gpu, npu,
// rdma, workspace reuse, cluster/engine/server keys, unknown keys) is refused.
var isolatedAllowedKeys = map[string]bool{
	"id": true, "kind": true, "isolation": true, "network": true, "steps": true, "labels": true,
	"notes": true, "owner": true, "principal": true, "priority": true, "guards": true,
	"output_sink": true, "outputSink": true, "quiet": true, "notify": true, "start_after": true,
	"startAfter": true, "start_when": true, "startWhen": true, "tolerations": true,
	"capabilities": true,
}

// ParseIsolationReq strictly parses a ProtoJSON IsolationRequirement: profile as a defined enum
// name or number (never 0 or unknown), snake_case or lowerCamel field names, no unknown keys, and
// the profile/inference-endpoint consistency rules.
func ParseIsolationReq(raw json.RawMessage) (IsolationReq, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return IsolationReq{}, errors.New("isolation: not a JSON object")
	}
	var r IsolationReq
	for k, v := range m {
		switch k {
		case "profile":
			var name string
			var num int32
			if json.Unmarshal(v, &name) == nil {
				n, ok := isolationProfileNames[name]
				if !ok {
					return r, fmt.Errorf("isolation.profile: unknown value %q", name)
				}
				r.Profile = n
			} else if err := json.Unmarshal(v, &num); err == nil {
				if num != IsolationProfileKataOffline && num != IsolationProfileKataInference {
					return r, fmt.Errorf("isolation.profile: unknown value %d", num)
				}
				r.Profile = num
			} else {
				return r, errors.New("isolation.profile: not an enum name or number")
			}
		case "required_vmm", "requiredVmm":
			if err := json.Unmarshal(v, &r.RequiredVMM); err != nil {
				return r, errors.New("isolation.required_vmm: not a string")
			}
		case "inference_endpoint", "inferenceEndpoint":
			if err := json.Unmarshal(v, &r.InferenceEndpoint); err != nil {
				return r, errors.New("isolation.inference_endpoint: not a string")
			}
		default:
			return r, fmt.Errorf("isolation.%s: unknown field", k)
		}
	}
	return r, ValidateIsolationReq(r)
}

// ValidateIsolationReq checks a requirement's profile and its inference endpoint rule.
func ValidateIsolationReq(r IsolationReq) error {
	switch r.Profile {
	case IsolationProfileKataOffline:
		if r.InferenceEndpoint != "" {
			return errors.New("isolation: KATA_OFFLINE takes no inference_endpoint")
		}
	case IsolationProfileKataInference:
		if r.InferenceEndpoint == "" {
			return errors.New("isolation: KATA_INFERENCE requires an inference_endpoint")
		}
	default:
		return fmt.Errorf("isolation.profile: %d is not a defined profile", r.Profile)
	}
	return nil
}

// ValidateIsolatedBindingShape checks a binding's own fields (no raw job, no identity): head,
// head_job, head_generation >= 1, attempt >= 1, the exact derived member_job_id, a sha256 digest
// and a valid isolation requirement. Resolve-or-fence and cancel run it before the ledger.
func ValidateIsolatedBindingShape(b IsolatedBinding) error {
	var probs []string
	if b.Head == "" || len(b.Head) > 63 || !ValidID(b.HeadJob) || b.HeadGeneration < 1 || b.Attempt < 1 || b.Member == "" {
		probs = append(probs, "binding: head, head_job, member, head_generation >= 1 and attempt >= 1 are required")
	}
	if want := IsolatedMemberJobID(b.Head, b.HeadJob, b.HeadGeneration, b.Attempt); b.MemberJobID != want {
		probs = append(probs, fmt.Sprintf("binding.member_job_id must be %q", want))
	}
	if !validDigest(b.JobDigest) {
		probs = append(probs, "binding.job_digest must be sha256:<64 lowercase hex>")
	}
	if err := ValidateIsolationReq(b.Isolation); err != nil {
		probs = append(probs, "binding."+err.Error())
	}
	if len(probs) > 0 {
		return &ValidationError{Problems: probs}
	}
	return nil
}

func validDigest(d string) bool {
	h, ok := strings.CutPrefix(d, "sha256:")
	if !ok || len(h) != 64 {
		return false
	}
	for _, c := range h {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ValidateIsolatedBinding is the member's Gate 1 check of an admission (identity, digest,
// isolation, bounded ids and the strict raw-job rules). machine is this node's name.
func ValidateIsolatedBinding(b IsolatedBinding, raw []byte, machine string) error {
	var probs []string
	if b.Member != machine {
		probs = append(probs, fmt.Sprintf("binding.member %q is not this machine", b.Member))
	}
	if err := ValidateIsolatedBindingShape(b); err != nil {
		var ve *ValidationError
		if errors.As(err, &ve) {
			probs = append(probs, ve.Problems...)
		}
	}
	if JobDigest(raw) != b.JobDigest {
		probs = append(probs, "binding.job_digest does not match sha256(raw_job)")
	}
	keys, rawProbs := isolatedRawProblems(raw, b.Isolation)
	probs = append(probs, rawProbs...)
	if keys != nil {
		var id string
		if v, ok := keys["id"]; !ok || json.Unmarshal(v, &id) != nil || id != b.MemberJobID {
			probs = append(probs, "raw_job.id must equal binding.member_job_id")
		}
	}
	if len(probs) > 0 {
		return &ValidationError{Problems: probs}
	}
	return nil
}

// ValidateIsolatedRawHeadJob checks a head's raw isolated job before it is stored: one JSON
// object with no duplicate or aliased key, only keys allowed for an isolated job, network
// absent or the string "" or "none", and an isolation requirement equal to iso.
func ValidateIsolatedRawHeadJob(raw []byte, iso IsolationReq) error {
	if _, probs := isolatedRawProblems(raw, iso); len(probs) > 0 {
		return &ValidationError{Problems: probs}
	}
	return nil
}

// isolatedRawProblems holds the raw-job rules shared by the head (before storing) and the
// member (Gate 1). Duplicate keys are checked before any map decoding, which would lose them.
func isolatedRawProblems(raw []byte, want IsolationReq) (map[string]json.RawMessage, []string) {
	if err := CheckUniqueJSONKeys(raw); err != nil {
		return nil, []string{"raw_job: " + err.Error()}
	}
	var probs []string
	var keys map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&keys); err != nil || keys == nil || dec.More() {
		return nil, []string{"raw_job: not a single JSON object"}
	}
	for k := range keys {
		if !isolatedAllowedKeys[k] {
			probs = append(probs, fmt.Sprintf("raw_job.%s: not allowed for an isolated job", k))
		}
	}
	if v, ok := keys["network"]; ok {
		// a JSON string only: null decodes to "" without error and is refused
		var network string
		if !strings.HasPrefix(strings.TrimSpace(string(v)), `"`) ||
			json.Unmarshal(v, &network) != nil || (network != "" && network != "none") {
			probs = append(probs, "raw_job.network: an isolated job has network none")
		}
	}
	if v, ok := keys["isolation"]; !ok {
		probs = append(probs, "raw_job.isolation: required")
	} else if iso, err := ParseIsolationReq(v); err != nil {
		probs = append(probs, "raw_job."+err.Error())
	} else if iso != want {
		probs = append(probs, "raw_job.isolation does not equal the bound isolation")
	}
	return keys, probs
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
	// PreExecuteIsolated is Gate 2 in one transaction, bound to the admitted attempt record: the
	// job must be pending (a claimed or finished job is never launched again:
	// ErrAlreadyFinished); a pending job whose cancel was requested becomes cancelled
	// (ErrIsolatedCancelled); a job whose isolation is gone fails (ErrIsolationUnavailable);
	// otherwise the job is claimed (pending -> running) before nil is returned, so exactly one
	// caller ever gets launch permission. available is
	// asked about the job's own stored isolation requirement. When it says no, the job (still
	// pending) fails before execution and ErrIsolationUnavailable is returned.
	PreExecuteIsolated(ctx context.Context, memberJobID string, available func(IsolationReq) bool) error
	// FinishIsolated records an isolated job's terminal state. A job already terminal is never
	// overwritten (ErrAlreadyFinished). The target must be a canonical terminal state reached
	// from a legal predecessor (ErrIsolatedInvalidTransition otherwise, row unchanged): done
	// only from running (claimed at Gate 2); failed with failedPreExecution only from pending
	// (never after a claim); failed otherwise, and cancelled (never failedPreExecution), from
	// pending or running.
	FinishIsolated(ctx context.Context, memberJobID, state, errorCode string, failedPreExecution bool, cleanupStatus string) error
	// IsolatedJobState looks an isolated job up by id; ErrIsolatedAmbiguous when legacy jobs
	// hold the same id, ErrNotFound when neither does.
	IsolatedJobState(ctx context.Context, id string) (string, error)
}

// ReplacementAllowed is the head's automatic-retry rule for a resolved attempt
// (isolated_placement.proto): an operator cancel always blocks; replacement is allowed only after
// a conclusive never-admitted/refused answer whose attempt is a consistent fence, or a failed
// (never member-cancelled) terminal attempt whose cleanup is verified AND that provably had no
// side effects (failed before execution, or replay-safe by the head's own intent) while retries
// remain — and only when every other attempt of the generation is itself a consistent fence or
// such a replaceable failure. Cleanup alone never proves zero side effects.
func ReplacementAllowed(outcome string, a *StoredIsolatedAttempt, others []StoredIsolatedAttempt, retriesLeft bool, cancelRequested bool) bool {
	if cancelRequested || !retriesLeft {
		return false
	}
	for _, o := range others {
		if !IsolatedAttemptConsistent(o) {
			return false
		}
		if o.Status == IsolatedFencedNeverAdmitted {
			continue
		}
		if !isolatedReplaceableFailure(o) {
			return false // a live, completed, cancelled or side-effecting prior attempt
		}
	}
	switch outcome {
	case string(ResolveFencedNeverAdmitted), string(AdmitRefusedCapacity), string(AdmitRefusedCapability):
		return a == nil || (a.Status == IsolatedFencedNeverAdmitted && IsolatedAttemptConsistent(*a))
	case string(ResolveAdmittedTerminal):
		return a != nil && a.Status == IsolatedAdmitted && IsolatedAttemptConsistent(*a) && isolatedReplaceableFailure(*a)
	}
	return false
}

// isolatedReplaceableFailure: an admitted attempt that failed (not cancelled), with verified
// cleanup and proof of no side effects.
func isolatedReplaceableFailure(a StoredIsolatedAttempt) bool {
	return strings.ToLower(a.JobState) == JobFailed.String() && a.CleanupStatus == CleanupVerified &&
		(a.FailedPreExecution || a.ReplaySafe) && IsolatedRetryableErrorCode(a.ErrorCode)
}

// IsolatedAttemptConsistent rejects contradictory or not strictly valid attempt records (see
// ValidateStoredIsolatedAttempt).
func IsolatedAttemptConsistent(a StoredIsolatedAttempt) bool {
	return ValidateStoredIsolatedAttempt(a) == nil
}

// IsolatedStateTerminal reports whether a stored isolated job state name is terminal.
func IsolatedStateTerminal(name string) bool {
	s, err := ParseJobState(name)
	return err == nil && s.Terminal()
}

// CodeIsolationUnavailable is the error code of an isolated job refused at Gate 2: its
// isolation was not available before execution; it never falls back to another runtime.
const CodeIsolationUnavailable = "isolation_unavailable"

// ErrIsolatedCancelled: Gate 2 found a cancel requested on the pending job; it was cancelled
// and is never launched.
var ErrIsolatedCancelled = errors.New("isolated job: cancel requested before execution; cancelled, not launched")

// ErrIsolatedInvalidTransition: a requested isolated job transition is not legal from the job's
// current state (or names no canonical terminal state); nothing was changed.
var ErrIsolatedInvalidTransition = errors.New("isolated job: invalid state transition")

// ErrIsolationUnavailable: Gate 2 found the isolated capability gone; the job failed closed.
var ErrIsolationUnavailable = errors.New("isolated job: isolation unavailable before execution; failed closed")

// IsolatedJobSnapshot is everything GET /v1/jobs/{id} serves about one isolated job, read in one
// transaction so the attempt, its outcome, its sink receipt and the evidence of every attempt of
// the same head generation can never come from different moments.
type IsolatedJobSnapshot struct {
	ID            string
	Raw           []byte
	Isolation     IsolationReq
	State         string
	Error         string
	CleanupStatus string
	Attempt       uint32
	SubmittedBy   string
	SinkReceipt   string // the current attempt's receipt (opaque JSON), empty when none
	// Evidence holds each attempt's stored evidence (a JSON array), oldest attempt first; the
	// entries carry their own (job_id, attempt, step, sandbox_generation) binding.
	Evidence []string
}

// IsolatedJobReader reads isolated job snapshots (the SQLite store implements it).
type IsolatedJobReader interface {
	// IsolatedJobSnapshot is ErrNotFound when no isolated job has the id, ErrIsolatedAmbiguous
	// when a legacy job holds it too.
	IsolatedJobSnapshot(ctx context.Context, id string) (*IsolatedJobSnapshot, error)
}
