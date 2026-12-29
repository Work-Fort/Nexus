// Package isowire converts isolated placement attempt records to their workfort.nexus.v1 wire
// form and validates them. It is the one validator of the adapters: the head applies it to every
// member answer, the member to everything it stores or reports. It fails closed.
package isowire

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// ErrInvalidAttempt: an attempt record, its evidence or its sink receipt is not valid.
var ErrInvalidAttempt = errors.New("isolated placement: invalid attempt record")

var strict = protojson.UnmarshalOptions{DiscardUnknown: false}

// BindingToWire converts a binding.
func BindingToWire(b domain.IsolatedBinding) *nexusv1.IsolatedPlacementBinding {
	return &nexusv1.IsolatedPlacementBinding{Head: b.Head, HeadJob: b.HeadJob, HeadGeneration: b.HeadGeneration,
		Member: b.Member, MemberJobId: b.MemberJobID, Attempt: b.Attempt, JobDigest: b.JobDigest,
		Isolation: &nexusv1.IsolationRequirement{Profile: nexusv1.IsolationProfile(b.Isolation.Profile),
			RequiredVmm: b.Isolation.RequiredVMM, InferenceEndpoint: b.Isolation.InferenceEndpoint}}
}

// AttemptToWire strictly decodes a stored attempt (the evidence is a JSON array of
// IsolationEvidence, the receipt one OutputSinkReceipt) and validates the result. Nothing is
// ever dropped: an undecodable or invalid record is an error.
func AttemptToWire(a *domain.StoredIsolatedAttempt) (*nexusv1.StoredIsolatedAttempt, error) {
	invalid := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s: %s", ErrInvalidAttempt, a.Binding.MemberJobID, fmt.Sprintf(format, args...))
	}
	out := &nexusv1.StoredIsolatedAttempt{Binding: BindingToWire(a.Binding), JobState: a.JobState,
		ErrorCode: a.ErrorCode, FailedPreExecution: a.FailedPreExecution, VerifiedHypervisor: a.VerifiedHypervisor}
	switch a.Status {
	case domain.IsolatedAdmitted:
		out.Status = nexusv1.IsolatedAttemptStatus_ISOLATED_ATTEMPT_STATUS_ADMITTED
	case domain.IsolatedFencedNeverAdmitted:
		out.Status = nexusv1.IsolatedAttemptStatus_ISOLATED_ATTEMPT_STATUS_FENCED_NEVER_ADMITTED
	default:
		return nil, invalid("unknown status %q", a.Status)
	}
	switch a.CleanupStatus {
	case "", domain.CleanupUnknown:
	case domain.CleanupPending:
		out.CleanupStatus = nexusv1.IsolationCleanupStatus_ISOLATION_CLEANUP_STATUS_PENDING
	case domain.CleanupVerified:
		out.CleanupStatus = nexusv1.IsolationCleanupStatus_ISOLATION_CLEANUP_STATUS_VERIFIED
	case domain.CleanupFailed:
		out.CleanupStatus = nexusv1.IsolationCleanupStatus_ISOLATION_CLEANUP_STATUS_FAILED
	default:
		return nil, invalid("unknown cleanup status %q", a.CleanupStatus)
	}
	if a.IsolationEvidence != "" {
		var raw []json.RawMessage
		if err := json.Unmarshal([]byte(a.IsolationEvidence), &raw); err != nil {
			return nil, invalid("isolation evidence: %v", err)
		}
		for _, e := range raw {
			ev := &nexusv1.IsolationEvidence{}
			if err := strict.Unmarshal(e, ev); err != nil {
				return nil, invalid("isolation evidence: %v", err)
			}
			out.IsolationEvidence = append(out.IsolationEvidence, ev)
		}
	}
	if a.SinkReceipt != "" {
		rc := &nexusv1.OutputSinkReceipt{}
		if err := strict.Unmarshal([]byte(a.SinkReceipt), rc); err != nil {
			return nil, invalid("sink receipt: %v", err)
		}
		out.SinkReceipt = rc
	}
	if err := CheckAttempt(out); err != nil {
		return nil, err
	}
	return out, nil
}

// CheckAttempt validates a typed attempt record against its own binding.
func CheckAttempt(a *nexusv1.StoredIsolatedAttempt) error {
	b := a.GetBinding()
	invalid := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s: %s", ErrInvalidAttempt, b.GetMemberJobId(), fmt.Sprintf(format, args...))
	}
	if b == nil {
		return invalid("no binding")
	}
	if err := CheckKnownEnums(a.ProtoReflect()); err != nil {
		return invalid("%v", err)
	}
	switch a.GetStatus() {
	case nexusv1.IsolatedAttemptStatus_ISOLATED_ATTEMPT_STATUS_FENCED_NEVER_ADMITTED:
		if a.GetJobState() != "" || a.GetErrorCode() != "" || a.GetFailedPreExecution() ||
			a.GetCleanupStatus() != nexusv1.IsolationCleanupStatus_ISOLATION_CLEANUP_STATUS_UNSPECIFIED ||
			len(a.GetIsolationEvidence()) > 0 || a.SinkReceipt != nil || a.GetVerifiedHypervisor() != "" {
			return invalid("a fenced attempt carries admitted-only fields")
		}
		return nil
	case nexusv1.IsolatedAttemptStatus_ISOLATED_ATTEMPT_STATUS_ADMITTED:
	default:
		return invalid("status %s", a.GetStatus())
	}
	state := strings.ToLower(a.GetJobState())
	if a.GetFailedPreExecution() && (state != domain.JobFailed.String() || a.GetVerifiedHypervisor() != "" || a.SinkReceipt != nil) {
		return invalid("failed before execution yet is not failed, has a verified hypervisor or a sink receipt")
	}
	done := state == domain.JobDone.String()
	if done && a.GetErrorCode() != "" {
		return invalid("completed with error code %q", a.GetErrorCode())
	}
	if done && a.SinkReceipt == nil {
		return invalid("completed without a sink receipt")
	}
	facts := make([]domain.IsolationEvidenceFacts, 0, len(a.GetIsolationEvidence()))
	for _, e := range a.GetIsolationEvidence() {
		facts = append(facts, EvidenceFacts(e))
	}
	if err := domain.CheckIsolationEvidenceFacts(BindingFromWire(b), done, a.GetFailedPreExecution(), a.GetVerifiedHypervisor(), facts); err != nil {
		return invalid("%v", err)
	}
	if rc := a.SinkReceipt; rc != nil && (rc.GetType() == "" || rc.GetRef() == "" || !hexSHA256(rc.GetDigest())) {
		return invalid("sink receipt needs a type, a ref and a lowercase hex sha256 digest")
	}
	return nil
}

func hexSHA256(d string) bool {
	return len(d) == 64 && strings.Trim(d, "0123456789abcdef") == ""
}

// EvidenceFacts is the domain view of one typed IsolationEvidence.
func EvidenceFacts(e *nexusv1.IsolationEvidence) domain.IsolationEvidenceFacts {
	f := domain.IsolationEvidenceFacts{
		JobID: e.GetJobId(), Attempt: int64(e.GetAttempt()), Step: e.GetStep(),
		SandboxGeneration: e.GetSandboxGeneration(), Profile: int64(e.GetRequestedProfile()),
		RequestedVMM: e.GetRequestedVmm(), ConfiguredRuntime: e.GetConfiguredRuntime(),
		ConfiguredVMM: e.GetConfiguredVmm(), ActualRuntime: e.GetActualRuntime(), ActualVMM: e.GetActualVmm(),
		KVMVMActive: e.GetKvmVmActive(), KVMVCPUActive: e.GetKvmVcpuActive(),
		Result: int64(e.GetVerificationResult()), Channel: int64(e.GetChannelMode()),
		EnforcedEndpoint:    e.GetEnforcedInferenceEndpoint(),
		ResolvedImageDigest: e.GetResolvedImageDigest(),
	}
	if e.GuestInterfaces != nil {
		v := append([]string{}, e.GuestInterfaces.GetValues()...)
		f.GuestInterfaces = &v
	}
	if e.GuestRoutes != nil {
		v := append([]string{}, e.GuestRoutes.GetValues()...)
		f.GuestRoutes = &v
	}
	return f
}

// BindingFromWire is the domain view of a typed binding.
func BindingFromWire(b *nexusv1.IsolatedPlacementBinding) domain.IsolatedBinding {
	if b == nil {
		return domain.IsolatedBinding{}
	}
	out := domain.IsolatedBinding{Head: b.GetHead(), HeadJob: b.GetHeadJob(), HeadGeneration: b.GetHeadGeneration(),
		Member: b.GetMember(), MemberJobID: b.GetMemberJobId(), Attempt: b.GetAttempt(), JobDigest: b.GetJobDigest()}
	if iso := b.GetIsolation(); iso != nil {
		out.Isolation = domain.IsolationReq{Profile: int32(iso.GetProfile()), RequiredVMM: iso.GetRequiredVmm(), InferenceEndpoint: iso.GetInferenceEndpoint()}
	}
	return out
}
