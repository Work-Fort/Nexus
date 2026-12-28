package peerclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/isowire"
)

// The head's calls to a member's typed v2 isolated routes. Every answer is decoded strictly
// (DiscardUnknown false) and every enum is checked against its definition; anything else — a
// transport error, a non-200, an untyped body, an unknown field, an undefined or UNSPECIFIED
// outcome — is an error, which the head treats as ambiguous (it never clears uncertainty).

var _ domain.IsolatedClusterPeers = (*Client)(nil)

// ErrIsolatedAnswer: the member's answer is not a conclusive typed v2 answer.
var ErrIsolatedAnswer = errors.New("isolated placement: the member's answer is not a conclusive typed v2 answer")

var isoStrict = protojson.UnmarshalOptions{DiscardUnknown: false}

// maxIsoAnswer bounds a member's v2 answer.
const maxIsoAnswer = 1 << 20

// isoCall sends a typed request (nil body for GET) and decodes the typed answer strictly.
func (c *Client) isoCall(ctx context.Context, member, method, path string, req, out proto.Message) error {
	var body []byte
	if req != nil {
		b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(req)
		if err != nil {
			return err
		}
		body = b
	}
	// one byte past the bound, so a larger answer is seen and refused instead of truncated
	b, code, err := c.doWith(c.http, ctx, member, method, path, body, maxIsoAnswer+1)
	if err != nil {
		return err
	}
	if len(b) > maxIsoAnswer {
		return fmt.Errorf("%w: %s %s: the answer is larger than %d bytes", ErrIsolatedAnswer, method, path, maxIsoAnswer)
	}
	if code != http.StatusOK {
		if v := verdict(b, code); v != nil {
			return fmt.Errorf("%w: %s %s: %w", ErrIsolatedAnswer, method, path, v)
		}
		return fmt.Errorf("%w: %s %s: status %d", ErrIsolatedAnswer, method, path, code)
	}
	if err := isowire.CheckUniqueKeys(b); err != nil {
		return fmt.Errorf("%w: %v", ErrIsolatedAnswer, err)
	}
	if err := isoStrict.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%w: %v", ErrIsolatedAnswer, err)
	}
	if err := checkKnownEnums(out.ProtoReflect()); err != nil {
		return fmt.Errorf("%w: %v", ErrIsolatedAnswer, err)
	}
	return nil
}

// Capabilities asks a member for its verified isolated capabilities. A 404 (an older member
// without the route), an empty machine, or a machine other than the one asked is an error.
func (c *Client) Capabilities(ctx context.Context, member string) ([]domain.IsolatedCapability, error) {
	var res nexusv1.ListIsolatedCapabilitiesResponse
	if err := c.isoCall(ctx, member, http.MethodGet, "/v1/cluster/placements/v2/isolated/capabilities", nil, &res); err != nil {
		return nil, err
	}
	if res.GetMachine() == "" || res.GetMachine() != member {
		return nil, fmt.Errorf("%w: capabilities answered for machine %q, asked %q", ErrIsolatedAnswer, res.GetMachine(), member)
	}
	out := make([]domain.IsolatedCapability, 0, len(res.GetCapabilities()))
	for _, cp := range res.GetCapabilities() {
		if cp.GetProfile() == nexusv1.IsolationProfile_ISOLATION_PROFILE_UNSPECIFIED {
			return nil, fmt.Errorf("%w: a capability with an UNSPECIFIED profile", ErrIsolatedAnswer)
		}
		out = append(out, domain.IsolatedCapability{Profile: int32(cp.GetProfile()), Token: cp.GetCapabilityToken(),
			VMM: cp.GetHypervisor(), VsockNetnsVerified: cp.GetVsockNetnsVerified(),
			InferenceEndpoints: append([]string(nil), cp.GetInferenceEndpoints()...)})
	}
	return out, nil
}

// AdmitIsolated sends an admission.
func (c *Client) AdmitIsolated(ctx context.Context, member string, b domain.IsolatedBinding, raw []byte) (*domain.IsolatedAdmitResult, error) {
	var res nexusv1.AdmitIsolatedPlacementResponse
	req := &nexusv1.AdmitIsolatedPlacementRequest{Binding: isoBindingToWire(b), RawJob: raw}
	if err := c.isoCall(ctx, member, http.MethodPost, "/v1/cluster/placements/v2/isolated", req, &res); err != nil {
		return nil, err
	}
	name, err := isoOutcome(res.GetOutcome().String(), "ADMIT_ISOLATED_OUTCOME_")
	if err != nil {
		return nil, err
	}
	a, others, err := isoAttempts(res.GetAttempt(), res.GetOtherAttempts())
	if err != nil {
		return nil, err
	}
	return &domain.IsolatedAdmitResult{Outcome: domain.AdmitIsolatedOutcome(name), Attempt: a, OtherAttempts: others, Reason: res.GetReason()}, nil
}

// ResolveOrFenceIsolated resolves an attempt, or durably fences it on the member.
func (c *Client) ResolveOrFenceIsolated(ctx context.Context, member string, b domain.IsolatedBinding) (*domain.IsolatedResolveResult, error) {
	var res nexusv1.ResolveOrFenceIsolatedAttemptResponse
	req := &nexusv1.ResolveOrFenceIsolatedAttemptRequest{Binding: isoBindingToWire(b)}
	if err := c.isoCall(ctx, member, http.MethodPost, "/v1/cluster/placements/v2/isolated/resolve-or-fence", req, &res); err != nil {
		return nil, err
	}
	name, err := isoOutcome(res.GetOutcome().String(), "RESOLVE_ISOLATED_OUTCOME_")
	if err != nil {
		return nil, err
	}
	a, others, err := isoAttempts(res.GetAttempt(), res.GetOtherAttempts())
	if err != nil {
		return nil, err
	}
	return &domain.IsolatedResolveResult{Outcome: domain.ResolveIsolatedOutcome(name), Attempt: a, OtherAttempts: others, Reason: res.GetReason()}, nil
}

// CancelIsolated asks the member to cancel an attempt whose 7 fields and isolation all match.
func (c *Client) CancelIsolated(ctx context.Context, member string, b domain.IsolatedBinding) (*domain.IsolatedCancelResult, error) {
	var res nexusv1.CancelIsolatedPlacementResponse
	req := &nexusv1.CancelIsolatedPlacementRequest{Binding: isoBindingToWire(b)}
	if err := c.isoCall(ctx, member, http.MethodPost, "/v1/cluster/placements/v2/isolated/cancel", req, &res); err != nil {
		return nil, err
	}
	name, err := isoOutcome(res.GetOutcome().String(), "CANCEL_ISOLATED_OUTCOME_")
	if err != nil {
		return nil, err
	}
	a, others, err := isoAttempts(res.GetAttempt(), res.GetOtherAttempts())
	if err != nil {
		return nil, err
	}
	return &domain.IsolatedCancelResult{Outcome: domain.CancelIsolatedOutcome(name), Attempt: a, OtherAttempts: others, Reason: res.GetReason()}, nil
}

// isoOutcome strips the enum prefix; UNSPECIFIED is not a conclusive answer.
func isoOutcome(name, prefix string) (string, error) {
	out, ok := strings.CutPrefix(name, prefix)
	if !ok || out == "" || out == "UNSPECIFIED" {
		return "", fmt.Errorf("%w: outcome %q", ErrIsolatedAnswer, name)
	}
	return out, nil
}

func isoBindingToWire(b domain.IsolatedBinding) *nexusv1.IsolatedPlacementBinding {
	return &nexusv1.IsolatedPlacementBinding{Head: b.Head, HeadJob: b.HeadJob, HeadGeneration: b.HeadGeneration,
		Member: b.Member, MemberJobId: b.MemberJobID, Attempt: b.Attempt, JobDigest: b.JobDigest,
		Isolation: &nexusv1.IsolationRequirement{Profile: nexusv1.IsolationProfile(b.Isolation.Profile),
			RequiredVmm: b.Isolation.RequiredVMM, InferenceEndpoint: b.Isolation.InferenceEndpoint}}
}

func isoBindingFromWire(b *nexusv1.IsolatedPlacementBinding) domain.IsolatedBinding {
	out := domain.IsolatedBinding{Head: b.GetHead(), HeadJob: b.GetHeadJob(), HeadGeneration: b.GetHeadGeneration(),
		Member: b.GetMember(), MemberJobID: b.GetMemberJobId(), Attempt: b.GetAttempt(), JobDigest: b.GetJobDigest()}
	if iso := b.GetIsolation(); iso != nil {
		out.Isolation = domain.IsolationReq{Profile: int32(iso.GetProfile()), RequiredVMM: iso.GetRequiredVmm(), InferenceEndpoint: iso.GetInferenceEndpoint()}
	}
	return out
}

func isoAttempts(a *nexusv1.StoredIsolatedAttempt, others []*nexusv1.StoredIsolatedAttempt) (*domain.StoredIsolatedAttempt, []domain.StoredIsolatedAttempt, error) {
	var out *domain.StoredIsolatedAttempt
	if a != nil {
		d, err := isoAttemptFromWire(a)
		if err != nil {
			return nil, nil, err
		}
		out = &d
	}
	list := make([]domain.StoredIsolatedAttempt, 0, len(others))
	for _, o := range others {
		d, err := isoAttemptFromWire(o)
		if err != nil {
			return nil, nil, err
		}
		list = append(list, d)
	}
	return out, list, nil
}

// isoAttemptFromWire converts one stored attempt; a missing binding or an UNSPECIFIED status is
// not conclusive.
func isoAttemptFromWire(a *nexusv1.StoredIsolatedAttempt) (domain.StoredIsolatedAttempt, error) {
	if a.GetBinding() == nil {
		return domain.StoredIsolatedAttempt{}, fmt.Errorf("%w: an attempt without a binding", ErrIsolatedAnswer)
	}
	if err := isowire.CheckAttempt(a); err != nil {
		return domain.StoredIsolatedAttempt{}, fmt.Errorf("%w: %w", ErrIsolatedAnswer, err)
	}
	out := domain.StoredIsolatedAttempt{Binding: isoBindingFromWire(a.GetBinding()), JobState: a.GetJobState(),
		ErrorCode: a.GetErrorCode(), FailedPreExecution: a.GetFailedPreExecution(), VerifiedHypervisor: a.GetVerifiedHypervisor()}
	switch a.GetStatus() {
	case nexusv1.IsolatedAttemptStatus_ISOLATED_ATTEMPT_STATUS_ADMITTED:
		out.Status = domain.IsolatedAdmitted
	case nexusv1.IsolatedAttemptStatus_ISOLATED_ATTEMPT_STATUS_FENCED_NEVER_ADMITTED:
		out.Status = domain.IsolatedFencedNeverAdmitted
	default:
		return domain.StoredIsolatedAttempt{}, fmt.Errorf("%w: attempt status %s", ErrIsolatedAnswer, a.GetStatus())
	}
	switch a.GetCleanupStatus() {
	case nexusv1.IsolationCleanupStatus_ISOLATION_CLEANUP_STATUS_PENDING:
		out.CleanupStatus = domain.CleanupPending
	case nexusv1.IsolationCleanupStatus_ISOLATION_CLEANUP_STATUS_VERIFIED:
		out.CleanupStatus = domain.CleanupVerified
	case nexusv1.IsolationCleanupStatus_ISOLATION_CLEANUP_STATUS_FAILED:
		out.CleanupStatus = domain.CleanupFailed
	default:
		out.CleanupStatus = domain.CleanupUnknown
	}
	if ev := a.GetIsolationEvidence(); len(ev) > 0 {
		raw := make([]json.RawMessage, 0, len(ev))
		for _, e := range ev {
			b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(e)
			if err != nil {
				return domain.StoredIsolatedAttempt{}, err
			}
			raw = append(raw, b)
		}
		b, err := json.Marshal(raw)
		if err != nil {
			return domain.StoredIsolatedAttempt{}, err
		}
		out.IsolationEvidence = string(b)
	}
	if rc := a.GetSinkReceipt(); rc != nil {
		b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(rc)
		if err != nil {
			return domain.StoredIsolatedAttempt{}, err
		}
		out.SinkReceipt = string(b)
	}
	return out, nil
}
