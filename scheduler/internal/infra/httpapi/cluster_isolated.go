package httpapi

// Isolated placement v2 (typed workfort.nexus.v1 contracts, decoded with DiscardUnknown false):
//
//	POST /v1/cluster/placements/v2/isolated                   admit an attempt
//	POST /v1/cluster/placements/v2/isolated/resolve-or-fence  resolve it, or durably fence it
//	POST /v1/cluster/placements/v2/isolated/cancel            cancel it when all 7 fields match
//	GET  /v1/cluster/placements/v2/isolated/capabilities      this machine's verified capabilities
//
// binding.head must be the authenticated peer: the verified TLS client certificate's first DNS
// name (or common name). A request without one is refused 403 (fail closed).

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func registerClusterIsolated(mux *http.ServeMux, c *clusterAPI, g func(http.HandlerFunc) http.HandlerFunc) {
	mux.HandleFunc("POST /v1/cluster/placements/v2/isolated", g(c.isoAdmit))
	mux.HandleFunc("POST /v1/cluster/placements/v2/isolated/resolve-or-fence", g(c.isoResolve))
	mux.HandleFunc("POST /v1/cluster/placements/v2/isolated/cancel", g(c.isoCancel))
	mux.HandleFunc("GET /v1/cluster/placements/v2/isolated/capabilities", g(c.isoCapabilities))
}

var isoUnmarshal = protojson.UnmarshalOptions{DiscardUnknown: false}

// authenticatedPeer is the identity of a verified TLS client certificate, or "".
func authenticatedPeer(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return ""
	}
	leaf := r.TLS.VerifiedChains[0][0]
	if len(leaf.DNSNames) > 0 {
		return leaf.DNSNames[0]
	}
	return leaf.Subject.CommonName
}

// isoBinding is implemented by every v2 request (they all carry a binding).
type isoBinding interface {
	proto.Message
	GetBinding() *nexusv1.IsolatedPlacementBinding
}

func decodeIso(rw http.ResponseWriter, r *http.Request, m isoBinding) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err == nil {
		err = isoUnmarshal.Unmarshal(body, m)
	}
	if err == nil {
		err = checkKnownEnums(m.ProtoReflect())
	}
	if err == nil {
		err = requireBindingProfile(m.GetBinding())
	}
	if err != nil {
		problem(rw, http.StatusBadRequest, "the body is not an isolated placement request", err.Error())
		return false
	}
	return true
}

// requireBindingProfile: a binding must carry an isolation requirement with a defined, non-zero
// profile (UNSPECIFIED is never a valid isolation).
func requireBindingProfile(b *nexusv1.IsolatedPlacementBinding) error {
	if b == nil {
		return errors.New("binding: required")
	}
	if b.GetIsolation() == nil || b.GetIsolation().GetProfile() == nexusv1.IsolationProfile_ISOLATION_PROFILE_UNSPECIFIED {
		return errors.New("binding.isolation.profile: required (UNSPECIFIED is not an isolation profile)")
	}
	return nil
}

func bindingFromWire(b *nexusv1.IsolatedPlacementBinding) domain.IsolatedBinding {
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

func bindingToWire(b domain.IsolatedBinding) *nexusv1.IsolatedPlacementBinding {
	return &nexusv1.IsolatedPlacementBinding{Head: b.Head, HeadJob: b.HeadJob, HeadGeneration: b.HeadGeneration,
		Member: b.Member, MemberJobId: b.MemberJobID, Attempt: b.Attempt, JobDigest: b.JobDigest,
		Isolation: &nexusv1.IsolationRequirement{Profile: nexusv1.IsolationProfile(b.Isolation.Profile),
			RequiredVmm: b.Isolation.RequiredVMM, InferenceEndpoint: b.Isolation.InferenceEndpoint}}
}

func attemptToWire(a *domain.StoredIsolatedAttempt) *nexusv1.StoredIsolatedAttempt {
	if a == nil {
		return nil
	}
	out := &nexusv1.StoredIsolatedAttempt{Binding: bindingToWire(a.Binding), JobState: a.JobState,
		ErrorCode: a.ErrorCode, FailedPreExecution: a.FailedPreExecution}
	switch a.Status {
	case domain.IsolatedAdmitted:
		out.Status = nexusv1.IsolatedAttemptStatus_ISOLATED_ATTEMPT_STATUS_ADMITTED
	case domain.IsolatedFencedNeverAdmitted:
		out.Status = nexusv1.IsolatedAttemptStatus_ISOLATED_ATTEMPT_STATUS_FENCED_NEVER_ADMITTED
	}
	out.CleanupStatus = cleanupToWire(a.CleanupStatus)
	out.VerifiedHypervisor = a.VerifiedHypervisor
	if a.IsolationEvidence != "" {
		// stored as a JSON array of workfort.nexus.v1.IsolationEvidence objects
		var raw []json.RawMessage
		if json.Unmarshal([]byte(a.IsolationEvidence), &raw) == nil {
			for _, e := range raw {
				var ev nexusv1.IsolationEvidence
				if protojson.Unmarshal(e, &ev) == nil {
					out.IsolationEvidence = append(out.IsolationEvidence, &ev)
				}
			}
		}
	}
	if a.SinkReceipt != "" {
		var rc nexusv1.OutputSinkReceipt
		if protojson.Unmarshal([]byte(a.SinkReceipt), &rc) == nil {
			out.SinkReceipt = &rc
		}
	}
	return out
}

func cleanupToWire(s string) nexusv1.IsolationCleanupStatus {
	switch s {
	case domain.CleanupPending:
		return nexusv1.IsolationCleanupStatus_ISOLATION_CLEANUP_STATUS_PENDING
	case domain.CleanupVerified:
		return nexusv1.IsolationCleanupStatus_ISOLATION_CLEANUP_STATUS_VERIFIED
	case domain.CleanupFailed:
		return nexusv1.IsolationCleanupStatus_ISOLATION_CLEANUP_STATUS_FAILED
	}
	return nexusv1.IsolationCleanupStatus_ISOLATION_CLEANUP_STATUS_UNSPECIFIED
}

func othersToWire(in []domain.StoredIsolatedAttempt) []*nexusv1.StoredIsolatedAttempt {
	out := make([]*nexusv1.StoredIsolatedAttempt, 0, len(in))
	for i := range in {
		out = append(out, attemptToWire(&in[i]))
	}
	return out
}

func writeIso(rw http.ResponseWriter, m proto.Message) {
	b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(m)
	if err != nil {
		problem(rw, http.StatusInternalServerError, "encode", err.Error())
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(http.StatusOK)
	_, _ = rw.Write(b)
}

func isoError(rw http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrIsolatedHeadMismatch):
		problem(rw, http.StatusForbidden, "forbidden", err.Error())
	case errors.Is(err, domain.ErrIsolatedAutoHead):
		problem(rw, http.StatusConflict, "isolated placement refused", err.Error())
	case errors.Is(err, domain.ErrIsolatedAmbiguous):
		problem(rw, http.StatusConflict, "ambiguous job id", err.Error())
	default:
		clusterError(rw, err)
	}
}

func (c *clusterAPI) isoAdmit(rw http.ResponseWriter, r *http.Request) {
	var req nexusv1.AdmitIsolatedPlacementRequest
	if !decodeIso(rw, r, &req) {
		return
	}
	res, err := c.svc.AdmitIsolatedPlacement(r.Context(), authenticatedPeer(r), bindingFromWire(req.GetBinding()),
		req.GetRawJob(), req.GetAged(), false) // replay_safe is head intent only (not on the wire)
	if err != nil {
		isoError(rw, err)
		return
	}
	v := nexusv1.AdmitIsolatedOutcome_value["ADMIT_ISOLATED_OUTCOME_"+string(res.Outcome)]
	writeIso(rw, &nexusv1.AdmitIsolatedPlacementResponse{Outcome: nexusv1.AdmitIsolatedOutcome(v),
		Attempt: attemptToWire(res.Attempt), OtherAttempts: othersToWire(res.OtherAttempts), Reason: res.Reason})
}

func (c *clusterAPI) isoResolve(rw http.ResponseWriter, r *http.Request) {
	var req nexusv1.ResolveOrFenceIsolatedAttemptRequest
	if !decodeIso(rw, r, &req) {
		return
	}
	res, err := c.svc.ResolveOrFenceIsolated(r.Context(), authenticatedPeer(r), bindingFromWire(req.GetBinding()))
	if err != nil {
		isoError(rw, err)
		return
	}
	v := nexusv1.ResolveIsolatedOutcome_value["RESOLVE_ISOLATED_OUTCOME_"+string(res.Outcome)]
	writeIso(rw, &nexusv1.ResolveOrFenceIsolatedAttemptResponse{Outcome: nexusv1.ResolveIsolatedOutcome(v),
		Attempt: attemptToWire(res.Attempt), OtherAttempts: othersToWire(res.OtherAttempts), Reason: res.Reason})
}

func (c *clusterAPI) isoCancel(rw http.ResponseWriter, r *http.Request) {
	var req nexusv1.CancelIsolatedPlacementRequest
	if !decodeIso(rw, r, &req) {
		return
	}
	res, err := c.svc.CancelIsolated(r.Context(), authenticatedPeer(r), bindingFromWire(req.GetBinding()))
	if err != nil {
		isoError(rw, err)
		return
	}
	v := nexusv1.CancelIsolatedOutcome_value["CANCEL_ISOLATED_OUTCOME_"+string(res.Outcome)]
	writeIso(rw, &nexusv1.CancelIsolatedPlacementResponse{Outcome: nexusv1.CancelIsolatedOutcome(v),
		Attempt: attemptToWire(res.Attempt), OtherAttempts: othersToWire(res.OtherAttempts), Reason: res.Reason})
}

func (c *clusterAPI) isoCapabilities(rw http.ResponseWriter, r *http.Request) {
	machine, caps, err := c.svc.IsolatedCapabilities(r.Context(), authenticatedPeer(r))
	if err != nil {
		isoError(rw, err)
		return
	}
	out := &nexusv1.ListIsolatedCapabilitiesResponse{Machine: machine, Capabilities: []*nexusv1.IsolatedCapability{}}
	for _, cp := range caps {
		out.Capabilities = append(out.Capabilities, &nexusv1.IsolatedCapability{
			Profile: nexusv1.IsolationProfile(cp.Profile), CapabilityToken: cp.Token, Hypervisor: cp.VMM,
			VsockNetnsVerified: cp.VsockNetnsVerified, InferenceEndpoints: cp.InferenceEndpoints})
	}
	writeIso(rw, out)
}
