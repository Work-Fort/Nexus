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
	"errors"
	"fmt"
	"io"
	"net/http"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/isowire"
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
	body, err := io.ReadAll(io.LimitReader(r.Body, maxIsoBody+1))
	if len(body) > maxIsoBody {
		problem(rw, http.StatusRequestEntityTooLarge, "the body is too large", fmt.Sprintf("an isolated placement request is at most %d bytes", maxIsoBody))
		return false
	}
	if err == nil {
		err = checkUniqueKeys(body)
	}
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
	return isowire.BindingToWire(b)
}

// attemptToWire fails closed on a corrupt or invalid stored record; nothing is dropped.
func attemptToWire(a *domain.StoredIsolatedAttempt) (*nexusv1.StoredIsolatedAttempt, error) {
	if a == nil {
		return nil, nil
	}
	return isowire.AttemptToWire(a)
}

// attemptsToWire converts an answer's attempt and other attempts; on a corrupt stored record it
// answers 500 and reports false.
func attemptsToWire(rw http.ResponseWriter, a *domain.StoredIsolatedAttempt, others []domain.StoredIsolatedAttempt) (*nexusv1.StoredIsolatedAttempt, []*nexusv1.StoredIsolatedAttempt, bool) {
	out, err := attemptToWire(a)
	list := make([]*nexusv1.StoredIsolatedAttempt, 0, len(others))
	for i := 0; err == nil && i < len(others); i++ {
		var o *nexusv1.StoredIsolatedAttempt
		if o, err = attemptToWire(&others[i]); err == nil {
			list = append(list, o)
		}
	}
	if err != nil {
		problem(rw, http.StatusInternalServerError, "corrupt isolated attempt record", err.Error())
		return nil, nil, false
	}
	return out, list, true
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
	if err := checkIsolatedRawJob(req.GetRawJob()); err != nil {
		problem(rw, http.StatusBadRequest, "raw_job is not an isolated job", "raw_job: "+err.Error())
		return
	}
	res, err := c.svc.AdmitIsolatedPlacement(r.Context(), authenticatedPeer(r), bindingFromWire(req.GetBinding()),
		req.GetRawJob(), req.GetAged(), false) // replay_safe is head intent only (not on the wire)
	if err != nil {
		isoError(rw, err)
		return
	}
	v := nexusv1.AdmitIsolatedOutcome_value["ADMIT_ISOLATED_OUTCOME_"+string(res.Outcome)]
	a, others, ok := attemptsToWire(rw, res.Attempt, res.OtherAttempts)
	if !ok {
		return
	}
	writeIso(rw, &nexusv1.AdmitIsolatedPlacementResponse{Outcome: nexusv1.AdmitIsolatedOutcome(v),
		Attempt: a, OtherAttempts: others, Reason: res.Reason})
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
	a, others, ok := attemptsToWire(rw, res.Attempt, res.OtherAttempts)
	if !ok {
		return
	}
	writeIso(rw, &nexusv1.ResolveOrFenceIsolatedAttemptResponse{Outcome: nexusv1.ResolveIsolatedOutcome(v),
		Attempt: a, OtherAttempts: others, Reason: res.Reason})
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
	a, others, ok := attemptsToWire(rw, res.Attempt, res.OtherAttempts)
	if !ok {
		return
	}
	writeIso(rw, &nexusv1.CancelIsolatedPlacementResponse{Outcome: nexusv1.CancelIsolatedOutcome(v),
		Attempt: a, OtherAttempts: others, Reason: res.Reason})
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
