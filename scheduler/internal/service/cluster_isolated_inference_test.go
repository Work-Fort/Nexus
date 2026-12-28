package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func inferenceCeilings() map[string]domain.InferenceCeiling {
	return map[string]domain.InferenceCeiling{"main": {
		Name: "main", Origin: "https://models.example.org", CAFile: "/ca.pem", AuthEnv: "MODELS_TOKEN",
		Routes: []string{"/v1/chat/completions"}, Models: []string{"small"},
		MaxTokens: 100, MaxRequests: 10, MaxTokenBudget: 1000, MaxConcurrency: 1, MaxRequestBytes: 1 << 16,
		IdleTimeout: time.Second, TotalTimeout: time.Minute,
	}}
}

// isoReqWith is isoReq with any isolation requirement, carried in the raw job too.
func isoReqWith(be *buildEnv, head, headJob string, gen uint64, attempt uint32, iso domain.IsolationReq) (domain.IsolatedBinding, []byte) {
	b, _ := isoReq(be, head, headJob, gen, attempt)
	req, _ := json.Marshal(iso)
	raw := []byte(fmt.Sprintf(`{"id":%q,"isolation":%s}`, b.MemberJobID, req))
	b.Isolation, b.JobDigest = iso, domain.JobDigest(raw)
	return b, raw
}

func inferenceEnv(t *testing.T) *buildEnv {
	t.Helper()
	be := newBuildEnv(t, 24)
	be.cfg.MachineName = "member-a"
	be.member()
	be.svc.SetIsolatedCapabilityProbe(func(context.Context, domain.IsolationReq) (bool, string) { return true, "" })
	return be
}

func inferenceReq(be *buildEnv, headJob, endpoint string) (domain.IsolatedBinding, []byte) {
	return isoReqWith(be, "head", headJob, 1, 1,
		domain.IsolationReq{Profile: domain.IsolationProfileKataInference, InferenceEndpoint: endpoint})
}

func TestIsolatedInferenceAdmissionGate(t *testing.T) {
	ctx := context.Background()
	be := inferenceEnv(t)
	admit := func(headJob, endpoint string) domain.AdmitIsolatedOutcome {
		t.Helper()
		b, raw := inferenceReq(be, headJob, endpoint)
		res, err := be.svc.AdmitIsolatedPlacement(ctx, "head", b, raw, false, false)
		if err != nil {
			t.Fatalf("admit %s: %v", headJob, err)
		}
		return res.Outcome
	}
	if got := admit("none", "main"); got != domain.AdmitRefusedCapability {
		t.Fatalf("no ceilings: %s", got)
	}
	be.svc.SetInferenceCeilings(inferenceCeilings())
	if got := admit("unknown", "other"); got != domain.AdmitRefusedCapability {
		t.Fatalf("unlisted endpoint: %s", got)
	}
	if got := admit("listed", "main"); got != domain.AdmitAdmitted {
		t.Fatalf("listed endpoint: %s", got)
	}
	b, raw := isoReqWith(be, "head", "offline", 1, 1,
		domain.IsolationReq{Profile: domain.IsolationProfileKataOffline, InferenceEndpoint: "main"})
	var ve *domain.ValidationError
	if _, err := be.svc.AdmitIsolatedPlacement(ctx, "head", b, raw, false, false); !errors.As(err, &ve) {
		t.Fatalf("offline with an endpoint: %v", err)
	}
}

func TestIsolatedInferenceStartGate(t *testing.T) {
	ctx := context.Background()
	be := inferenceEnv(t)
	be.svc.SetInferenceCeilings(inferenceCeilings())
	var ids []string
	for _, headJob := range []string{"kept", "dropped"} {
		b, raw := inferenceReq(be, headJob, "main")
		res, err := be.svc.AdmitIsolatedPlacement(ctx, "head", b, raw, false, false)
		if err != nil || res.Outcome != domain.AdmitAdmitted {
			t.Fatalf("admit %s: %+v %v", headJob, res, err)
		}
		ids = append(ids, b.MemberJobID)
	}
	if err := be.svc.PreExecuteIsolated(ctx, ids[0]); err != nil {
		t.Fatalf("start with the endpoint listed: %v", err)
	}
	be.svc.SetInferenceCeilings(nil)
	if err := be.svc.PreExecuteIsolated(ctx, ids[1]); !errors.Is(err, domain.ErrIsolationUnavailable) {
		t.Fatalf("start with the endpoint gone: %v", err)
	}
}
