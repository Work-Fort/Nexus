package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func isoReq(be *buildEnv, head, headJob string, gen uint64, attempt uint32) (domain.IsolatedBinding, []byte) {
	id := domain.IsolatedMemberJobID(head, headJob, gen, attempt)
	raw := []byte(fmt.Sprintf(`{"id":%q,"isolation":{"profile":1}}`, id))
	return domain.IsolatedBinding{Head: head, HeadJob: headJob, HeadGeneration: gen, Member: be.cfg.MachineName,
		MemberJobID: id, Attempt: attempt, JobDigest: domain.JobDigest(raw), Isolation: domain.IsolationReq{Profile: 1}}, raw
}

// The legacy placement route refuses a job carrying "isolation" (422, never a legacy row).
func TestLegacyPlacementRefusesIsolation(t *testing.T) {
	t.Parallel()
	be := newBuildEnv(t, 24)
	be.member()
	doc := strings.Replace(be.buildDoc("i.p1", "main"), "{", `{"isolation":{"profile":1},`, 1)
	_, err := be.svc.AdmitPlacement(context.Background(), domain.AdmitRequest{Head: "head", HeadJob: "i", Job: json.RawMessage(doc)})
	if err == nil || !strings.Contains(err.Error(), "v2/isolated") {
		t.Fatalf("legacy admission with isolation: %v", err)
	}
}

// cluster.role auto fails closed; binding.head must be the authenticated peer; with no isolated
// runtime wired, an admission is refused REFUSED_CAPABILITY and durably fenced (a late retry of
// the same attempt is FENCED), and nothing reaches legacy jobs.
func TestIsolatedPlacementGates(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be := newBuildEnv(t, 24)
	be.cfg.MachineName = "member-a"
	be.cfg.Policy.Cluster = &domain.ClusterSettings{Role: "auto"}
	be.build()
	b, raw := isoReq(be, "head", "j", 1, 1)
	if _, err := be.svc.AdmitIsolatedPlacement(ctx, "head", b, raw, false, false); !errors.Is(err, domain.ErrIsolatedAutoHead) {
		t.Fatalf("auto head admit: %v", err)
	}
	if _, err := be.svc.ResolveOrFenceIsolated(ctx, "head", b); !errors.Is(err, domain.ErrIsolatedAutoHead) {
		t.Fatalf("auto head resolve: %v", err)
	}
	be.member()
	if _, err := be.svc.AdmitIsolatedPlacement(ctx, "other", b, raw, false, false); !errors.Is(err, domain.ErrIsolatedHeadMismatch) {
		t.Fatalf("peer mismatch: %v", err)
	}
	res, err := be.svc.AdmitIsolatedPlacement(ctx, "head", b, raw, false, false)
	if err != nil || res.Outcome != domain.AdmitRefusedCapability {
		t.Fatalf("no runtime: %+v %v", res, err)
	}
	res, err = be.svc.AdmitIsolatedPlacement(ctx, "head", b, raw, false, false)
	if err != nil || res.Outcome != domain.AdmitFenced {
		t.Fatalf("late retry after a capability refusal: %+v %v", res, err)
	}
	be.svc.SetIsolatedCapabilityProbe(func(context.Context, domain.IsolationReq) (bool, string) { return true, "" })
	b2, raw2 := isoReq(be, "head", "j", 1, 2)
	res, err = be.svc.AdmitIsolatedPlacement(ctx, "head", b2, raw2, false, false)
	if err != nil || res.Outcome != domain.AdmitAdmitted || len(res.OtherAttempts) != 1 {
		t.Fatalf("replacement attempt: %+v %v", res, err)
	}
	if _, err := be.store.GetJob(ctx, b2.MemberJobID); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("an isolated job is visible through the legacy job lookup: %v", err)
	}
	// Gate 2: the capability is gone before launch, so the job fails closed before execution.
	be.svc.SetIsolatedCapabilityProbe(nil)
	if err := be.svc.PreExecuteIsolated(ctx, b2.MemberJobID, b2.Isolation); !errors.Is(err, domain.ErrIsolationUnavailable) {
		t.Fatalf("gate 2: %v", err)
	}
	r, err := be.svc.ResolveOrFenceIsolated(ctx, "head", b2)
	if err != nil || r.Outcome != domain.ResolveAdmittedTerminal || !r.Attempt.FailedPreExecution || r.Attempt.ErrorCode != domain.CodeIsolationUnavailable {
		t.Fatalf("after gate 2: %+v %v", r, err)
	}
	if !domain.ReplacementAllowed(string(r.Outcome), r.Attempt, r.OtherAttempts, true, false) {
		t.Errorf("a verified pre-execution failure should allow a replacement")
	}
}
