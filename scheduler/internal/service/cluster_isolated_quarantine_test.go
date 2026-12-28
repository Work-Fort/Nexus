package service_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// A quarantined node (failed isolated teardown or failed orphan cleanup) refuses isolated
// admission (Gate 1), start (Gate 2) and advertises no isolated capability.
func TestIsolatedQuarantineBlocksGates(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be := newBuildEnv(t, 24)
	be.cfg.MachineName = "member-a"
	be.member()
	be.svc.SetIsolatedCapabilityProbe(func(context.Context, domain.IsolationReq) (bool, string) { return true, "" })
	be.svc.SetIsolatedCapabilityAdvertiser(func(context.Context) []domain.IsolatedCapability {
		return []domain.IsolatedCapability{{Profile: domain.IsolationProfileKataOffline, Token: "isolation.v1.kata_offline",
			VMM: "qemu", VsockNetnsVerified: true}}
	})
	if _, caps, err := be.svc.IsolatedCapabilities(ctx, "head"); err != nil || len(caps) != 1 {
		t.Fatalf("advertised before quarantine: %v %v", caps, err)
	}
	b, raw := isoReq(be, "head", "q", 1, 1)
	res, err := be.svc.AdmitIsolatedPlacement(ctx, "head", b, raw, false, false)
	if err != nil || res.Outcome != domain.AdmitAdmitted {
		t.Fatalf("admit: %+v %v", res, err)
	}

	be.svc.QuarantineIsolated("orphan cleanup failed")
	if err := be.svc.PreExecuteIsolated(ctx, b.MemberJobID); !errors.Is(err, domain.ErrIsolationUnavailable) {
		t.Fatalf("gate 2 while quarantined: %v", err)
	}
	b2, raw2 := isoReq(be, "head", "q2", 1, 1)
	res, err = be.svc.AdmitIsolatedPlacement(ctx, "head", b2, raw2, false, false)
	if err != nil || res.Outcome != domain.AdmitRefusedCapability {
		t.Fatalf("gate 1 while quarantined: %+v %v", res, err)
	}
	if _, caps, err := be.svc.IsolatedCapabilities(ctx, "head"); err != nil || len(caps) != 0 {
		t.Fatalf("advertised while quarantined: %v %v", caps, err)
	}
}
