// SPDX-License-Identifier: Apache-2.0

package sqlite_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

func grantFor(id, gen string, attempt int) domain.ChannelGrant {
	return domain.ChannelGrant{SandboxGeneration: gen, MemberJobID: id, Attempt: attempt, Endpoint: "local",
		Route: "/v1/chat/completions", Models: []string{"m1"}, MaxTokens: 100, RequestBudget: 2, TokenBudget: 150,
		MaxConcurrency: 1}
}

// The grant is checked at admission/start (released=false) and refuses every use until the
// release fence commits for that exact generation; budgets exhaust into a durable revocation.
func TestChannelGrantLifecycle(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b := claimed(t, s, 1)
	id, at := b.MemberJobID, int(b.Attempt)
	if err := s.CreateChannelGrant(ctx, grantFor(id, "g1", at)); !errors.Is(err, domain.ErrChannelRefused) {
		t.Fatalf("grant before sandbox: %v", err)
	}
	mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, id, "g1"))
	if err := s.CreateChannelGrant(ctx, grantFor(id, "g0", at)); !errors.Is(err, domain.ErrChannelRefused) {
		t.Fatalf("grant for a stale generation: %v", err)
	}
	mustOK(t, "grant", s.CreateChannelGrant(ctx, grantFor(id, "g1", at)))
	if err := s.CreateChannelGrant(ctx, grantFor(id, "g1", at)); !errors.Is(err, domain.ErrChannelRefused) {
		t.Fatalf("duplicate grant: %v", err)
	}
	if _, err := s.CheckChannelGrant(ctx, id, "g1", at, false); err != nil {
		t.Fatalf("gate check: %v", err)
	}
	if _, err := s.CheckChannelGrant(ctx, id, "g1", at+1, false); !errors.Is(err, domain.ErrChannelGrantNotFound) {
		t.Fatalf("other attempt: %v", err)
	}
	// pre-release use is denied
	if _, err := s.CheckChannelGrant(ctx, id, "g1", at, true); !errors.Is(err, domain.ErrChannelNotReleased) {
		t.Fatalf("pre-release use: %v", err)
	}
	if err := s.ConsumeChannelGrant(ctx, id, "g1", at, 10); !errors.Is(err, domain.ErrChannelNotReleased) {
		t.Fatalf("pre-release consume: %v", err)
	}
	mustOK(t, "evidence", s.AppendIsolatedEvidence(ctx, id, evidenceEntry(t, id, "g1"), sqlite.Hypervisor))
	mustOK(t, "release", s.ReleaseIsolatedWorkload(ctx, id, "g1", allow))
	g, err := s.CheckChannelGrant(ctx, id, "g1", at, true)
	if err != nil || g.Route != "/v1/chat/completions" || len(g.Models) != 1 {
		t.Fatalf("released use: %+v %v", g, err)
	}
	if err := s.ConsumeChannelGrant(ctx, id, "g1", at, 101); !errors.Is(err, domain.ErrChannelRefused) {
		t.Fatalf("over per-request cap: %v", err)
	}
	mustOK(t, "consume", s.ConsumeChannelGrant(ctx, id, "g1", at, 100))
	if err := s.ConsumeChannelGrant(ctx, id, "g1", at, 60); !errors.Is(err, domain.ErrChannelBudgetExhausted) {
		t.Fatalf("token budget: %v", err)
	}
	if _, err := s.CheckChannelGrant(ctx, id, "g1", at, true); !errors.Is(err, domain.ErrChannelGrantRevoked) {
		t.Fatalf("exhausted grant still usable: %v", err)
	}
}

func TestChannelGrantRevokedByCancelAndRevoke(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b := claimed(t, s, 1)
	id, at := b.MemberJobID, int(b.Attempt)
	mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, id, "g1"))
	mustOK(t, "grant", s.CreateChannelGrant(ctx, grantFor(id, "g1", at)))
	mustOK(t, "revoke", s.RevokeChannelGrant(ctx, id, "g1", at, "cancel"))
	mustOK(t, "revoke again", s.RevokeChannelGrant(ctx, id, "g1", at, "exit"))
	g, err := s.CheckChannelGrant(ctx, id, "g1", at, false)
	if !errors.Is(err, domain.ErrChannelGrantRevoked) || g.Reason != "cancel" {
		t.Fatalf("revoked grant: %+v %v", g, err)
	}
	if err := s.RevokeChannelGrant(ctx, id, "gX", at, "x"); !errors.Is(err, domain.ErrChannelGrantNotFound) {
		t.Fatalf("unknown grant: %v", err)
	}
}

// A grant must name the member's current attempt, refuses use after final success and while
// isolated work is quarantined (admission/start), and never survives a daemon restart.
func TestChannelGrantAttemptFinalQuarantineAndRestart(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b := claimed(t, s, 1)
	id, at := b.MemberJobID, int(b.Attempt)
	mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, id, "g1"))
	if err := s.CreateChannelGrant(ctx, grantFor(id, "g1", at+1)); !errors.Is(err, domain.ErrChannelRefused) {
		t.Fatalf("grant for a stale/future attempt: %v", err)
	}
	mustOK(t, "grant", s.CreateChannelGrant(ctx, grantFor(id, "g1", at)))
	mustOK(t, "evidence", s.AppendIsolatedEvidence(ctx, id, evidenceEntry(t, id, "g1"), sqlite.Hypervisor))
	mustOK(t, "release", s.ReleaseIsolatedWorkload(ctx, id, "g1", allow))
	if _, err := s.CheckChannelGrant(ctx, id, "g1", at, true); err != nil {
		t.Fatalf("released use: %v", err)
	}
	mustOK(t, "final", s.CommitIsolatedFinalSuccess(ctx, id, "g1", "sink/"+id, outDigest))
	if _, err := s.CheckChannelGrant(ctx, id, "g1", at, true); !errors.Is(err, domain.ErrChannelGrantRevoked) {
		t.Fatalf("use after final success: %v", err)
	}

	// quarantine refuses admission/start checks
	other := claimed(t, s, 2)
	oid, oat := other.MemberJobID, int(other.Attempt)
	mustOK(t, "begin other", s.BeginIsolatedSandbox(ctx, oid, "o1"))
	mustOK(t, "grant other", s.CreateChannelGrant(ctx, grantFor(oid, "o1", oat)))
	bad := claimed(t, s, 3)
	mustOK(t, "finish bad", s.FinishIsolated(ctx, bad.MemberJobID, domain.JobFailed.String(), "x", false, domain.CleanupFailed))
	if _, err := s.CheckChannelGrant(ctx, oid, "o1", oat, false); !errors.Is(err, domain.ErrChannelGrantRevoked) {
		t.Fatalf("start check while quarantined: %v", err)
	}

	n, err := s.RevokeActiveChannelGrants(ctx, "restart")
	if err != nil || n != 2 { // both still-active rows (the finalized one and the quarantined one)
		t.Fatalf("restart revoke: %d %v", n, err)
	}
	g, err := s.CheckChannelGrant(ctx, oid, "o1", oat, false)
	if !errors.Is(err, domain.ErrChannelGrantRevoked) || g.State != domain.ChannelGrantRevoked || g.Reason != "restart" {
		t.Fatalf("stale grant survived restart: %+v %v", g, err)
	}
}
