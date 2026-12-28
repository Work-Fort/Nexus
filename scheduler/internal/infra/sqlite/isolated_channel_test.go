// SPDX-License-Identifier: Apache-2.0

package sqlite_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

func grantFor(id, gen string, attempt int) domain.ChannelGrant {
	return domain.ChannelGrant{SandboxGeneration: gen, MemberJobID: id, Attempt: attempt, Endpoint: "local",
		Route: "/v1/chat/completions", Models: []string{"m1"}, MaxTokens: 100, RequestBudget: 2, TokenBudget: 150,
		MaxConcurrency: 1}
}

// inferenceBinding is execBinding n admitted as KATA_INFERENCE on endpoint.
func inferenceBinding(n int, endpoint string) (domain.IsolatedBinding, []byte) {
	b, _ := execBinding(n)
	b.Isolation = domain.IsolationReq{Profile: domain.IsolationProfileKataInference, InferenceEndpoint: endpoint}
	raw := []byte(`{"id":"` + b.MemberJobID + `","isolation":{"profile":2,"inference_endpoint":"` + endpoint + `"}}`)
	b.JobDigest = domain.JobDigest(raw)
	return b, raw
}

func claimedInference(t *testing.T, s *sqlite.Store, n int, endpoint string) domain.IsolatedBinding {
	t.Helper()
	b, raw := inferenceBinding(n, endpoint)
	isoAdmit(t, s, b, raw, domain.AdmitAdmitted)
	sqlite.Claim(t, s, b.MemberJobID)
	return b
}

// channelEvidence is evidenceEntry observing the given profile, channel mode and endpoint.
func channelEvidence(t *testing.T, id, gen string, profile nexusv1.IsolationProfile,
	mode nexusv1.IsolationChannelMode, endpoint string) string {
	t.Helper()
	var e nexusv1.IsolationEvidence
	if err := protojson.Unmarshal([]byte(evidenceEntry(t, id, gen)), &e); err != nil {
		t.Fatal(err)
	}
	e.RequestedProfile, e.ChannelMode, e.EnforcedInferenceEndpoint = profile, mode, endpoint
	out, err := protojson.Marshal(&e)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func inferenceEntry(t *testing.T, id, gen string) string {
	t.Helper()
	return channelEvidence(t, id, gen, nexusv1.IsolationProfile_ISOLATION_PROFILE_KATA_INFERENCE,
		nexusv1.IsolationChannelMode_ISOLATION_CHANNEL_MODE_SINGLE_ENDPOINT, "local")
}

// forgeGrant inserts an active grant behind CreateChannelGrant's checks.
func forgeGrant(t *testing.T, path, id, gen, endpoint string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`INSERT OR REPLACE INTO isolated_channel_grants (sandbox_generation, member_job_id,
	  attempt, endpoint_name, allowed_route, allowed_models, max_tokens, request_budget, token_budget,
	  max_concurrency, state, created_at, updated_at)
	  VALUES (?, ?, 1, ?, '/v1/chat/completions', '["m1"]', 100, 2, 150, 1, 'active', '', '')`,
		gen, id, endpoint); err != nil {
		t.Fatal(err)
	}
}

func TestChannelGrantBoundToAdmittedJob(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	off := claimed(t, s, 1)
	mustOK(t, "begin offline", s.BeginIsolatedSandbox(ctx, off.MemberJobID, "off1"))
	if err := s.CreateChannelGrant(ctx, grantFor(off.MemberJobID, "off1", 1)); !errors.Is(err, domain.ErrChannelRefused) {
		t.Fatalf("grant for an offline job: %v", err)
	}
	inf := claimedInference(t, s, 2, "other")
	mustOK(t, "begin inference", s.BeginIsolatedSandbox(ctx, inf.MemberJobID, "inf1"))
	if err := s.CreateChannelGrant(ctx, grantFor(inf.MemberJobID, "inf1", 1)); !errors.Is(err, domain.ErrChannelRefused) {
		t.Fatalf("grant for endpoint local against binding other: %v", err)
	}
}

// The release fence and the channel check refuse any disagreement between the admitted binding,
// the grant and the observed evidence.
func TestReleaseRefusesChannelMismatch(t *testing.T) {
	const (
		offP   = nexusv1.IsolationProfile_ISOLATION_PROFILE_KATA_OFFLINE
		infP   = nexusv1.IsolationProfile_ISOLATION_PROFILE_KATA_INFERENCE
		none   = nexusv1.IsolationChannelMode_ISOLATION_CHANNEL_MODE_NONE
		single = nexusv1.IsolationChannelMode_ISOLATION_CHANNEL_MODE_SINGLE_ENDPOINT
	)
	for name, tc := range map[string]struct {
		offline          bool
		grant            string // forged or real grant endpoint; "" for none
		mode             nexusv1.IsolationChannelMode
		evidenceEndpoint string
	}{
		"inference without a grant":    {mode: single, evidenceEndpoint: "local"},
		"grant on another endpoint":    {grant: "other", mode: single, evidenceEndpoint: "local"},
		"evidence on another endpoint": {grant: "local", mode: single, evidenceEndpoint: "other"},
		"evidence without a channel":   {grant: "local", mode: none},
		"offline with a channel":       {offline: true, mode: single, evidenceEndpoint: "local"},
		"offline with an endpoint":     {offline: true, mode: none, evidenceEndpoint: "local"},
		"offline with an active grant": {offline: true, grant: "local", mode: none},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "s.db")
			s := openIsolated(t, path)
			var b domain.IsolatedBinding
			profile := infP
			if tc.offline {
				b, profile = claimed(t, s, 1), offP
			} else {
				b = claimedInference(t, s, 1, "local")
			}
			id := b.MemberJobID
			mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, id, "g1"))
			if tc.grant != "" {
				forgeGrant(t, path, id, "g1", tc.grant)
			}
			// AppendIsolatedEvidence may itself refuse the entry; either way no release.
			_ = s.AppendIsolatedEvidence(ctx, id, channelEvidence(t, id, "g1", profile, tc.mode, tc.evidenceEndpoint), sqlite.Hypervisor)
			if err := s.ReleaseIsolatedWorkload(ctx, id, "g1", allow); !errors.Is(err, domain.ErrIsolatedFenceRefused) {
				t.Fatalf("release: %v", err)
			}
			if tc.grant != "" {
				if _, err := s.CheckChannelGrant(ctx, id, "g1", 1, true); err == nil {
					t.Fatal("channel use allowed")
				}
			}
		})
	}
}

// checkGrant re-validates the stored evidence and binding even after the fence committed.
func TestCheckChannelGrantRefusesAfterReleaseDrift(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "s.db")
	s := openIsolated(t, path)
	b := claimedInference(t, s, 1, "local")
	id := b.MemberJobID
	mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, id, "g1"))
	mustOK(t, "grant", s.CreateChannelGrant(ctx, grantFor(id, "g1", 1)))
	mustOK(t, "evidence", s.AppendIsolatedEvidence(ctx, id, inferenceEntry(t, id, "g1"), sqlite.Hypervisor))
	mustOK(t, "release", s.ReleaseIsolatedWorkload(ctx, id, "g1", allow))
	forgeGrant(t, path, id, "g1", "other")
	if _, err := s.CheckChannelGrant(ctx, id, "g1", 1, true); !errors.Is(err, domain.ErrChannelRefused) {
		t.Fatalf("grant endpoint drift: %v", err)
	}
	if err := s.ConsumeChannelGrant(ctx, id, "g1", 1, 1); !errors.Is(err, domain.ErrChannelRefused) {
		t.Fatalf("consume after drift: %v", err)
	}
}

// The grant is checked at admission/start (released=false) and refuses every use until the
// release fence commits for that exact generation; budgets exhaust into a durable revocation.
func TestChannelGrantLifecycle(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b := claimedInference(t, s, 1, "local")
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
	mustOK(t, "evidence", s.AppendIsolatedEvidence(ctx, id, inferenceEntry(t, id, "g1"), sqlite.Hypervisor))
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
	b := claimedInference(t, s, 1, "local")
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
	b := claimedInference(t, s, 1, "local")
	id, at := b.MemberJobID, int(b.Attempt)
	mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, id, "g1"))
	if err := s.CreateChannelGrant(ctx, grantFor(id, "g1", at+1)); !errors.Is(err, domain.ErrChannelRefused) {
		t.Fatalf("grant for a stale/future attempt: %v", err)
	}
	mustOK(t, "grant", s.CreateChannelGrant(ctx, grantFor(id, "g1", at)))
	mustOK(t, "evidence", s.AppendIsolatedEvidence(ctx, id, inferenceEntry(t, id, "g1"), sqlite.Hypervisor))
	mustOK(t, "release", s.ReleaseIsolatedWorkload(ctx, id, "g1", allow))
	if _, err := s.CheckChannelGrant(ctx, id, "g1", at, true); err != nil {
		t.Fatalf("released use: %v", err)
	}
	mustOK(t, "final", s.CommitIsolatedFinalSuccess(ctx, id, "g1", "sink/"+id, outDigest))
	if _, err := s.CheckChannelGrant(ctx, id, "g1", at, true); !errors.Is(err, domain.ErrChannelGrantRevoked) {
		t.Fatalf("use after final success: %v", err)
	}

	// quarantine refuses admission/start checks
	other := claimedInference(t, s, 2, "local")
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
