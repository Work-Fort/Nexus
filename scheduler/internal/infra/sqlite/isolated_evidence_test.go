package sqlite_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

func TestIsolatedEvidenceRejected(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, filepath.Join(t.TempDir(), "s.db"))
	b, raw := isoBinding(1)
	isoAdmit(t, s, b, raw, domain.AdmitAdmitted)
	id := b.MemberJobID
	sqlite.Claim(t, s, id)
	for name, c := range map[string][2]string{
		"arbitrary receipt":  {sqlite.EvidenceJSON(t, id, sqlite.Passed), `{"r":1}`},
		"empty receipt":      {sqlite.EvidenceJSON(t, id, sqlite.Passed), `{}`},
		"arbitrary evidence": {`[{"r":1}]`, ""},
		"wrong job id":       {sqlite.EvidenceJSON(t, "other", sqlite.Passed), ""},
	} {
		if err := s.RecordIsolatedEvidence(ctx, id, c[0], c[1], ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a completion with no evidence, or with failed evidence, is refused
	if err := s.FinishIsolated(ctx, id, "done", "", false, domain.CleanupVerified); err == nil {
		t.Error("completion without evidence accepted")
	}
	failed := nexusv1.IsolationVerificationResult_ISOLATION_VERIFICATION_RESULT_UNSPECIFIED
	if err := s.RecordIsolatedEvidence(ctx, id, sqlite.EvidenceJSON(t, id, failed), "", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishIsolated(ctx, id, "done", "", false, domain.CleanupVerified); err == nil {
		t.Error("completion with unverified evidence accepted")
	}
	// existing evidence is never rewritten through the legacy path (append-only)
	if err := s.RecordIsolatedEvidence(ctx, id, sqlite.EvidenceJSON(t, id, sqlite.Passed), "", ""); !errors.Is(err, domain.ErrIsolatedEvidenceRewrite) {
		t.Errorf("evidence rewrite accepted: %v", err)
	}
	// a pre-execution failure is refused once the job was claimed
	if err := s.FinishIsolated(ctx, id, "failed", "x", true, domain.CleanupVerified); err == nil {
		t.Error("pre-execution failure of a claimed job accepted")
	}
}

// Stale Gate 2 or finish calls never overwrite a terminal job or its receipt.
func TestIsolatedTerminalNotOverwritten(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, filepath.Join(t.TempDir(), "s.db"))
	b, raw := isoBinding(1)
	isoAdmit(t, s, b, raw, domain.AdmitAdmitted)
	id, ev, rc := b.MemberJobID, sqlite.EvidenceJSON(t, b.MemberJobID, sqlite.Passed), sqlite.ReceiptJSON(t)
	sqlite.Claim(t, s, id)
	if err := s.RecordIsolatedEvidence(ctx, id, ev, rc, "qemu"); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishIsolated(ctx, id, "done", "", false, domain.CleanupVerified); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"gate 2 refusal": s.PreExecuteIsolated(ctx, id, func(domain.IsolationReq) bool { return false }),
		"gate 2 pass":    s.PreExecuteIsolated(ctx, id, func(domain.IsolationReq) bool { return true }),
		"finish":         s.FinishIsolated(ctx, id, "failed", "x", false, domain.CleanupFailed),
		"evidence":       s.RecordIsolatedEvidence(ctx, id, ev, "", ""),
	} {
		if !errors.Is(err, domain.ErrAlreadyFinished) {
			t.Errorf("%s: %v", name, err)
		}
	}
	a := isoResolve(t, s, b, domain.ResolveAdmittedCompleted).Attempt
	if a.JobState != "done" || a.ErrorCode != "" || a.FailedPreExecution || a.SinkReceipt != rc || a.CleanupStatus != domain.CleanupVerified {
		t.Fatalf("terminal record changed: %+v", a)
	}
}
