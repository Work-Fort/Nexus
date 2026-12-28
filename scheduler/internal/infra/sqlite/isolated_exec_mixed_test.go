package sqlite_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

// BeginIsolatedSandbox never adopts evidence a legacy writer put on the claimed row.
func TestBeginRefusesLegacyEvidence(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b := claimed(t, s, 1)
	if err := s.RecordIsolatedEvidence(ctx, b.MemberJobID, sqlite.EvidenceJSON(t, b.MemberJobID, sqlite.Passed), "", sqlite.Hypervisor); err != nil {
		t.Fatalf("legacy evidence: %v", err)
	}
	if err := s.BeginIsolatedSandbox(ctx, b.MemberJobID, "sbx-1"); err == nil {
		t.Fatal("begin adopted legacy evidence")
	}
}

// BeginIsolatedSandbox and CommitIsolatedFinalSuccess refuse a receipt already on the row.
func TestBeginAndCommitRefusePresetReceipt(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b := claimed(t, s, 2)
	if _, err := s.DB().ExecContext(ctx, `UPDATE isolated_jobs SET sink_receipt_json = ? WHERE id = ?`,
		sqlite.ReceiptJSON(t), b.MemberJobID); err != nil {
		t.Fatal(err)
	}
	if err := s.BeginIsolatedSandbox(ctx, b.MemberJobID, "sbx-1"); err == nil {
		t.Fatal("begin adopted a preset receipt")
	}
	c := claimed(t, s, 3)
	id := c.MemberJobID
	mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, id, "sbx-3"))
	mustOK(t, "evidence", s.AppendIsolatedEvidence(ctx, id, evidenceEntry(t, id, "sbx-3"), sqlite.Hypervisor))
	mustOK(t, "release", s.ReleaseIsolatedWorkload(ctx, id, "sbx-3", allow))
	if _, err := s.DB().ExecContext(ctx, `UPDATE isolated_jobs SET sink_receipt_json = ? WHERE id = ?`,
		sqlite.ReceiptJSON(t), id); err != nil {
		t.Fatal(err)
	}
	if err := s.CommitIsolatedFinalSuccess(ctx, id, "sbx-3", "sink/"+id, outDigest); err == nil {
		t.Fatal("final success committed over a preset receipt")
	}
}

// FinishIsolated(done) refuses a committed row whose stored receipt names other bytes.
func TestFinishDoneRefusesMismatchedReceipt(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b := claimed(t, s, 4)
	id := b.MemberJobID
	mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, id, "sbx-4"))
	mustOK(t, "evidence", s.AppendIsolatedEvidence(ctx, id, evidenceEntry(t, id, "sbx-4"), sqlite.Hypervisor))
	mustOK(t, "release", s.ReleaseIsolatedWorkload(ctx, id, "sbx-4", allow))
	mustOK(t, "final", s.CommitIsolatedFinalSuccess(ctx, id, "sbx-4", "sink/"+id, outDigest))
	other := strings.Repeat("c", 64)
	bad := `{"type":"blob-store","ref":"upload-1","digest":"` + other + `"}`
	if _, err := s.DB().ExecContext(ctx, `UPDATE isolated_jobs SET sink_receipt_json = ? WHERE id = ?`, bad, id); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishIsolated(ctx, id, domain.JobDone.String(), "", false, domain.CleanupVerified); err == nil {
		t.Fatal("done finished with a receipt for different bytes")
	}
}
