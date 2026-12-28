package sqlite_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

const outDigest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func allow() bool { return true }

// claimed admits and claims (Gate 2) an isolated job, returning its binding.
func claimed(t *testing.T, s *sqlite.Store, n int) domain.IsolatedBinding {
	t.Helper()
	b, raw := execBinding(n)
	isoAdmit(t, s, b, raw, domain.AdmitAdmitted)
	sqlite.Claim(t, s, b.MemberJobID)
	return b
}

// execBinding is attempt 1 of its own head job n, so several can be live at once.
func execBinding(n int) (domain.IsolatedBinding, []byte) {
	b := domain.IsolatedBinding{Head: "head-a", HeadJob: "exec" + string(rune('a'+n)), HeadGeneration: 1, Member: "member-b",
		Attempt: 1, Isolation: domain.IsolationReq{Profile: 1}}
	b.MemberJobID = domain.IsolatedMemberJobID(b.Head, b.HeadJob, b.HeadGeneration, b.Attempt)
	raw := []byte(`{"id":"` + b.MemberJobID + `","isolation":{"profile":1}}`)
	b.JobDigest = domain.JobDigest(raw)
	return b, raw
}

// evidenceEntry is one PASSED evidence object for id, observed in sandbox generation gen.
func evidenceEntry(t *testing.T, id, gen string) string {
	t.Helper()
	e := strings.Replace(sqlite.EvidenceJSON(t, id, sqlite.Passed), `"sbx-1"`, `"`+gen+`"`, 1)
	return strings.TrimSuffix(strings.TrimPrefix(e, "["), "]")
}

func mustOK(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

// Happy path: generation, evidence for two steps (append-only, kept when the receipt is
// recorded), release fence, final success intent, receipt, done with verified cleanup.
func TestIsolatedExecHappyPath(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b := claimed(t, s, 1)
	id := b.MemberJobID
	for i, gen := range []string{"sbx-1", "sbx-2"} {
		mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, id, gen))
		mustOK(t, "evidence", s.AppendIsolatedEvidence(ctx, id, evidenceEntry(t, id, gen), sqlite.Hypervisor))
		mustOK(t, "release", s.ReleaseIsolatedWorkload(ctx, id, gen, allow))
		if n := isoCount(t, s, `SELECT json_array_length(isolation_evidence_json) FROM isolated_jobs WHERE id = ?`, id); n != i+1 {
			t.Fatalf("evidence entries after step %d: %d", i+1, n)
		}
	}
	mustOK(t, "final", s.CommitIsolatedFinalSuccess(ctx, id, "sbx-2", "sink/"+id, outDigest))
	mustOK(t, "receipt", s.RecordIsolatedSinkReceipt(ctx, id, sqlite.ReceiptJSON(t)))
	if n := isoCount(t, s, `SELECT json_array_length(isolation_evidence_json) FROM isolated_jobs WHERE id = ?`, id); n != 2 {
		t.Fatalf("evidence dropped by the receipt: %d entries", n)
	}
	mustOK(t, "finish", s.FinishIsolated(ctx, id, domain.JobDone.String(), "", false, domain.CleanupVerified))
	if q, err := s.IsolatedQuarantined(ctx); err != nil || q {
		t.Fatalf("quarantined after a clean run: %v %v", q, err)
	}
}

func TestIsolatedExecGenerationRules(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b := claimed(t, s, 1)
	for _, bad := range []string{"", "Upper", "-lead", "a/b", strings.Repeat("a", 64)} {
		if err := s.BeginIsolatedSandbox(ctx, b.MemberJobID, bad); !errors.Is(err, domain.ErrIsolatedInvalidTransition) {
			t.Fatalf("generation %q: %v", bad, err)
		}
	}
	mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, b.MemberJobID, "g1"))
	if err := s.BeginIsolatedSandbox(ctx, b.MemberJobID, "g1"); !errors.Is(err, domain.ErrIsolatedInvalidTransition) {
		t.Fatalf("reused generation: %v", err)
	}
	// A pending (unclaimed) job never gets a sandbox.
	b2, raw := execBinding(2)
	isoAdmit(t, s, b2, raw, domain.AdmitAdmitted)
	if err := s.BeginIsolatedSandbox(ctx, b2.MemberJobID, "g1"); !errors.Is(err, domain.ErrIsolatedInvalidTransition) {
		t.Fatalf("pending job: %v", err)
	}
}

// The fence refuses a stale generation, a double release, a refusing policy, a cancel, missing
// PASSED evidence for the generation, and evidence observed in another generation.
func TestIsolatedExecReleaseFence(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b := claimed(t, s, 1)
	id := b.MemberJobID
	mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, id, "g1"))
	if err := s.ReleaseIsolatedWorkload(ctx, id, "g0", allow); !errors.Is(err, domain.ErrIsolatedFenceRefused) {
		t.Fatalf("stale generation: %v", err)
	}
	if err := s.ReleaseIsolatedWorkload(ctx, id, "g1", func() bool { return false }); !errors.Is(err, domain.ErrIsolatedFenceRefused) {
		t.Fatalf("policy: %v", err)
	}
	if err := s.ReleaseIsolatedWorkload(ctx, id, "g1", nil); !errors.Is(err, domain.ErrIsolatedFenceRefused) {
		t.Fatalf("nil policy: %v", err)
	}
	if err := s.ReleaseIsolatedWorkload(ctx, id, "g1", allow); !errors.Is(err, domain.ErrIsolatedFenceRefused) {
		t.Fatalf("no evidence: %v", err)
	}
	mustOK(t, "evidence", s.AppendIsolatedEvidence(ctx, id, evidenceEntry(t, id, "g0"), sqlite.Hypervisor))
	if err := s.ReleaseIsolatedWorkload(ctx, id, "g1", allow); !errors.Is(err, domain.ErrIsolatedFenceRefused) {
		t.Fatalf("evidence for another generation: %v", err)
	}
	if n := isoCount(t, s, `SELECT workload_released FROM isolated_jobs WHERE id = ?`, id); n != 0 {
		t.Fatal("a refused fence released the workload")
	}
	mustOK(t, "evidence", s.AppendIsolatedEvidence(ctx, id, evidenceEntry(t, id, "g1"), sqlite.Hypervisor))
	mustOK(t, "release", s.ReleaseIsolatedWorkload(ctx, id, "g1", allow))
	if err := s.ReleaseIsolatedWorkload(ctx, id, "g1", allow); !errors.Is(err, domain.ErrIsolatedFenceRefused) {
		t.Fatalf("double release: %v", err)
	}
}

// A cancel serialized before the fence aborts the release; the job finishes cancelled.
func TestIsolatedExecCancelBeforeFence(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b := claimed(t, s, 1)
	mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, b.MemberJobID, "g1"))
	if cr, err := s.CancelIsolated(ctx, b); err != nil || cr.Outcome != domain.CancelRequested {
		t.Fatalf("cancel: %+v %v", cr, err)
	}
	if err := s.ReleaseIsolatedWorkload(ctx, b.MemberJobID, "g1", allow); !errors.Is(err, domain.ErrIsolatedCancelled) {
		t.Fatalf("release after cancel: %v", err)
	}
	if n := isoCount(t, s, `SELECT workload_released FROM isolated_jobs WHERE id = ?`, b.MemberJobID); n != 0 {
		t.Fatal("released after cancel")
	}
	mustOK(t, "finish", s.FinishIsolated(ctx, b.MemberJobID, domain.JobCancelled.String(), "", false, domain.CleanupVerified))
}

// A committed final success beats a late cancel.
func TestIsolatedExecCommittedSuccessBeatsCancel(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b := claimed(t, s, 1)
	id := b.MemberJobID
	if err := s.CommitIsolatedFinalSuccess(ctx, id, "g1", "k", outDigest); !errors.Is(err, domain.ErrIsolatedInvalidTransition) {
		t.Fatalf("final success before any release: %v", err)
	}
	mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, id, "g1"))
	mustOK(t, "evidence", s.AppendIsolatedEvidence(ctx, id, evidenceEntry(t, id, "g1"), sqlite.Hypervisor))
	mustOK(t, "release", s.ReleaseIsolatedWorkload(ctx, id, "g1", allow))
	mustOK(t, "final", s.CommitIsolatedFinalSuccess(ctx, id, "g1", "sink/"+id, outDigest))
	cr, err := s.CancelIsolated(ctx, b)
	if err != nil || cr.Outcome != domain.CancelAlreadyCompleted {
		t.Fatalf("late cancel: %+v %v", cr, err)
	}
	if n := isoCount(t, s, `SELECT cancel_requested FROM isolated_jobs WHERE id = ?`, id); n != 0 {
		t.Fatal("late cancel recorded against a committed success")
	}
	if err := s.RecordIsolatedSinkReceipt(ctx, id, `{"type":"blob-store","ref":"x","digest":"sha"}`); !errors.Is(err, domain.ErrIsolatedInvalidTransition) {
		t.Fatalf("mismatched receipt digest: %v", err)
	}
}

// Evidence is append-only: a changed verified hypervisor or malformed entry is refused.
func TestIsolatedExecEvidenceAppendOnly(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b := claimed(t, s, 1)
	id := b.MemberJobID
	mustOK(t, "evidence", s.AppendIsolatedEvidence(ctx, id, evidenceEntry(t, id, "sbx-1"), sqlite.Hypervisor))
	if err := s.AppendIsolatedEvidence(ctx, id, evidenceEntry(t, id, "sbx-1"), "firecracker"); !errors.Is(err, domain.ErrIsolatedEvidenceRewrite) {
		t.Fatalf("changed hypervisor: %v", err)
	}
	if err := s.AppendIsolatedEvidence(ctx, id, "", sqlite.Hypervisor); !errors.Is(err, domain.ErrIsolatedEvidenceRewrite) {
		t.Fatalf("empty entry: %v", err)
	}
	if n := isoCount(t, s, `SELECT json_array_length(isolation_evidence_json) FROM isolated_jobs WHERE id = ?`, id); n != 1 {
		t.Fatalf("evidence entries: %d", n)
	}
}

// Committed success + verified receipt + failed teardown: done with cleanup failed quarantines
// the node until the monotonic cleanup update; FinishIsolated is never called twice.
func TestIsolatedExecFailedCleanupQuarantine(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b := claimed(t, s, 1)
	id := b.MemberJobID
	mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, id, "g1"))
	mustOK(t, "evidence", s.AppendIsolatedEvidence(ctx, id, evidenceEntry(t, id, "g1"), sqlite.Hypervisor))
	mustOK(t, "release", s.ReleaseIsolatedWorkload(ctx, id, "g1", allow))
	mustOK(t, "final", s.CommitIsolatedFinalSuccess(ctx, id, "g1", "sink/"+id, outDigest))
	mustOK(t, "receipt", s.RecordIsolatedSinkReceipt(ctx, id, sqlite.ReceiptJSON(t)))
	mustOK(t, "finish", s.FinishIsolated(ctx, id, domain.JobDone.String(), "", false, domain.CleanupFailed))
	if q, _ := s.IsolatedQuarantined(ctx); !q {
		t.Fatal("failed cleanup did not quarantine")
	}
	rows, err := s.IsolatedRowsToReconcile(ctx)
	if err != nil || len(rows) != 1 || rows[0].Reconcile() != domain.ReconcileRetryTeardown {
		t.Fatalf("reconcile rows: %+v %v", rows, err)
	}
	if err := s.FinishIsolated(ctx, id, domain.JobDone.String(), "", false, domain.CleanupVerified); !errors.Is(err, domain.ErrAlreadyFinished) {
		t.Fatalf("second finish: %v", err)
	}
	mustOK(t, "cleanup verified", s.MarkIsolatedCleanupVerified(ctx, id))
	if q, _ := s.IsolatedQuarantined(ctx); q {
		t.Fatal("quarantine not lifted")
	}
	if err := s.MarkIsolatedCleanupVerified(ctx, id); !errors.Is(err, domain.ErrIsolatedInvalidTransition) {
		t.Fatalf("second cleanup update: %v", err)
	}
	a := isoResolve(t, s, b, domain.ResolveAdmittedCompleted).Attempt
	if a.JobState != domain.JobDone.String() || a.SinkReceipt == "" || a.CleanupStatus != domain.CleanupVerified {
		t.Fatalf("record after cleanup verify: %+v", a)
	}
}

// Crash boundaries survive a reopen: before the fence, after the fence (unknown outcome, never
// reset to pending) and after the final success intent (finished done by sink key + digest).
func TestIsolatedExecRestartReconcile(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "n.db")
	s := openIsolated(t, path)
	before, after, committed := claimed(t, s, 1), claimed(t, s, 2), claimed(t, s, 3)
	mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, before.MemberJobID, "g1"))
	for i, b := range []domain.IsolatedBinding{after, committed} {
		gen := []string{"g2", "g3"}[i]
		mustOK(t, "begin", s.BeginIsolatedSandbox(ctx, b.MemberJobID, gen))
		mustOK(t, "evidence", s.AppendIsolatedEvidence(ctx, b.MemberJobID, evidenceEntry(t, b.MemberJobID, gen), sqlite.Hypervisor))
		mustOK(t, "release", s.ReleaseIsolatedWorkload(ctx, b.MemberJobID, gen, allow))
	}
	mustOK(t, "final", s.CommitIsolatedFinalSuccess(ctx, committed.MemberJobID, "g3", "sink/c", outDigest))
	_ = s.Close()

	s = openIsolated(t, path)
	rows, err := s.IsolatedRowsToReconcile(ctx)
	if err != nil || len(rows) != 3 {
		t.Fatalf("reconcile rows: %+v %v", rows, err)
	}
	want := map[string]domain.IsolatedReconcileAction{
		before.MemberJobID: domain.ReconcileFailUnknownOutcome, after.MemberJobID: domain.ReconcileFailUnknownOutcome,
		committed.MemberJobID: domain.ReconcileFinishCommittedSuccess,
	}
	for _, r := range rows {
		if r.Reconcile() != want[r.ID] {
			t.Fatalf("%s: %s, want %s", r.ID, r.Reconcile(), want[r.ID])
		}
		switch r.Reconcile() {
		case domain.ReconcileFailUnknownOutcome:
			mustOK(t, "fail", s.FinishIsolated(ctx, r.ID, domain.JobFailed.String(), domain.CodeDaemonRestarted, false, domain.CleanupVerified))
		case domain.ReconcileFinishCommittedSuccess:
			if r.SinkKey != "sink/c" || r.OutputDigest != outDigest {
				t.Fatalf("committed intent lost: %+v", r)
			}
			// A late cancel after the restart does not beat the committed success.
			if cr, err := s.CancelIsolated(ctx, committed); err != nil || cr.Outcome != domain.CancelAlreadyCompleted {
				t.Fatalf("late cancel: %+v %v", cr, err)
			}
			mustOK(t, "receipt", s.RecordIsolatedSinkReceipt(ctx, r.ID, sqlite.ReceiptJSON(t)))
			mustOK(t, "done", s.FinishIsolated(ctx, r.ID, domain.JobDone.String(), "", false, domain.CleanupVerified))
		}
	}
	// A claimed job is never re-claimed (reset to pending) after a restart.
	if err := s.PreExecuteIsolated(ctx, before.MemberJobID, available); !errors.Is(err, domain.ErrAlreadyFinished) {
		t.Fatalf("re-claim after restart: %v", err)
	}
	if rows, _ := s.IsolatedRowsToReconcile(ctx); len(rows) != 0 {
		t.Fatalf("left to reconcile: %+v", rows)
	}
}

// A generation is never reused, even after the job moved on to a later generation
// (gen1 -> gen2 -> gen1), and the final success digest must be a lowercase hex SHA-256.
func TestIsolatedExecGenerationGlobalAndDigest(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b := claimed(t, s, 1)
	id := b.MemberJobID
	mustOK(t, "begin g1", s.BeginIsolatedSandbox(ctx, id, "g1"))
	mustOK(t, "begin g2", s.BeginIsolatedSandbox(ctx, id, "g2"))
	if err := s.BeginIsolatedSandbox(ctx, id, "g1"); !errors.Is(err, domain.ErrIsolatedInvalidTransition) {
		t.Fatalf("gen1 -> gen2 -> gen1 reuse: %v", err)
	}
	mustOK(t, "evidence", s.AppendIsolatedEvidence(ctx, id, evidenceEntry(t, id, "g2"), sqlite.Hypervisor))
	mustOK(t, "release", s.ReleaseIsolatedWorkload(ctx, id, "g2", allow))
	for _, bad := range []string{"", "abc", strings.ToUpper(outDigest), outDigest + "0", outDigest[:63] + "g"} {
		if err := s.CommitIsolatedFinalSuccess(ctx, id, "g2", "sink/"+id, bad); !errors.Is(err, domain.ErrIsolatedInvalidTransition) {
			t.Fatalf("digest %q accepted: %v", bad, err)
		}
	}
	mustOK(t, "final", s.CommitIsolatedFinalSuccess(ctx, id, "g2", "sink/"+id, outDigest))
}
