package sqlite_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

func openIsolated(t *testing.T, path string) *sqlite.Store {
	t.Helper()
	s, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func isoBinding(attempt uint32) (domain.IsolatedBinding, []byte) {
	b := domain.IsolatedBinding{Head: "head-a", HeadJob: "job1", HeadGeneration: 1, Member: "member-b", Attempt: attempt,
		Isolation: domain.IsolationReq{Profile: 1}}
	b.MemberJobID = domain.IsolatedMemberJobID(b.Head, b.HeadJob, b.HeadGeneration, b.Attempt)
	raw := []byte(`{"id":"` + b.MemberJobID + `","isolation":{"profile":1}}`)
	b.JobDigest = domain.JobDigest(raw)
	return b, raw
}

func isoAdmit(t *testing.T, s *sqlite.Store, b domain.IsolatedBinding, raw []byte, want domain.AdmitIsolatedOutcome) *domain.IsolatedAdmitResult {
	t.Helper()
	res, err := s.AdmitIsolated(context.Background(), b, raw, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != want {
		t.Fatalf("admit attempt %d: outcome %s (%s), want %s", b.Attempt, res.Outcome, res.Reason, want)
	}
	return res
}

func isoResolve(t *testing.T, s *sqlite.Store, b domain.IsolatedBinding, want domain.ResolveIsolatedOutcome) *domain.IsolatedResolveResult {
	t.Helper()
	res, err := s.ResolveOrFenceIsolated(context.Background(), b)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != want {
		t.Fatalf("resolve attempt %d: outcome %s (%s), want %s", b.Attempt, res.Outcome, res.Reason, want)
	}
	return res
}

func isoCount(t *testing.T, s *sqlite.Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := s.DB().QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestIsolatedFenceThenLateAdmit(t *testing.T) {
	s := openIsolated(t, "")
	b, raw := isoBinding(1)
	isoResolve(t, s, b, domain.ResolveFencedNeverAdmitted)
	isoAdmit(t, s, b, raw, domain.AdmitFenced)
	next, nextRaw := isoBinding(2)
	if next.MemberJobID == b.MemberJobID {
		t.Fatal("replacement must have a new member job id")
	}
	isoAdmit(t, s, next, nextRaw, domain.AdmitAdmitted)
	isoAdmit(t, s, next, nextRaw, domain.AdmitAlreadyAdmitted)
	if n := isoCount(t, s, "SELECT COUNT(*) FROM isolated_jobs"); n != 1 {
		t.Errorf("isolated jobs = %d, want 1", n)
	}
}

func TestIsolatedFenceSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scheduler.db")
	s := openIsolated(t, path)
	b, raw := isoBinding(1)
	isoResolve(t, s, b, domain.ResolveFencedNeverAdmitted)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openIsolated(t, path)
	isoAdmit(t, s, b, raw, domain.AdmitFenced)
}

func TestIsolatedPriorAttemptOverridesFence(t *testing.T) {
	for _, state := range []string{"pending", "done"} {
		t.Run(state, func(t *testing.T) {
			s := openIsolated(t, "")
			prior, priorRaw := isoBinding(1)
			isoAdmit(t, s, prior, priorRaw, domain.AdmitAdmitted)
			if state == "done" {
				sqlite.Claim(t, s, prior.MemberJobID)
				sqlite.RecordPassed(t, s, prior.MemberJobID)
				if err := s.FinishIsolated(context.Background(), prior.MemberJobID, "done", "", false, "verified"); err != nil {
					t.Fatal(err)
				}
			}
			next, nextRaw := isoBinding(2)
			isoAdmit(t, s, next, nextRaw, domain.AdmitConflictPriorAttempt)
			res := isoResolve(t, s, next, domain.ResolveFencedNeverAdmitted)
			if len(res.OtherAttempts) != 1 || res.OtherAttempts[0].Binding != prior || res.OtherAttempts[0].JobState != state {
				t.Fatalf("other attempts = %+v, want the %s attempt 1", res.OtherAttempts, state)
			}
			if domain.ReplacementAllowed(string(res.Outcome), res.Attempt, res.OtherAttempts, true, false) {
				t.Error("replacement allowed over a live or completed prior attempt")
			}
		})
	}
}

func TestIsolatedChangedBindingMismatches(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(*domain.IsolatedBinding){
		"digest":    func(b *domain.IsolatedBinding) { b.JobDigest = domain.JobDigest([]byte("other")) },
		"isolation": func(b *domain.IsolatedBinding) { b.Isolation.Profile = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			s := openIsolated(t, "")
			b, raw := isoBinding(1)
			isoAdmit(t, s, b, raw, domain.AdmitAdmitted)
			changed := b
			change(&changed)
			res := isoAdmit(t, s, changed, raw, domain.AdmitConflictMismatch)
			if res.Attempt == nil || res.Attempt.Binding != b {
				t.Errorf("mismatch must echo the stored binding, got %+v", res.Attempt)
			}
			isoResolve(t, s, changed, domain.ResolveMismatch)
			c, err := s.CancelIsolated(ctx, changed)
			if err != nil {
				t.Fatal(err)
			}
			if c.Outcome != domain.CancelMismatch {
				t.Errorf("cancel outcome %s, want MISMATCH", c.Outcome)
			}
			if n := isoCount(t, s, "SELECT cancel_requested FROM isolated_jobs WHERE id = ?", b.MemberJobID); n != 0 {
				t.Errorf("cancel_requested = %d after a mismatched cancel", n)
			}
		})
	}
}

func TestIsolatedCancel(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b, raw := isoBinding(1)
	isoAdmit(t, s, b, raw, domain.AdmitAdmitted)
	sqlite.Claim(t, s, b.MemberJobID) // a running job: the cancel is requested, the run finishes
	cancel := func(want domain.CancelIsolatedOutcome) {
		t.Helper()
		res, err := s.CancelIsolated(ctx, b)
		if err != nil {
			t.Fatal(err)
		}
		if res.Outcome != want {
			t.Fatalf("cancel outcome %s, want %s", res.Outcome, want)
		}
	}
	cancel(domain.CancelRequested)
	if n := isoCount(t, s, "SELECT cancel_requested FROM isolated_jobs WHERE id = ?", b.MemberJobID); n != 1 {
		t.Errorf("cancel_requested = %d, want 1", n)
	}
	sqlite.RecordPassed(t, s, b.MemberJobID)
	if err := s.FinishIsolated(ctx, b.MemberJobID, "done", "", false, "verified"); err != nil {
		t.Fatal(err)
	}
	cancel(domain.CancelAlreadyCompleted)
	state, err := s.IsolatedJobState(ctx, b.MemberJobID)
	if err != nil || state != "done" {
		t.Errorf("state = %q, %v; want done", state, err)
	}
}

func TestIsolatedCancelUnknownFences(t *testing.T) {
	s := openIsolated(t, "")
	b, raw := isoBinding(1)
	res, err := s.CancelIsolated(context.Background(), b)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != domain.CancelFencedNeverAdmitted {
		t.Fatalf("cancel outcome %s", res.Outcome)
	}
	isoAdmit(t, s, b, raw, domain.AdmitFenced)
}

func TestIsolatedRefusalFencesDurably(t *testing.T) {
	s := openIsolated(t, "")
	b, raw := isoBinding(1)
	res, err := s.AdmitIsolated(context.Background(), b, raw, false, func() (domain.AdmitIsolatedOutcome, string) {
		return domain.AdmitRefusedCapability, "x"
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != domain.AdmitRefusedCapability || res.Reason != "x" {
		t.Fatalf("outcome %s (%s), want REFUSED_CAPABILITY (x)", res.Outcome, res.Reason)
	}
	isoAdmit(t, s, b, raw, domain.AdmitFenced)
	if n := isoCount(t, s, "SELECT COUNT(*) FROM isolated_jobs"); n != 0 {
		t.Errorf("isolated jobs = %d after a refusal", n)
	}
}

func TestIsolatedLegacyAmbiguity(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b, raw := isoBinding(1)
	isoAdmit(t, s, b, raw, domain.AdmitAdmitted)
	if n := isoCount(t, s, "SELECT COUNT(*) FROM jobs"); n != 0 {
		t.Fatalf("legacy jobs = %d after an isolated admit, want 0", n)
	}
	if state, err := s.IsolatedJobState(ctx, b.MemberJobID); err != nil || state != "pending" {
		t.Fatalf("state = %q, %v; want pending", state, err)
	}
	// an older binary (no cross-table check) reusing the id after a downgrade
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO jobs (id, owner, priority, attempt, state, server_key, submitted_at, spec, run, lane)
	  VALUES (?, 'o', 0, 1, 0, '', 1798416000, '{}', '{}', 'main')`, b.MemberJobID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetJob(ctx, b.MemberJobID); !errors.Is(err, domain.ErrIsolatedAmbiguous) {
		t.Errorf("legacy GetJob error = %v, want ErrIsolatedAmbiguous", err)
	}
	if err := s.CreateJob(ctx, &domain.Job{ID: b.MemberJobID, Owner: "o"}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Errorf("legacy CreateJob of an isolated id = %v, want ErrAlreadyExists", err)
	}
	if _, err := s.IsolatedJobState(ctx, b.MemberJobID); !errors.Is(err, domain.ErrIsolatedAmbiguous) {
		t.Errorf("IsolatedJobState error = %v, want ErrIsolatedAmbiguous", err)
	}
	if amb, err := s.LegacyIDIsAmbiguous(ctx, b.MemberJobID); err != nil || !amb {
		t.Errorf("LegacyIDIsAmbiguous = %v, %v; want true", amb, err)
	}
}
