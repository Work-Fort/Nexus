package sqlite_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// TestIsolatedLegacyAmbiguityAllByID: after a downgrade collision (an older binary created a
// legacy job with an isolated id), every legacy by-id lookup and control fails closed with
// ErrIsolatedAmbiguous, and the legacy queue and placed-job scans skip the colliding row.
func TestIsolatedLegacyAmbiguityAllByID(t *testing.T) {
	ctx := context.Background()
	s := openIsolated(t, "")
	b, raw := isoBinding(1)
	isoAdmit(t, s, b, raw, domain.AdmitAdmitted)
	id := b.MemberJobID
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO jobs (id, owner, priority, attempt, state, server_key, submitted_at, spec, run, lane)
	  VALUES (?, 'o', 0, 1, 0, '', 1798416000, '{"placed_by":{"head":"head-a"}}', '{}', 'main')`, id); err != nil {
		t.Fatal(err)
	}
	amb := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, domain.ErrIsolatedAmbiguous) {
			t.Errorf("%s: error = %v, want ErrIsolatedAmbiguous", name, err)
		}
	}
	_, err := s.GetJob(ctx, id)
	amb("GetJob", err)
	_, err = s.JobState(ctx, id)
	amb("JobState", err)
	amb("RequestCancel", s.RequestCancel(ctx, id))
	amb("SetJobState", s.SetJobState(ctx, id, domain.JobCancelled))
	amb("SetPriority", s.SetPriority(ctx, id, 5))
	amb("UpdateJob", s.UpdateJob(ctx, &domain.Job{ID: id, Error: "x"}))
	_, err = s.LatestAttempt(ctx, id)
	amb("LatestAttempt", err)
	_, err = s.CountAttempts(ctx, id)
	amb("CountAttempts", err)
	amb("SetPositions", s.SetPositions(ctx, map[string]int{id: 1}))

	// the legacy row was never mutated
	if n := isoCount(t, s, "SELECT COUNT(*) FROM jobs WHERE id = ? AND state = 0 AND cancel_requested = 0 AND priority = 0 AND position = 0 AND error = ''", id); n != 1 {
		t.Errorf("colliding legacy row was mutated (matching rows = %d)", n)
	}
	// the isolated row was never mutated either
	if n := isoCount(t, s, "SELECT COUNT(*) FROM isolated_jobs WHERE id = ? AND state = 'pending'", id); n != 1 {
		t.Errorf("isolated row changed (matching rows = %d)", n)
	}
	if _, err := s.NextPending(ctx, "main", ""); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("NextPending picked the colliding row: %v", err)
	}
	if js, err := s.PendingInOrder(ctx, "main", ""); err != nil || len(js) != 0 {
		t.Errorf("PendingInOrder = %d jobs, %v; want 0", len(js), err)
	}
	if js, err := s.ListPlacedBy(ctx, "head-a"); err != nil || len(js) != 0 {
		t.Errorf("ListPlacedBy = %d jobs, %v; want 0", len(js), err)
	}
	if js, total, err := s.ListJobs(ctx, domain.JobFilter{}); err != nil || len(js) != 0 || total != 0 {
		t.Errorf("ListJobs = %d jobs (total %d), %v; want 0", len(js), total, err)
	}
}
