package sqlite_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
)

// isoRow snapshots every mutable column of an isolated job, so a refused transition can be
// shown to leave the row exactly as it was.
func isoRow(t *testing.T, s *sqlite.Store, id string) string {
	t.Helper()
	var cols [11]string
	err := s.DB().QueryRow(`SELECT state, version, error, failed_pre_execution, cleanup_status,
	  isolation_evidence_json, sink_receipt_json, verified_hypervisor, cluster_run_json, cancel_requested, updated_at
	  FROM isolated_jobs WHERE id = ?`, id).Scan(&cols[0], &cols[1], &cols[2], &cols[3], &cols[4], &cols[5], &cols[6],
		&cols[7], &cols[8], &cols[9], &cols[10])
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(cols[:], "|")
}

func isoState(t *testing.T, s *sqlite.Store, id string) string {
	t.Helper()
	st, err := s.IsolatedJobState(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// mustRefuse runs a transition that has to be refused as invalid, with the row unchanged.
func mustRefuse(t *testing.T, s *sqlite.Store, id, name string, call func() error) {
	t.Helper()
	before := isoRow(t, s, id)
	if err := call(); !errors.Is(err, domain.ErrIsolatedInvalidTransition) {
		t.Errorf("%s: %v, want ErrIsolatedInvalidTransition", name, err)
	}
	if after := isoRow(t, s, id); after != before {
		t.Errorf("%s: row changed\n before %s\n after  %s", name, before, after)
	}
}

func admitted(t *testing.T) (*sqlite.Store, domain.IsolatedBinding) {
	t.Helper()
	s := openIsolated(t, "")
	b, raw := isoBinding(1)
	isoAdmit(t, s, b, raw, domain.AdmitAdmitted)
	return s, b
}

// A claimed job can't be moved back to pending; it stays running and Gate 2 still refuses it.
func TestIsolatedFinishClaimedToPendingRefused(t *testing.T) {
	ctx := context.Background()
	s, b := admitted(t)
	id := b.MemberJobID
	sqlite.Claim(t, s, id)
	mustRefuse(t, s, id, "running -> pending", func() error {
		return s.FinishIsolated(ctx, id, "pending", "", false, domain.CleanupUnknown)
	})
	if st := isoState(t, s, id); st != domain.JobRunning.String() {
		t.Fatalf("state %q, want running", st)
	}
	if err := s.PreExecuteIsolated(ctx, id, available); !errors.Is(err, domain.ErrAlreadyFinished) {
		t.Fatalf("gate 2 after a refused reset: %v", err)
	}
}

// Once Gate 2 claimed a job, absence of evidence is no proof it never ran: a failure before
// execution is refused.
func TestIsolatedFinishClaimedFailedPreRefused(t *testing.T) {
	ctx := context.Background()
	s, b := admitted(t)
	id := b.MemberJobID
	sqlite.Claim(t, s, id)
	mustRefuse(t, s, id, "running -> failed (pre-execution)", func() error {
		return s.FinishIsolated(ctx, id, "failed", domain.CodeIsolationUnavailable, true, domain.CleanupVerified)
	})
	if st := isoState(t, s, id); st != domain.JobRunning.String() {
		t.Fatalf("state %q, want running", st)
	}
	// an ordinary failure of the claimed job is still recorded
	if err := s.FinishIsolated(ctx, id, "failed", "exit_1", false, domain.CleanupVerified); err != nil {
		t.Fatal(err)
	}
}

// Before the Gate 2 claim there is no execution: no evidence, no receipt, no completion.
func TestIsolatedPendingEvidenceAndDoneRefused(t *testing.T) {
	ctx := context.Background()
	s, b := admitted(t)
	id := b.MemberJobID
	mustRefuse(t, s, id, "pending evidence", func() error {
		return s.RecordIsolatedEvidence(ctx, id, sqlite.EvidenceJSON(t, id, sqlite.Passed), sqlite.ReceiptJSON(t), sqlite.Hypervisor)
	})
	mustRefuse(t, s, id, "pending -> done", func() error {
		return s.FinishIsolated(ctx, id, "done", "", false, domain.CleanupVerified)
	})
	if st := isoState(t, s, id); st != domain.JobPending.String() {
		t.Fatalf("state %q, want pending", st)
	}
	// the unclaimed paths stay open: a failure before execution from pending
	if err := s.FinishIsolated(ctx, id, "failed", domain.CodeIsolationUnavailable, true, domain.CleanupVerified); err != nil {
		t.Fatal(err)
	}
}

// Only canonical terminal states are targets, and a cancellation is never a pre-execution failure.
func TestIsolatedFinishNonTerminalTargetsRefused(t *testing.T) {
	ctx := context.Background()
	for _, claimed := range []bool{false, true} {
		s, b := admitted(t)
		id := b.MemberJobID
		if claimed {
			sqlite.Claim(t, s, id)
		}
		for _, target := range []string{"DONE", "Failed", "CANCELLED", "running", "pending", "installing", "", "bogus"} {
			mustRefuse(t, s, id, "target "+target, func() error {
				return s.FinishIsolated(ctx, id, target, "", false, domain.CleanupVerified)
			})
		}
		mustRefuse(t, s, id, "cancelled with failed_pre_execution", func() error {
			return s.FinishIsolated(ctx, id, "cancelled", "", true, domain.CleanupVerified)
		})
		mustRefuse(t, s, id, "done with an error code", func() error {
			return s.FinishIsolated(ctx, id, "done", "x", false, domain.CleanupVerified)
		})
	}
}

// The normal claimed path completes; afterwards every Gate 2, finish and evidence call is refused
// as already finished, with the row unchanged.
func TestIsolatedClaimedCompletion(t *testing.T) {
	ctx := context.Background()
	s, b := admitted(t)
	id := b.MemberJobID
	sqlite.Claim(t, s, id)
	sqlite.RecordPassed(t, s, id)
	if err := s.FinishIsolated(ctx, id, "done", "", false, domain.CleanupVerified); err != nil {
		t.Fatal(err)
	}
	isoResolve(t, s, b, domain.ResolveAdmittedCompleted)
	before := isoRow(t, s, id)
	for name, err := range map[string]error{
		"gate 2 pass":    s.PreExecuteIsolated(ctx, id, available),
		"gate 2 refusal": s.PreExecuteIsolated(ctx, id, func(domain.IsolationReq) bool { return false }),
		"finish done":    s.FinishIsolated(ctx, id, "done", "", false, domain.CleanupVerified),
		"finish failed":  s.FinishIsolated(ctx, id, "failed", "x", false, domain.CleanupFailed),
		"finish cancel":  s.FinishIsolated(ctx, id, "cancelled", "", false, domain.CleanupVerified),
		"evidence":       s.RecordIsolatedEvidence(ctx, id, sqlite.EvidenceJSON(t, id, sqlite.Passed), sqlite.ReceiptJSON(t), sqlite.Hypervisor),
	} {
		if !errors.Is(err, domain.ErrAlreadyFinished) {
			t.Errorf("%s: %v, want ErrAlreadyFinished", name, err)
		}
	}
	if after := isoRow(t, s, id); after != before {
		t.Errorf("finished row changed\n before %s\n after  %s", before, after)
	}
}
