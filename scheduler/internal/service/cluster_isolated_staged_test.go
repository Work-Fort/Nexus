package service_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

func setReceipt(t *testing.T, be *buildEnv, id, receipt string) {
	t.Helper()
	db, ok := be.store.(interface{ DB() *sql.DB })
	if !ok {
		t.Fatal("store has no raw database")
	}
	if _, err := db.DB().ExecContext(context.Background(),
		`UPDATE isolated_jobs SET sink_receipt_json = ? WHERE id = ?`, receipt, id); err != nil {
		t.Fatal(err)
	}
}

// A persisted receipt for other bytes is never reused: the job stays running, staging is kept
// and the node is quarantined.
func TestReconcileRefusesMismatchedPersistedReceipt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be, ex := reconEnv(t)
	b := reconClaim(t, be, ex, "m1", true)
	if err := ex.CommitIsolatedFinalSuccess(ctx, b.MemberJobID, "g-m1", "sink/m1", reconDigest); err != nil {
		t.Fatal(err)
	}
	bad := `{"type":"blob-store","ref":"upload-1","digest":"` + strings.Repeat("c", 64) + `"}`
	setReceipt(t, be, b.MemberJobID, bad)
	ops := &fakeOps{teardownOK: true, uploads: map[string]string{}}
	if err := be.svc.ReconcileIsolated(ctx, ops); err == nil {
		t.Fatal("mismatched receipt reconciled")
	}
	r, _ := be.svc.ResolveOrFenceIsolated(ctx, "head", b)
	if r.Attempt.JobState != domain.JobRunning.String() {
		t.Fatalf("state %s", r.Attempt.JobState)
	}
	if len(ops.discarded) != 0 || len(ops.uploads) != 0 {
		t.Fatalf("discarded %v uploads %v", ops.discarded, ops.uploads)
	}
	if caps(t, be) != 0 {
		t.Fatal("not quarantined")
	}
}

// CleanStaged keeps only unresolved committed successes; its errors and DiscardStaged errors
// quarantine the node.
func TestReconcileCleanStagedKeepSet(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	be, ex := reconEnv(t)
	pending := reconClaim(t, be, ex, "k1", true)
	if err := ex.CommitIsolatedFinalSuccess(ctx, pending.MemberJobID, "g-k1", "sink/k1", reconDigest); err != nil {
		t.Fatal(err)
	}
	abandoned := reconClaim(t, be, ex, "k2", true)
	ops := &fakeOps{teardownOK: true, uploads: map[string]string{}, uploadErr: errors.New("sink down"),
		cleanProbe: [][2]string{{pending.MemberJobID, "g-k1"}, {abandoned.MemberJobID, "g-k2"}}}
	_ = be.svc.ReconcileIsolated(ctx, ops) // upload fails: k1 stays running
	if ops.cleanRuns != 1 || len(ops.cleaned) != 1 || ops.cleaned[0][0] != pending.MemberJobID {
		t.Fatalf("keep set %v (runs %d)", ops.cleaned, ops.cleanRuns)
	}
	// sink back, but staging cleanup and discard fail: quarantined
	ops.uploadErr, ops.cleanErr, ops.discardErr = nil, errors.New("eio"), errors.New("eio")
	if err := be.svc.ReconcileIsolated(ctx, ops); err == nil {
		t.Fatal("staging errors swallowed")
	}
	if caps(t, be) != 0 {
		t.Fatal("not quarantined on staging errors")
	}
	r, _ := be.svc.ResolveOrFenceIsolated(ctx, "head", pending)
	if r.Attempt.JobState != domain.JobDone.String() {
		t.Fatalf("committed success: %s", r.Attempt.JobState)
	}
}
