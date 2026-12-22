// SPDX-License-Identifier: Apache-2.0
package ownership_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/ownership"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func TestHolds(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "own.db")
	st, err := ownership.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.GetHold(ctx, "vm-1"); ok || err != nil {
		t.Fatalf("empty store: %v %v", ok, err)
	}
	if err := st.PutHold(ctx, domain.OwnershipHold{VMID: "vm-1"}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("hold without state: %v", err)
	}
	h := domain.OwnershipHold{VMID: "vm-1", State: domain.OwnershipReleasing, MoveID: "mv-1", Epoch: 3, UpdatedAt: t0}
	if err := st.PutHold(ctx, h); err != nil {
		t.Fatal(err)
	}
	if err := st.PutHold(ctx, domain.OwnershipHold{VMID: "vm-0", State: domain.OwnershipHeld, Epoch: 1, UpdatedAt: t0}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Holds survive a restart of the daemon.
	st, err = ownership.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	got, ok, err := st.GetHold(ctx, "vm-1")
	if err != nil || !ok || got != h {
		t.Fatalf("hold after reopen = %+v %v %v, want %+v", got, ok, err, h)
	}
	h.State, h.MoveID, h.Epoch = domain.OwnershipHeld, "", 4
	if err := st.PutHold(ctx, h); err != nil {
		t.Fatal(err)
	}
	list, err := st.ListHolds(ctx)
	if err != nil || len(list) != 2 || list[0].VMID != "vm-0" || list[1] != h {
		t.Fatalf("list = %+v %v", list, err)
	}
	if err := st.DeleteHold(ctx, "vm-1"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.GetHold(ctx, "vm-1"); ok {
		t.Fatal("hold kept after delete")
	}
}

func TestSyncsEveryWrite(t *testing.T) {
	st, err := ownership.Open(filepath.Join(t.TempDir(), "own.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sync, journal, err := st.Pragmas(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sync != 2 || journal != "wal" { // 2 = FULL
		t.Fatalf("synchronous = %d, journal_mode = %q; want FULL and wal", sync, journal)
	}
}

func TestOutbox(t *testing.T) {
	ctx := context.Background()
	st, err := ownership.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.PutOutbox(ctx, "vm:a", t0); err != nil {
		t.Fatal(err)
	}
	if err := st.PutOutbox(ctx, "drive:b", t0); err != nil {
		t.Fatal(err)
	}
	list, _ := st.ListOutbox(ctx)
	if len(list) != 2 || list[0].Key != "vm:a" || list[1].Key != "drive:b" || !list[0].NextAt.Equal(t0) {
		t.Fatalf("list = %+v", list)
	}
	a := list[0]

	// A failed attempt is recorded only against the entry it was made for.
	if err := st.DeferOutbox(ctx, "vm:a", a.Seq, 3, t0.Add(8*time.Second)); err != nil {
		t.Fatal(err)
	}
	list, _ = st.ListOutbox(ctx)
	if list[0].Attempts != 3 || !list[0].NextAt.Equal(t0.Add(8*time.Second)) {
		t.Fatalf("deferred = %+v", list[0])
	}

	// A newer change replaces the entry: due now, attempts reset, a new seq.
	if err := st.PutOutbox(ctx, "vm:a", t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	list, _ = st.ListOutbox(ctx)
	if len(list) != 2 || list[1].Key != "vm:a" || list[1].Attempts != 0 || list[1].Seq <= a.Seq {
		t.Fatalf("replaced = %+v", list)
	}
	// So a report of the old change neither defers nor removes it.
	if err := st.DeferOutbox(ctx, "vm:a", a.Seq, 9, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteOutbox(ctx, "vm:a", a.Seq); err != nil {
		t.Fatal(err)
	}
	list, _ = st.ListOutbox(ctx)
	if len(list) != 2 || list[1].Attempts != 0 {
		t.Fatalf("stale report changed the entry: %+v", list)
	}
	if err := st.DeleteOutbox(ctx, "vm:a", list[1].Seq); err != nil {
		t.Fatal(err)
	}
	list, _ = st.ListOutbox(ctx)
	if len(list) != 1 || list[0].Key != "drive:b" {
		t.Fatalf("after delete = %+v", list)
	}
}

func TestEnsureOutboxKeepsPendingEntry(t *testing.T) {
	ctx := context.Background()
	st, err := ownership.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.EnsureOutbox(ctx, "vm:a", t0); err != nil {
		t.Fatal(err)
	}
	list, _ := st.ListOutbox(ctx)
	if len(list) != 1 || list[0].Attempts != 0 || !list[0].NextAt.Equal(t0) {
		t.Fatalf("added = %+v", list)
	}
	if err := st.DeferOutbox(ctx, "vm:a", list[0].Seq, 3, t0.Add(8*time.Second)); err != nil {
		t.Fatal(err)
	}
	before, _ := st.ListOutbox(ctx)
	if err := st.EnsureOutbox(ctx, "vm:a", t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	after, _ := st.ListOutbox(ctx)
	if len(after) != 1 || after[0] != before[0] {
		t.Fatalf("pending entry changed: %+v -> %+v", before, after)
	}
}

func TestFencedHoldSurvivesReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "own.db")
	st, err := ownership.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	h := domain.OwnershipHold{VMID: "vm-1", State: domain.OwnershipFenced, Epoch: 2, UpdatedAt: t0}
	if err := st.PutHold(ctx, h); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = ownership.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if got, ok, err := st.GetHold(ctx, "vm-1"); err != nil || !ok || got != h {
		t.Fatalf("hold = %+v %v %v", got, ok, err)
	}
}
