// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// snapEnv returns a quota-free environment holding the VM "vm-src" in the
// given state, with no drives or snapshots.
func snapEnv(t *testing.T, state domain.VMState) (quotaEnv, context.Context) {
	t.Helper()
	e := newQuotaEnv(t, 5)
	e.openGate()
	if err := e.store.Create(context.Background(), &domain.VM{
		ID: "vm-src", Name: "src", State: state, Image: "alpine:latest",
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
	}); err != nil {
		t.Fatal(err)
	}
	return e, e.loopback
}

// seedSnap records snapshot metadata created at the given offset.
func seedSnap(t *testing.T, e quotaEnv, name string, age time.Duration) {
	t.Helper()
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := e.store.CreateSnapshot(context.Background(), &domain.Snapshot{
		ID: "snap-" + name, VMID: "vm-src", Name: name, CreatedAt: base.Add(age),
	}); err != nil {
		t.Fatal(err)
	}
}

func snapNames(t *testing.T, e quotaEnv, ctx context.Context) []string {
	t.Helper()
	snaps, err := e.svc.ListSnapshots(ctx, "src")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range snaps {
		names = append(names, s.Name)
	}
	slices.Sort(names)
	return names
}

func TestCreateSnapshotRunningVMFails(t *testing.T) {
	e, ctx := snapEnv(t, domain.VMStateRunning)
	_, err := e.svc.CreateSnapshot(ctx, "src", "s1")
	if !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("err = %v, want ErrInvalidState", err)
	}
	if len(e.runtime.snapshotCalls) != 0 {
		t.Errorf("SnapshotRootfs called on a running VM: %v", e.runtime.snapshotCalls)
	}
	if names := snapNames(t, e, ctx); len(names) != 0 {
		t.Errorf("snapshots = %v, want none", names)
	}
}

func TestCreateSnapshotStoppedVM(t *testing.T) {
	e, ctx := snapEnv(t, domain.VMStateStopped)
	if _, err := e.svc.CreateSnapshot(ctx, "src", "s1"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(e.runtime.snapshotCalls, []string{"vm-src@s1"}) {
		t.Errorf("SnapshotRootfs calls = %v", e.runtime.snapshotCalls)
	}
}

// With snapshots configured, a running VM used to be exported through a
// temporary snapshot, which corrupted or lost its rootfs.
func TestExportRunningVMFailsWithSnapshots(t *testing.T) {
	e, ctx := snapEnv(t, domain.VMStateRunning)
	var buf bytes.Buffer
	err := e.svc.ExportVM(ctx, "src", false, &buf)
	if !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("err = %v, want ErrInvalidState", err)
	}
	if len(e.runtime.snapshotCalls) != 0 {
		t.Errorf("SnapshotRootfs called: %v", e.runtime.snapshotCalls)
	}
	if len(e.runtime.deleteSnapCalls) != 0 {
		t.Errorf("DeleteRootfsSnapshot called: %v", e.runtime.deleteSnapCalls)
	}
	if names := snapNames(t, e, ctx); len(names) != 0 {
		t.Errorf("snapshots = %v, want none", names)
	}
	if buf.Len() != 0 {
		t.Errorf("wrote %d bytes for a refused export", buf.Len())
	}
}

func TestDeleteSnapshotRootfsErrors(t *testing.T) {
	errBoom := errors.New("boom")
	for name, tc := range map[string]struct {
		rtErr    error
		wantErr  error
		wantKept bool
	}{
		"not found": {},
		"in use":    {rtErr: fmt.Errorf("remove: %w", domain.ErrSnapshotInUse)},
		"unexpected": {
			rtErr: errBoom, wantErr: errBoom, wantKept: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, ctx := snapEnv(t, domain.VMStateStopped)
			seedSnap(t, e, "s1", 0)
			e.runtime.deleteSnapErr = tc.rtErr

			err := e.svc.DeleteSnapshot(ctx, "src", "s1")
			if tc.wantErr == nil && err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if !slices.Equal(e.runtime.deleteSnapCalls, []string{"vm-src@s1"}) {
				t.Errorf("DeleteRootfsSnapshot calls = %v", e.runtime.deleteSnapCalls)
			}
			kept := len(snapNames(t, e, ctx)) == 1
			if kept != tc.wantKept {
				t.Errorf("metadata kept = %v, want %v", kept, tc.wantKept)
			}
		})
	}
}

// Deleting a middle snapshot leaves its layer in containerd (the newer
// snapshot builds on it) but removes the record.
func TestDeleteSnapshotWithChildrenKeepsLayer(t *testing.T) {
	e, ctx := snapEnv(t, domain.VMStateStopped)
	e.runtime.rootfsSnaps = map[string]string{"vm-src-snap": ""}
	for _, n := range []string{"s1", "s2"} {
		if _, err := e.svc.CreateSnapshot(ctx, "src", n); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.svc.DeleteSnapshot(ctx, "src", "s1"); err != nil {
		t.Fatalf("DeleteSnapshot: %v", err)
	}
	if names := snapNames(t, e, ctx); !slices.Equal(names, []string{"s2"}) {
		t.Errorf("snapshots = %v, want [s2]", names)
	}
	if _, ok := e.runtime.rootfsSnaps["vm-src@s1"]; !ok {
		t.Error("parent layer removed while a child still builds on it")
	}
}

func TestDeleteVMRemovesSnapshotChain(t *testing.T) {
	e, ctx := snapEnv(t, domain.VMStateStopped)
	// image <- s1 <- s2 <- s3 <- active, plus an unrecorded ancestor left by
	// an earlier DeleteSnapshot under s1, and an unrelated VM's snapshot.
	e.runtime.rootfsSnaps = map[string]string{
		"vm-src@orphan": "",
		"vm-src@s1":     "vm-src@orphan",
		"vm-src@s2":     "vm-src@s1",
		"vm-src@s3":     "vm-src@s2",
		"vm-src-snap":   "vm-src@s3",
		"vm-other@x":    "",
	}
	// Recorded out of order to prove DeleteVM sorts newest first.
	seedSnap(t, e, "s2", 2*time.Minute)
	seedSnap(t, e, "s1", time.Minute)
	seedSnap(t, e, "s3", 3*time.Minute)

	if err := e.svc.DeleteVM(ctx, "src"); err != nil {
		t.Fatal(err)
	}
	want := []string{"vm-src@s3", "vm-src@s2", "vm-src@s1"}
	if !slices.Equal(e.runtime.deleteSnapCalls, want) {
		t.Errorf("DeleteRootfsSnapshot calls = %v, want %v", e.runtime.deleteSnapCalls, want)
	}
	if !slices.Equal(e.runtime.cleanupCalls, []string{"vm-src"}) {
		t.Errorf("CleanupRootfsSnapshots calls = %v", e.runtime.cleanupCalls)
	}
	left := slices.Sorted(maps.Keys(e.runtime.rootfsSnaps))
	if !slices.Equal(left, []string{"vm-other@x"}) {
		t.Errorf("snapshots left = %v, want only the other VM's", left)
	}
}

// A clone built on one of the VM's snapshots keeps that snapshot and its
// ancestors; the rest of the chain is still reclaimed.
func TestDeleteVMKeepsSnapshotsUsedByClone(t *testing.T) {
	e, ctx := snapEnv(t, domain.VMStateStopped)
	e.runtime.rootfsSnaps = map[string]string{
		"vm-src@s1":     "",
		"vm-src@s2":     "vm-src@s1",
		"vm-src@s3":     "vm-src@s2",
		"vm-src-snap":   "vm-src@s3",
		"vm-clone-snap": "vm-src@s1",
	}
	seedSnap(t, e, "s1", time.Minute)
	seedSnap(t, e, "s2", 2*time.Minute)
	seedSnap(t, e, "s3", 3*time.Minute)

	if err := e.svc.DeleteVM(ctx, "src"); err != nil {
		t.Fatal(err)
	}
	left := slices.Sorted(maps.Keys(e.runtime.rootfsSnaps))
	if !slices.Equal(left, []string{"vm-clone-snap", "vm-src@s1"}) {
		t.Errorf("snapshots left = %v, want the clone and its base", left)
	}
}
