// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

// vm stores a VM owned by owner in state.
func (e driveSnapEnv) vm(t *testing.T, name, owner string, state domain.VMState) *domain.VM {
	t.Helper()
	vm := &domain.VM{
		ID: "vm-" + name, Name: name, Owner: owner, State: state, Image: "alpine:latest",
		Runtime: "io.containerd.runc.v2", CreatedAt: snapClockStart,
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
	}
	if err := e.store.Create(context.Background(), vm); err != nil {
		t.Fatal(err)
	}
	return vm
}

func (e driveSnapEnv) attach(t *testing.T, d *domain.Drive, vm *domain.VM, readOnly bool) {
	t.Helper()
	if err := e.store.AttachDrive(context.Background(), d.ID, vm.ID, readOnly); err != nil {
		t.Fatal(err)
	}
}

// callsFrom returns the storage calls made since mark.
func (e driveSnapEnv) callsFrom(mark int) []string { return e.fs.calls[mark:] }

// Rolling back takes a pre-rollback snapshot first, then replaces the volume
// and limits it again; newer snapshots stay (rule 10).
func TestDriveSnapshotRollback(t *testing.T) {
	e := newDriveSnapEnv(t)
	d := e.drive(t, "state", "me", "state")
	e.attach(t, d, e.vm(t, "box", "me", domain.VMStateStopped), false)
	old, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state", Name: "old"})
	if err != nil {
		t.Fatal(err)
	}
	newer, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state", Name: "newer"})
	if err != nil {
		t.Fatal(err)
	}
	*e.now = snapClockStart.Add(time.Hour)
	mark := len(e.fs.calls)

	got, pre, err := e.svc.RollbackDriveSnapshot(asCaller("me"), old.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != d.ID {
		t.Fatalf("drive = %+v", got)
	}
	wantExpiry := e.now.Add(7 * 24 * time.Hour)
	if pre.Kind != domain.DriveSnapshotPreRollback || pre.Name != "rollback-261223-040000" || pre.CreatedBy != "me" ||
		pre.ExpiresAt == nil || !pre.ExpiresAt.Equal(wantExpiry) {
		t.Fatalf("pre-rollback snapshot = %+v", pre)
	}
	want := []string{
		"SnapshotDrive:state->id-state/" + pre.ID,
		"RollbackFromDriveSnapshot:id-state/" + old.ID + "->state",
		"SetVolumeQuota:state=1048576",
	}
	if calls := e.callsFrom(mark); !slices.Equal(calls, want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}
	snaps, err := e.svc.ListDriveSnapshots(asCaller("me"), "state", false)
	if err != nil || len(snaps) != 3 {
		t.Fatalf("snapshots = %+v, %v", snaps, err)
	}
	for _, id := range []string{old.ID, newer.ID, pre.ID} {
		if !slices.ContainsFunc(snaps, func(s *domain.DriveSnapshot) bool { return s.ID == id }) {
			t.Errorf("snapshot %s gone after rollback", id)
		}
	}

	// A second rollback in the same second gets a name of its own.
	_, pre2, err := e.svc.RollbackDriveSnapshot(asCaller("me"), newer.ID)
	if err != nil {
		t.Fatal(err)
	}
	if pre2.Name != "rollback-261223-040000-2" {
		t.Fatalf("second pre-rollback name = %q", pre2.Name)
	}
	// The agent can't delete its pre-rollback snapshots either.
	if err := e.svc.DeleteDriveSnapshot(asCaller("me"), pre.ID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("agent deletes the pre-rollback snapshot: err = %v", err)
	}
}

// A pre-rollback snapshot is kept for the longest max_age of the enabled
// schedules matching the drive when that is more than 7 days (rule 8).
func TestDriveSnapshotRollbackExpiryFollowsSchedules(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")
	e.drive(t, "other", "someone")
	short := hourly("short")
	short.Drive, short.MaxAge = ptr("state"), ptr(48*time.Hour)
	e.schedule(t, short)
	long := hourly("long")
	long.Tags, long.MaxAge = ptr([]string{"state"}), ptr(30*24*time.Hour)
	e.schedule(t, long)
	paused := hourly("paused")
	paused.Drive, paused.MaxAge, paused.Enabled = ptr("state"), ptr(90*24*time.Hour), ptr(false)
	e.schedule(t, paused)
	unrelated := hourly("unrelated")
	unrelated.Drive, unrelated.MaxAge = ptr("other"), ptr(60*24*time.Hour)
	e.schedule(t, unrelated)

	old, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state", Name: "old"})
	if err != nil {
		t.Fatal(err)
	}
	_, pre, err := e.svc.RollbackDriveSnapshot(asCaller("me"), old.ID)
	if err != nil {
		t.Fatal(err)
	}
	if want := e.now.Add(30 * 24 * time.Hour); pre.ExpiresAt == nil || !pre.ExpiresAt.Equal(want) {
		t.Fatalf("pre-rollback expiry = %v, want %v", pre.ExpiresAt, want)
	}
}

// Every VM the drive is attached to must be stopped; nothing changes
// otherwise.
func TestDriveSnapshotRollbackNeedsStoppedVMs(t *testing.T) {
	e := newDriveSnapEnv(t)
	d := e.drive(t, "state", "me")
	e.attach(t, d, e.vm(t, "box", "me", domain.VMStateStopped), true)
	e.attach(t, d, e.vm(t, "live", "me", domain.VMStateRunning), true)
	snap, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"})
	if err != nil {
		t.Fatal(err)
	}
	mark := len(e.fs.calls)
	_, _, err = e.svc.RollbackDriveSnapshot(asCaller("me"), snap.ID)
	if !errors.Is(err, domain.ErrInvalidState) || !strings.Contains(err.Error(), "live") {
		t.Fatalf("err = %v", err)
	}
	if calls := e.callsFrom(mark); len(calls) != 0 {
		t.Fatalf("storage changed: %v", calls)
	}
	if n, _ := e.store.CountDriveSnapshots(context.Background(), d.ID); n != 1 {
		t.Fatalf("snapshots = %d, want 1 (no pre-rollback)", n)
	}
}

// The VMs the drive is attached to stay locked while it is rolled back, so
// none can start meanwhile.
func TestDriveSnapshotRollbackLocksVMs(t *testing.T) {
	e := newDriveSnapEnv(t)
	d := e.drive(t, "state", "me")
	box := e.vm(t, "box", "me", domain.VMStateStopped)
	e.attach(t, d, box, false)
	snap, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"})
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	// During the rollback the VM's lock is held: taking it with a cancelled
	// context can only fail.
	held := false
	e.fs.onRollback = func() {
		if unlock, err := e.svc.LockVM(cancelled, box.ID); err == nil {
			unlock()
		} else {
			held = true
		}
	}
	if _, _, err := e.svc.RollbackDriveSnapshot(asCaller("me"), snap.ID); err != nil {
		t.Fatal(err)
	}
	if !held {
		t.Fatal("VM not locked during the rollback")
	}
	// And released afterwards (this waits only if it was not).
	free, cancelFree := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelFree()
	unlock, err := e.svc.LockVM(free, box.ID)
	if err != nil {
		t.Fatalf("VM still locked after the rollback: %v", err)
	}
	unlock()
}

// Rolling back needs drive:create on the drive and vm:launch on every VM it
// is attached to (rule 4).
func TestDriveSnapshotRollbackAuthorization(t *testing.T) {
	e := newDriveSnapEnv(t)
	mine := e.drive(t, "state", "me")
	theirs := e.drive(t, "theirs", "someone")
	snap, err := e.svc.CreateDriveSnapshot(asCaller("root"), app.CreateDriveSnapshotParams{DriveRef: "state"})
	if err != nil {
		t.Fatal(err)
	}
	theirSnap, err := e.svc.CreateDriveSnapshot(asCaller("root"), app.CreateDriveSnapshotParams{DriveRef: "theirs"})
	if err != nil {
		t.Fatal(err)
	}
	// Outside the caller's drive:create scope.
	if _, _, err := e.svc.RollbackDriveSnapshot(asCaller("me"), theirSnap.ID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("another's drive: err = %v", err)
	}
	// vm:exec reads the snapshot but can't roll back.
	if _, _, err := e.svc.RollbackDriveSnapshot(asCaller("reader"), snap.ID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("vm:exec only: err = %v", err)
	}
	// drive:create alone rolls back an unattached drive...
	if _, _, err := e.svc.RollbackDriveSnapshot(asCaller("drives"), theirSnap.ID); err != nil {
		t.Fatalf("unattached drive with drive:create: %v", err)
	}
	// ...but not one attached to a VM it may not launch.
	e.attach(t, theirs, e.vm(t, "their-box", "someone", domain.VMStateStopped), false)
	if _, _, err := e.svc.RollbackDriveSnapshot(asCaller("drives"), theirSnap.ID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("attached drive without vm:launch: err = %v", err)
	}
	// "me" may change its drive, but not someone else's VM it is attached to.
	e.attach(t, mine, e.vm(t, "shared", "someone", domain.VMStateStopped), true)
	if _, _, err := e.svc.RollbackDriveSnapshot(asCaller("me"), snap.ID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("drive attached to another's VM: err = %v", err)
	}
	if _, _, err := e.svc.RollbackDriveSnapshot(asCaller("root"), snap.ID); err != nil {
		t.Fatalf("root: %v", err)
	}
}

// A deleted drive can't be rolled back (restore it as a new drive), nor
// can a deleted snapshot be rolled back to.
func TestDriveSnapshotRollbackRefusals(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")
	e.drive(t, "gone", "me")
	snap, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"})
	if err != nil {
		t.Fatal(err)
	}
	goneSnap, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "gone"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteDrive(asCaller("me"), "gone"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.RollbackDriveSnapshot(asCaller("me"), goneSnap.ID); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("deleted drive: err = %v", err)
	}
	if err := e.svc.DeleteDriveSnapshot(asCaller("backup"), snap.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.RollbackDriveSnapshot(asCaller("me"), snap.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("deleted snapshot: err = %v", err)
	}
	if _, _, err := e.svc.RollbackDriveSnapshot(asCaller("me"), "nope"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("missing snapshot: err = %v", err)
	}
}

// A failed rollback keeps the pre-rollback snapshot, so the data from before
// is never lost.
func TestDriveSnapshotRollbackStorageFailure(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me")
	snap, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"})
	if err != nil {
		t.Fatal(err)
	}
	*e.now = snapClockStart.Add(time.Second)
	e.fs.failOn = "RollbackFromDriveSnapshot"
	if _, _, err := e.svc.RollbackDriveSnapshot(asCaller("me"), snap.ID); err == nil {
		t.Fatal("rollback reported done although storage failed")
	}
	snaps, _ := e.svc.ListDriveSnapshots(asCaller("me"), "state", false)
	if len(snaps) != 2 || snaps[0].Kind != domain.DriveSnapshotPreRollback {
		t.Fatalf("snapshots = %+v", snaps)
	}
	// A failed pre-rollback snapshot stops the rollback before anything changes.
	e.fs.failOn = "SnapshotDrive"
	mark := len(e.fs.calls)
	if _, _, err := e.svc.RollbackDriveSnapshot(asCaller("me"), snap.ID); err == nil {
		t.Fatal("rollback without a pre-rollback snapshot")
	}
	for _, c := range e.callsFrom(mark) {
		if strings.HasPrefix(c, "RollbackFromDriveSnapshot") {
			t.Fatalf("volume replaced without a pre-rollback snapshot: %v", e.callsFrom(mark))
		}
	}
}

// A cold drive is staged back for its rollback and stays hot.
func TestDriveSnapshotRollbackOfColdDrive(t *testing.T) {
	_, cold := newColdDir(t, false)
	snaps, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { snaps.Close() })
	ds, st := newMockDriveStore(), newTierStorage()
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(ds, st), app.WithDriveSnapshotStore(snaps),
		app.WithColdDrives(app.ColdDriveConfig{Enabled: true, IdleCooldown: testCooldown, MaxConcurrent: 2}, cold))
	ctx := context.Background()
	d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "data", Size: "1Mi", MountPath: "/data"})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := svc.CreateDriveSnapshot(ctx, app.CreateDriveSnapshotParams{DriveRef: "data", Name: "one"})
	if err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	st.vols["data"] = []byte("changed")
	st.mu.Unlock()
	if n := svc.TierIdleDrives(ctx, later()); n != 1 {
		t.Fatalf("offloaded %d, want 1", n)
	}
	got, pre, err := svc.RollbackDriveSnapshot(ctx, snap.ID)
	if err != nil {
		t.Fatalf("rollback of a cold drive: %v", err)
	}
	if got.EffectiveTier() != domain.DriveTierHot {
		t.Fatalf("tier after rollback = %s", got.Tier)
	}
	if stored, _ := ds.GetDrive(ctx, d.ID); stored.EffectiveTier() != domain.DriveTierHot {
		t.Fatalf("stored tier = %s", stored.Tier)
	}
	if ok, _ := cold.Exists(ctx, d.ID); ok {
		t.Fatal("cold stream kept after the drive came back hot")
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if string(st.vols["data"]) != "data of data" {
		t.Fatalf("volume after rollback = %q", st.vols["data"])
	}
	if string(st.vols[".drive-snapshots/"+d.ID+"/"+pre.ID]) != "changed" {
		t.Fatalf("pre-rollback snapshot = %q", st.vols[".drive-snapshots/"+d.ID+"/"+pre.ID])
	}
	if st.quota["data"] != 1<<20 {
		t.Fatalf("quota = %d", st.quota["data"])
	}
}
