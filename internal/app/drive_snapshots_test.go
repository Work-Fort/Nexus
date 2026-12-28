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
	"github.com/Work-Fort/Nexus/internal/infra"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

// The agent "me" may change its own drives; "backup" administers the
// snapshots of drives tagged "state"; "drives" may change every drive but
// start no VM; "root" holds "*".
const driveSnapshotPolicy = `{"nexus": [
	{"principals": ["me"], "capabilities": ["drive:create", "vm:launch"], "vm_scope": {"owner": "self"}},
	{"principals": ["reader"], "capabilities": ["vm:exec"], "vm_scope": {"tags": ["state"]}},
	{"principals": ["backup"], "capabilities": ["drive:snapshot-admin"], "vm_scope": {"tags": ["state"]}},
	{"principals": ["drives"], "capabilities": ["drive:create"]},
	{"principals": ["root"], "capabilities": ["*"]}
]}`

var snapClockStart = time.Date(2026, 12, 23, 3, 0, 0, 0, time.UTC)

type driveSnapEnv struct {
	svc   *app.VMService
	store infra.Store
	fs    *fakeStorage
	now   *time.Time
}

func newDriveSnapEnv(t *testing.T) driveSnapEnv {
	t.Helper()
	pe, err := auth.ParsePolicy([]byte(driveSnapshotPolicy))
	if err != nil {
		t.Fatal(err)
	}
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	fs := newFakeStorage()
	now := snapClockStart
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(store, fs), app.WithDriveSnapshotStore(store), app.WithDriveSnapshotScheduleStore(store),
		app.WithStopClock(func() time.Time { return now }, func(time.Duration, func()) func() { return func() {} }))
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
	return driveSnapEnv{svc: svc, store: store, fs: fs, now: &now}
}

// drive stores a drive owned by owner and its volume.
func (e driveSnapEnv) drive(t *testing.T, name, owner string, tags ...string) *domain.Drive {
	t.Helper()
	d := &domain.Drive{ID: "id-" + name, Name: name, Owner: owner, Tags: tags,
		SizeBytes: 1 << 20, MountPath: "/mnt/" + name, CreatedAt: snapClockStart}
	if err := e.store.CreateDrive(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	e.fs.volumes[name] = true
	return d
}

func TestDriveSnapshotCreateListGet(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")
	e.drive(t, "other", "someone")

	snap, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state", ExpiresIn: 72 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if snap.Name != "manual-261223-030000" || snap.Kind != domain.DriveSnapshotManual || snap.CreatedBy != "me" ||
		snap.Owner != "me" || !slices.Equal(snap.Tags, []string{"state"}) || snap.SizeBytes != 1<<20 {
		t.Fatalf("snapshot = %+v", snap)
	}
	if snap.ExpiresAt == nil || !snap.ExpiresAt.Equal(snapClockStart.Add(72*time.Hour)) {
		t.Fatalf("expires_at = %v", snap.ExpiresAt)
	}
	if _, ok := e.fs.snapshots[".drive-snapshots/id-state/"+snap.ID]; !ok {
		t.Fatalf("no snapshot on disk: %v", e.fs.calls)
	}
	// Names are unique per drive.
	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state", Name: snap.Name}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("duplicate name: err = %v", err)
	}
	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state", Name: "Bad Name"}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("bad name: err = %v", err)
	}

	// Out of scope: someone else's drive.
	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "other"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("snapshot of another's drive: err = %v", err)
	}
	// vm:exec reads but can't take one.
	if _, err := e.svc.CreateDriveSnapshot(asCaller("reader"), app.CreateDriveSnapshotParams{DriveRef: "state"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("snapshot with vm:exec only: err = %v", err)
	}
	if _, err := e.svc.CreateDriveSnapshot(asCaller("root"), app.CreateDriveSnapshotParams{DriveRef: "other", Name: "root-copy"}); err != nil {
		t.Fatal(err)
	}

	// Lists are filtered, not refused.
	for caller, want := range map[string]int{"me": 1, "reader": 1, "root": 2, "backup": 0} {
		got, err := e.svc.ListDriveSnapshots(asCaller(caller), "", false)
		if err != nil || len(got) != want {
			t.Errorf("%s lists %d snapshots (%v), want %d", caller, len(got), err, want)
		}
	}
	if got, _ := e.svc.ListDriveSnapshots(asCaller("root"), "other", false); len(got) != 1 || got[0].Name != "root-copy" {
		t.Errorf("list of drive other = %+v", got)
	}
	if _, err := e.svc.GetDriveSnapshot(asCaller("reader"), snap.ID); err != nil {
		t.Errorf("reader can't get the snapshot: %v", err)
	}
	if _, err := e.svc.GetDriveSnapshot(asCaller("backup"), snap.ID); !errors.Is(err, domain.ErrForbidden) {
		t.Errorf("get without a read capability: err = %v", err)
	}
}

// The agent that took a snapshot can't delete it or change its expiry: only
// drive:snapshot-admin can (rule 4).
func TestDriveSnapshotAdminOnlyDeleteAndExpire(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")
	e.drive(t, "scratch", "me")
	snap, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"})
	if err != nil {
		t.Fatal(err)
	}
	scratch, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "scratch"})
	if err != nil {
		t.Fatal(err)
	}

	if err := e.svc.DeleteDriveSnapshot(asCaller("me"), snap.ID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("owner deletes its snapshot: err = %v", err)
	}
	never := time.Now()
	if _, err := e.svc.SetDriveSnapshotExpiry(asCaller("me"), snap.ID, &never); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("owner changes expiry: err = %v", err)
	}
	// backup's scope covers tagged "state" drives only.
	if err := e.svc.DeleteDriveSnapshot(asCaller("backup"), scratch.ID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("admin outside its scope: err = %v", err)
	}

	at := snapClockStart.Add(240 * time.Hour)
	got, err := e.svc.SetDriveSnapshotExpiry(asCaller("backup"), snap.ID, &at)
	if err != nil || got.ExpiresAt == nil || !got.ExpiresAt.Equal(at) {
		t.Fatalf("set expiry: %+v, %v", got, err)
	}
	if got, err = e.svc.SetDriveSnapshotExpiry(asCaller("backup"), snap.ID, nil); err != nil || got.ExpiresAt != nil {
		t.Fatalf("clear expiry: %+v, %v", got, err)
	}

	*e.now = snapClockStart.Add(time.Hour)
	if err := e.svc.DeleteDriveSnapshot(asCaller("backup"), snap.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.fs.snapshots[".drive-snapshots/id-state/"+snap.ID]; ok {
		t.Fatal("snapshot data kept")
	}
	// A tombstone stays, listed with deleted.
	tomb, err := e.svc.GetDriveSnapshot(asCaller("me"), snap.ID)
	if err != nil || !tomb.Deleted() || tomb.DeletedBy != "backup" || tomb.DeleteReason != domain.DriveSnapshotDeletedByAdmin ||
		!tomb.DeletedAt.Equal(*e.now) {
		t.Fatalf("tombstone = %+v, %v", tomb, err)
	}
	if got, _ := e.svc.ListDriveSnapshots(asCaller("me"), "state", true); len(got) != 1 {
		t.Fatalf("deleted list = %+v", got)
	}
	if err := e.svc.DeleteDriveSnapshot(asCaller("backup"), snap.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("delete twice: err = %v", err)
	}
	if _, err := e.svc.RestoreDriveSnapshot(asCaller("me"), app.RestoreDriveSnapshotParams{SnapshotID: snap.ID, Name: "back"}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("restore a tombstone: err = %v", err)
	}

	// Tombstones go after 90 days.
	*e.now = e.now.Add(domain.DriveSnapshotTombstoneTTL + time.Second)
	if n, err := e.svc.PurgeDriveSnapshotTombstones(context.Background()); err != nil || n != 1 {
		t.Fatalf("purge = %d, %v", n, err)
	}
}

func TestDriveSnapshotRestoreAsNewDrive(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")
	e.drive(t, "other", "someone")
	snap, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"})
	if err != nil {
		t.Fatal(err)
	}
	d, err := e.svc.RestoreDriveSnapshot(asCaller("me"), app.RestoreDriveSnapshotParams{SnapshotID: snap.ID, Name: "state-copy"})
	if err != nil {
		t.Fatal(err)
	}
	if d.Owner != "me" || d.SizeBytes != 1<<20 || d.MountPath != "/mnt/state" || len(d.Tags) != 0 {
		t.Fatalf("restored drive = %+v", d)
	}
	if !e.fs.volumes["state-copy"] || !slices.Contains(e.fs.calls, "SetVolumeQuota:state-copy=1048576") {
		t.Fatalf("calls = %v", e.fs.calls)
	}
	if _, err := e.svc.RestoreDriveSnapshot(asCaller("me"), app.RestoreDriveSnapshotParams{SnapshotID: snap.ID, Name: "state-copy"}); !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("existing name: err = %v", err)
	}
	// The new drive must lie in the caller's scope.
	if _, err := e.svc.RestoreDriveSnapshot(asCaller("me"), app.RestoreDriveSnapshotParams{SnapshotID: snap.ID, Name: "gift", Owner: "someone"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("restore for someone else: err = %v", err)
	}
	// Restoring needs drive:create on the source drive.
	rootSnap, err := e.svc.CreateDriveSnapshot(asCaller("root"), app.CreateDriveSnapshotParams{DriveRef: "other"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RestoreDriveSnapshot(asCaller("me"), app.RestoreDriveSnapshotParams{SnapshotID: rootSnap.ID, Name: "stolen"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("restore another's snapshot: err = %v", err)
	}
}

// Deleting a drive keeps its snapshots, with a pre-delete snapshot when it
// had any (rule 3), and they stay restorable by the recorded owner.
func TestDriveSnapshotsOutliveTheirDrive(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")
	snap, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"})
	if err != nil {
		t.Fatal(err)
	}
	*e.now = snapClockStart.Add(time.Minute)
	if err := e.svc.DeleteDrive(asCaller("me"), "state"); err != nil {
		t.Fatal(err)
	}
	if e.fs.volumes["state"] {
		t.Fatal("drive volume kept")
	}
	snaps, err := e.svc.ListDriveSnapshots(asCaller("me"), "state", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(snaps) != 2 {
		t.Fatalf("snapshots after deletion = %+v", snaps)
	}
	pre := snaps[0]
	if pre.Kind != domain.DriveSnapshotPreDelete || pre.Name != "pre-delete-261223-030100" || pre.ExpiresAt != nil ||
		!pre.DriveDeleted || pre.CreatedBy != "me" {
		t.Fatalf("pre-delete snapshot = %+v", pre)
	}
	if snaps[1].ID != snap.ID || !snaps[1].DriveDeleted {
		t.Fatalf("manual snapshot = %+v", snaps[1])
	}
	// The agent still can't delete them, even with its drive gone.
	if err := e.svc.DeleteDriveSnapshot(asCaller("me"), pre.ID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("agent deletes the pre-delete snapshot: err = %v", err)
	}
	// Restore needs a mount path once the drive is gone, and uses the recorded size.
	if _, err := e.svc.RestoreDriveSnapshot(asCaller("me"), app.RestoreDriveSnapshotParams{SnapshotID: pre.ID, Name: "state"}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("restore without mount path: err = %v", err)
	}
	d, err := e.svc.RestoreDriveSnapshot(asCaller("me"), app.RestoreDriveSnapshotParams{SnapshotID: pre.ID, Name: "state", MountPath: "/state"})
	if err != nil {
		t.Fatal(err)
	}
	if d.SizeBytes != 1<<20 || d.Owner != "me" {
		t.Fatalf("restored = %+v", d)
	}
	// The new drive named "state" is not the deleted one: its snapshots
	// list by the old drive's ID.
	if got, _ := e.svc.ListDriveSnapshots(asCaller("me"), "state", false); len(got) != 0 {
		t.Fatalf("new drive lists the old one's snapshots: %+v", got)
	}
	if got, _ := e.svc.ListDriveSnapshots(asCaller("me"), "id-state", false); len(got) != 2 {
		t.Fatalf("by old drive ID = %+v", got)
	}
	// The snapshot admin still reaches them by the recorded tags.
	if err := e.svc.DeleteDriveSnapshot(asCaller("backup"), snap.ID); err != nil {
		t.Fatalf("admin delete after drive deletion: %v", err)
	}
}

// Drives that have no snapshots get no pre-delete snapshot.
func TestDriveDeleteWithoutSnapshotsTakesNone(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "worker", "me")
	if err := e.svc.DeleteDrive(asCaller("me"), "worker"); err != nil {
		t.Fatal(err)
	}
	for _, c := range e.fs.calls {
		if strings.HasPrefix(c, "SnapshotDrive") {
			t.Fatalf("snapshot taken: %v", e.fs.calls)
		}
	}
	if got, _ := e.svc.ListDriveSnapshots(asCaller("root"), "", false); len(got) != 0 {
		t.Fatalf("snapshots = %+v", got)
	}
}

// A failed pre-delete snapshot stops the deletion.
func TestDriveDeleteStopsWhenPreDeleteFails(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me")
	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"}); err != nil {
		t.Fatal(err)
	}
	e.fs.failOn = "SnapshotDrive"
	if err := e.svc.DeleteDrive(asCaller("me"), "state"); err == nil {
		t.Fatal("drive deleted without its pre-delete snapshot")
	}
	if !e.fs.volumes["state"] {
		t.Fatal("drive volume removed")
	}
	if _, err := e.store.GetDrive(context.Background(), "id-state"); err != nil {
		t.Fatalf("drive record: %v", err)
	}
}

// A failed record removes the snapshot it was for.
func TestDriveSnapshotStorageRefusal(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me")
	e.fs.failOn = "SnapshotDrive"
	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"}); err == nil {
		t.Fatal("snapshot recorded although storage failed")
	}
	if got, _ := e.svc.ListDriveSnapshots(asCaller("me"), "", false); len(got) != 0 {
		t.Fatalf("snapshots = %+v", got)
	}
}

// A cold drive is staged back for its manual and pre-delete snapshots, and
// its cold stream still goes with the drive.
func TestDriveSnapshotsOfColdDrive(t *testing.T) {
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
	offload := func() {
		t.Helper()
		if n := svc.TierIdleDrives(ctx, later()); n != 1 {
			t.Fatalf("offloaded %d, want 1", n)
		}
	}
	offload()
	if _, err := svc.CreateDriveSnapshot(ctx, app.CreateDriveSnapshotParams{DriveRef: "data", Name: "one"}); err != nil {
		t.Fatalf("snapshot of a cold drive: %v", err)
	}
	offload()
	if err := svc.DeleteDrive(ctx, d.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	got, err := svc.ListDriveSnapshots(ctx, d.ID, false)
	if err != nil || len(got) != 2 || got[0].Kind != domain.DriveSnapshotPreDelete {
		t.Fatalf("snapshots = %+v, %v", got, err)
	}
	if st.has("data") {
		t.Fatal("hot volume left after delete")
	}
	if ok, _ := cold.Exists(ctx, d.ID); ok {
		t.Fatal("cold stream left after delete")
	}
	if !st.has(".drive-snapshots/" + d.ID + "/" + got[0].ID) {
		t.Fatal("pre-delete snapshot data missing")
	}
}
