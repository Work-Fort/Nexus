// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

// resizeStorage is spaceStorage that measures volumes, as btrfs with quotas.
type resizeStorage struct {
	*spaceStorage
	used         map[string]uint64
	measureErr   error
	inconsistent bool
}

func (s *resizeStorage) MeasureVolumeUsage(_ context.Context, name string) (uint64, error) {
	if s.measureErr != nil {
		return 0, s.measureErr
	}
	return s.used[name], nil
}

func (s *resizeStorage) QuotaInconsistent(context.Context) (bool, error) { return s.inconsistent, nil }

func newResizeEnv(t *testing.T) (driveSnapEnv, *resizeStorage) {
	t.Helper()
	sp := newSpaceStorage()
	rs := &resizeStorage{spaceStorage: sp, used: map[string]uint64{}}
	return newSpaceEnvWith(t, rs, sp), rs
}

func quotaCalls(fs *fakeStorage) []string {
	var out []string
	for _, c := range fs.calls {
		if len(c) > len("SetVolumeQuota:") && c[:len("SetVolumeQuota:")] == "SetVolumeQuota:" {
			out = append(out, c)
		}
	}
	return out
}

// Growing a detached drive moves its quota and records the new size.
func TestResizeDriveGrowDetached(t *testing.T) {
	e, _ := newResizeEnv(t)
	e.drive(t, "data", "me")

	d, err := e.svc.ResizeDrive(asCaller("me"), "data", "4Mi")
	if err != nil {
		t.Fatal(err)
	}
	if d.SizeBytes != 4<<20 {
		t.Fatalf("size = %d", d.SizeBytes)
	}
	if got, _ := e.store.GetDrive(context.Background(), "id-data"); got.SizeBytes != 4<<20 {
		t.Fatalf("stored size = %d", got.SizeBytes)
	}
	if got := quotaCalls(e.fs); !slices.Equal(got, []string{"SetVolumeQuota:data=4194304"}) {
		t.Fatalf("quota calls = %v", got)
	}
}

// A drive attached to a running VM grows without touching the VM.
func TestResizeDriveGrowAttachedRunning(t *testing.T) {
	e, _ := newResizeEnv(t)
	ctx := context.Background()
	e.drive(t, "data", "me")
	if err := e.store.Create(ctx, &domain.VM{
		ID: "vm-box", Name: "box", Owner: "me", State: domain.VMStateRunning, Image: "alpine:latest",
		Runtime: "io.containerd.runc.v2", CreatedAt: time.Now().UTC(),
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.AttachDrive(ctx, "id-data", "vm-box", false); err != nil {
		t.Fatal(err)
	}

	d, err := e.svc.ResizeDrive(asCaller("me"), "data", "3Mi")
	if err != nil {
		t.Fatal(err)
	}
	if d.SizeBytes != 3<<20 || len(d.Attachments) != 1 {
		t.Fatalf("drive = %+v", d)
	}
	vm, _ := e.store.Get(ctx, "vm-box")
	if vm.State != domain.VMStateRunning {
		t.Fatalf("vm state = %s", vm.State)
	}
}

// A drive with a snapshot group gets the group limit recomputed from the new
// size (size + snapshot space, which defaults to the size).
func TestResizeDriveSnapshotGroupLimit(t *testing.T) {
	e, rs := newResizeEnv(t)
	e.drive(t, "state", "me", "state")
	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"}); err != nil {
		t.Fatal(err)
	}
	if g := rs.groups["1/id-state"]; g.LimitBytes != 2<<20 {
		t.Fatalf("group limit before = %d", g.LimitBytes)
	}

	if _, err := e.svc.ResizeDrive(asCaller("me"), "state", "8Mi"); err != nil {
		t.Fatal(err)
	}
	if g := rs.groups["1/id-state"]; g.LimitBytes != 16<<20 {
		t.Fatalf("group limit = %d, want %d", g.LimitBytes, 16<<20)
	}

	rs.used["state"] = 1 << 20
	if _, err := e.svc.ResizeDrive(asCaller("me"), "state", "2Mi"); err != nil {
		t.Fatal(err)
	}
	if g := rs.groups["1/id-state"]; g.LimitBytes != 4<<20 {
		t.Fatalf("group limit after shrink = %d, want %d", g.LimitBytes, 4<<20)
	}
}

// A failure applying the snapshot group limit puts the volume quota back and
// keeps the stored size.
func TestResizeDriveGroupFailureRollsBack(t *testing.T) {
	e, rs := newResizeEnv(t)
	ctx := context.Background()
	e.drive(t, "state", "me", "state")
	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"}); err != nil {
		t.Fatal(err)
	}
	delete(rs.groups, "1/id-state") // LimitSnapshotGroup now fails

	if _, err := e.svc.ResizeDrive(asCaller("me"), "state", "4Mi"); err == nil {
		t.Fatal("resize succeeded")
	}
	if got, _ := e.store.GetDrive(ctx, "id-state"); got.SizeBytes != 1<<20 {
		t.Fatalf("stored size = %d", got.SizeBytes)
	}
	calls := quotaCalls(e.fs)
	if len(calls) < 2 || calls[len(calls)-2] != "SetVolumeQuota:state=4194304" || calls[len(calls)-1] != "SetVolumeQuota:state=1048576" {
		t.Fatalf("quota calls = %v", calls)
	}
}

// Shrinking is allowed when the measured usage fits and refused otherwise, or
// when usage can't be measured or trusted.
func TestResizeDriveShrink(t *testing.T) {
	e, rs := newResizeEnv(t)
	ctx := context.Background()
	e.drive(t, "data", "me")
	if _, err := e.svc.ResizeDrive(asCaller("me"), "data", "8Mi"); err != nil {
		t.Fatal(err)
	}

	rs.used["data"] = 3 << 20
	if _, err := e.svc.ResizeDrive(asCaller("me"), "data", "2Mi"); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("shrink below usage: err = %v", err)
	}
	rs.inconsistent = true
	if _, err := e.svc.ResizeDrive(asCaller("me"), "data", "4Mi"); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("shrink with inconsistent quotas: err = %v", err)
	}
	rs.inconsistent = false
	rs.measureErr = errors.New("unreadable")
	if _, err := e.svc.ResizeDrive(asCaller("me"), "data", "4Mi"); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("shrink unmeasured: err = %v", err)
	}
	if got, _ := e.store.GetDrive(ctx, "id-data"); got.SizeBytes != 8<<20 {
		t.Fatalf("stored size after refused shrinks = %d", got.SizeBytes)
	}
	rs.measureErr = nil

	d, err := e.svc.ResizeDrive(asCaller("me"), "data", "3Mi")
	if err != nil {
		t.Fatal(err)
	}
	if d.SizeBytes != 3<<20 {
		t.Fatalf("size = %d", d.SizeBytes)
	}
}

// A backend that can't measure volumes can't shrink drives.
func TestResizeDriveShrinkUnmeasurableBackend(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "data", "me")
	if _, err := e.svc.ResizeDrive(asCaller("me"), "data", "512Ki"); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("err = %v", err)
	}
	if _, err := e.svc.ResizeDrive(asCaller("me"), "data", "2Mi"); err != nil {
		t.Fatalf("grow: %v", err)
	}
}

// Growth counts against the owner's storage quota (2 GiB for "me"),
// including snapshot space that follows the drive's size.
func TestResizeDriveStorageQuota(t *testing.T) {
	e, _ := newResizeEnv(t)
	e.drive(t, "data", "me")

	if _, err := e.svc.ResizeDrive(asCaller("me"), "data", "3Gi"); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("over quota: err = %v", err)
	}
	if _, err := e.svc.ResizeDrive(asCaller("me"), "data", "2Gi"); err != nil {
		t.Fatalf("at quota: %v", err)
	}

	e.drive(t, "state", "me", "state")
	if _, err := e.svc.ResizeDrive(asCaller("me"), "data", "1Gi"); err != nil {
		t.Fatal(err) // a shrink needs no quota room
	}
	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"}); err != nil {
		t.Fatal(err)
	}
	// 1 GiB + (1 MiB + 1 MiB snapshot space) used; growing state to 511 MiB
	// adds 2*(511-1) MiB, which still fits; to 600 MiB it doesn't.
	if _, err := e.svc.ResizeDrive(asCaller("me"), "state", "600Mi"); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("snapshot space over quota: err = %v", err)
	}
	if _, err := e.svc.ResizeDrive(asCaller("me"), "state", "511Mi"); err != nil {
		t.Fatalf("snapshot space within quota: %v", err)
	}
	// The local host is not bound by policy quotas.
	if _, err := e.svc.ResizeDrive(context.Background(), "data", "8Gi"); err != nil {
		t.Fatalf("loopback: %v", err)
	}
}

// Callers whose vm_scope doesn't cover the drive with drive:create can't
// resize it.
func TestResizeDriveScope(t *testing.T) {
	e, _ := newResizeEnv(t)
	e.drive(t, "theirs", "someone")
	e.drive(t, "state", "me", "state")

	if _, err := e.svc.ResizeDrive(asCaller("me"), "theirs", "2Mi"); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("other owner: err = %v", err)
	}
	if _, err := e.svc.ResizeDrive(asCaller("backup"), "state", "2Mi"); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("snapshot admin without drive:create: err = %v", err)
	}
	if _, err := e.svc.ResizeDrive(asCaller("root"), "theirs", "2Mi"); err != nil {
		t.Fatalf("root: %v", err)
	}
}

// Cold drives can grow but not shrink; bad sizes are refused.
func TestResizeDriveColdAndValidation(t *testing.T) {
	e, _ := newResizeEnv(t)
	ctx := context.Background()
	e.drive(t, "cold", "me")
	if err := e.store.UpdateDriveTier(ctx, "id-cold", domain.DriveTierCold, time.Now()); err != nil {
		t.Fatal(err)
	}
	before := len(quotaCalls(e.fs))
	if _, err := e.svc.ResizeDrive(asCaller("me"), "cold", "512Ki"); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("cold shrink: err = %v", err)
	}
	d, err := e.svc.ResizeDrive(asCaller("me"), "cold", "2Mi")
	if err != nil {
		t.Fatal(err)
	}
	if d.SizeBytes != 2<<20 || len(quotaCalls(e.fs)) != before {
		t.Fatalf("cold grow: size %d, quota calls %v", d.SizeBytes, quotaCalls(e.fs))
	}

	for _, size := range []string{"", "0", "lots"} {
		if _, err := e.svc.ResizeDrive(asCaller("me"), "cold", size); !errors.Is(err, domain.ErrValidation) {
			t.Fatalf("size %q: err = %v", size, err)
		}
	}
}

// Shrinking a drive with a snapshot group needs the group's usage to fit the
// group's new limit, and fails closed when that usage can't be read.
func TestResizeDriveShrinkSnapshotGroupUsage(t *testing.T) {
	e, rs := newResizeEnv(t)
	ctx := context.Background()
	e.drive(t, "state", "me", "state")
	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ResizeDrive(asCaller("me"), "state", "8Mi"); err != nil {
		t.Fatal(err)
	}
	rs.used["state"] = 1 << 20

	// 2Mi gives the group a 4Mi limit; the drive and its snapshots hold 5Mi.
	rs.use("1/id-state", 5<<20)
	if _, err := e.svc.ResizeDrive(asCaller("me"), "state", "2Mi"); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("shrink below group usage: err = %v", err)
	}
	if g := rs.groups["1/id-state"]; g.LimitBytes != 16<<20 {
		t.Fatalf("group limit after refused shrink = %d", g.LimitBytes)
	}

	saved := rs.groups["1/id-state"]
	delete(rs.groups, "1/id-state") // SnapshotUsage now fails
	if _, err := e.svc.ResizeDrive(asCaller("me"), "state", "4Mi"); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("shrink with unreadable group: err = %v", err)
	}
	rs.groups["1/id-state"] = saved
	if got, _ := e.store.GetDrive(ctx, "id-state"); got.SizeBytes != 8<<20 {
		t.Fatalf("stored size after refused shrinks = %d", got.SizeBytes)
	}

	rs.use("1/id-state", 4<<20)
	if _, err := e.svc.ResizeDrive(asCaller("me"), "state", "2Mi"); err != nil {
		t.Fatal(err)
	}
	if g := rs.groups["1/id-state"]; g.LimitBytes != 4<<20 {
		t.Fatalf("group limit = %d", g.LimitBytes)
	}
}
