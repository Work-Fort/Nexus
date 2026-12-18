// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

var errQuota = errors.New("quota helper failed")

func (e quotaEnv) wantVolumeCalls(t *testing.T, want ...string) {
	t.Helper()
	e.volumes.mu.Lock()
	defer e.volumes.mu.Unlock()
	if !slices.Equal(e.volumes.calls, want) {
		t.Errorf("volume calls = %q, want %q", e.volumes.calls, want)
	}
}

func TestCloneSnapshotLimitsClonedDrives(t *testing.T) {
	e := newQuotaEnv(t, 5)
	e.openGate()
	e.seedVM(t, "src", "agent-a", 0, 1<<20)
	if _, err := e.svc.CloneSnapshot(e.agent, "src", "s", "copy"); err != nil {
		t.Fatal(err)
	}
	// Cloned, never restored: restoring replaces a volume that must exist.
	e.wantVolumeCalls(t, "clone copy-src-d", "quota copy-src-d=1048576")
}

func TestCloneSnapshotQuotaFailureRollsBack(t *testing.T) {
	e := newQuotaEnv(t, 5)
	e.openGate()
	e.seedVM(t, "src", "agent-a", 0, 1<<20)
	e.volumes.quotaErr = errQuota
	e.runtime.ops()
	if _, err := e.svc.CloneSnapshot(e.agent, "src", "s", "copy"); !errors.Is(err, errQuota) {
		t.Fatalf("err = %v, want the quota error", err)
	}
	e.wantVolumeCalls(t, "clone copy-src-d", "quota copy-src-d=1048576", "delete copy-src-d")
	if vms, drives := e.counts(t); vms != 1 || drives != 1 {
		t.Errorf("records = %d VMs, %d drives; want only the source", vms, drives)
	}
	if got := e.runtime.ops(); !slices.Contains(got, "delete") {
		t.Errorf("runtime ops = %v, want the clone's container deleted", got)
	}
}

func TestRestoreSnapshotLimitsRestoredDrives(t *testing.T) {
	e := newQuotaEnv(t, 5)
	e.openGate()
	e.seedVM(t, "src", "agent-a", 0, 1<<20)
	if err := e.svc.RestoreSnapshot(e.agent, "src", "s"); err != nil {
		t.Fatal(err)
	}
	e.wantVolumeCalls(t, "restore src-d", "quota src-d=1048576")

	// The old volume is gone by now, so a failure must not remove the new one.
	e.volumes.calls, e.volumes.quotaErr = nil, errQuota
	if err := e.svc.RestoreSnapshot(e.agent, "src", "s"); !errors.Is(err, errQuota) {
		t.Fatalf("err = %v, want the quota error", err)
	}
	e.wantVolumeCalls(t, "restore src-d", "quota src-d=1048576")

	// Nor may a caller giving up leave it unlimited.
	e.volumes.calls, e.volumes.quotaErr = nil, nil
	ctx, cancel := context.WithCancel(e.agent)
	defer cancel()
	e.volumes.restored = cancel
	if err := e.svc.RestoreSnapshot(ctx, "src", "s"); err != nil {
		t.Fatalf("restore with a caller that gave up: %v", err)
	}
}

func TestImportVMLimitsReceivedDrives(t *testing.T) {
	manifest := app.ExportManifest{Drives: []app.ManifestDrive{drive("data", "1Mi")}}

	e := newQuotaEnv(t, 5)
	e.openGate()
	if _, err := e.svc.ImportVM(e.agent, archive(t, manifest, 16), false); err != nil {
		t.Fatal(err)
	}
	e.wantVolumeCalls(t, "receive data max=1048576", "quota data=1048576")

	e = newQuotaEnv(t, 5)
	e.openGate()
	e.volumes.quotaErr = errQuota
	_, err := e.svc.ImportVM(e.agent, archive(t, manifest, 16), false)
	if !errors.Is(err, errQuota) {
		t.Fatalf("err = %v, want the quota error", err)
	}
	e.wantVolumeCalls(t, "receive data max=1048576", "quota data=1048576", "delete data")
	if vms, drives := e.counts(t); vms != 0 || drives != 0 {
		t.Errorf("records = %d VMs, %d drives after rollback", vms, drives)
	}
}

func TestCloneDriveQuotaFailureRollsBack(t *testing.T) {
	svc, fs, _, cleanup := newCloneTestSvc(t)
	defer cleanup()
	ctx := context.Background()
	if _, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "src", Size: "1Mi", MountPath: "/s"}); err != nil {
		t.Fatal(err)
	}
	fs.failOn = "SetVolumeQuota"
	if _, err := svc.CloneDrive(ctx, app.CloneDriveParams{SourceVolumeRef: "src", Name: "dst"}); err == nil {
		t.Fatal("CloneDrive succeeded, want the quota error")
	}
	if fs.volumes["dst"] || len(fs.snapshots) != 0 {
		t.Errorf("volumes %v, snapshots %v; want the clone and snapshot removed", fs.volumes, fs.snapshots)
	}
	if _, err := svc.GetDrive(ctx, "dst"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("drive record: err = %v, want ErrNotFound", err)
	}
}
