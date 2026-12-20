// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/log"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/errdefs"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// memSnapshotter keeps snapshots as name -> parent, with containerd's rules: a
// parent must exist on the same snapshotter, and one with children stays.
type memSnapshotter struct {
	snapshots.Snapshotter
	parents map[string]string
	mounts  []mount.Mount
	err     error // returned by Remove and Walk
}

func (f *memSnapshotter) Stat(_ context.Context, key string) (snapshots.Info, error) {
	parent, ok := f.parents[key]
	if !ok {
		return snapshots.Info{}, errdefs.ErrNotFound
	}
	return snapshots.Info{Name: key, Parent: parent}, nil
}

func (f *memSnapshotter) Mounts(_ context.Context, key string) ([]mount.Mount, error) {
	if _, ok := f.parents[key]; !ok {
		return nil, errdefs.ErrNotFound
	}
	return f.mounts, nil
}

func (f *memSnapshotter) Prepare(_ context.Context, key, parent string, _ ...snapshots.Opt) ([]mount.Mount, error) {
	if _, ok := f.parents[parent]; !ok && parent != "" {
		return nil, errdefs.ErrNotFound
	}
	f.parents[key] = parent
	return f.mounts, nil
}

func (f *memSnapshotter) Commit(_ context.Context, name, key string, _ ...snapshots.Opt) error {
	parent, ok := f.parents[key]
	if !ok {
		return errdefs.ErrNotFound
	}
	delete(f.parents, key)
	f.parents[name] = parent
	return nil
}

func (f *memSnapshotter) Remove(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if f.err != nil {
		return f.err
	}
	if _, ok := f.parents[key]; !ok {
		return errdefs.ErrNotFound
	}
	for _, p := range f.parents {
		if p == key {
			return errdefs.ErrFailedPrecondition
		}
	}
	delete(f.parents, key)
	return nil
}

func (f *memSnapshotter) Walk(ctx context.Context, fn snapshots.WalkFunc, _ ...string) error {
	if f.err != nil {
		return f.err
	}
	for name, parent := range f.parents {
		if err := fn(ctx, snapshots.Info{Name: name, Parent: parent}); err != nil {
			return err
		}
	}
	return nil
}

type mixedEnv struct {
	recreateEnv
	btrfs, overlay *memSnapshotter
	helperArgs     string // file the quota helper writes its arguments to
}

// newMixedEnv is a host switched to btrfs, with container vm1 still on overlayfs.
func newMixedEnv(t *testing.T) mixedEnv {
	t.Helper()
	e := mixedEnv{
		btrfs: &memSnapshotter{parents: map[string]string{},
			mounts: []mount.Mount{btrfsSnapshotMount("subvolid=512")}},
		overlay: &memSnapshotter{parents: map[string]string{"vm1-snap": ""},
			mounts: []mount.Mount{{Type: "overlay", Source: "overlay"}}},
		helperArgs: filepath.Join(t.TempDir(), "args"),
	}
	e.recreateEnv = newRuntimeEnv(t, map[string]snapshots.Snapshotter{"btrfs": e.btrfs, "overlayfs": e.overlay})
	e.containers.record.Snapshotter, e.containers.record.SnapshotKey = "overlayfs", "vm1-snap"
	e.runtime.quotaHelper = fakeQuotaHelper(t, `echo "$@" >> `+e.helperArgs)
	e.runtime.findMount = func(string) (string, error) { return "/data", nil }
	return e
}

func (e mixedEnv) helperRan(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(e.helperArgs)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

func wantSnapshots(t *testing.T, name string, s *memSnapshotter, want map[string]string) {
	t.Helper()
	if !maps.Equal(s.parents, want) {
		t.Errorf("%s snapshots = %v, want %v", name, s.parents, want)
	}
}

func TestRootfsSnapshotsUseContainerSnapshotter(t *testing.T) {
	e := newMixedEnv(t)
	ctx := context.Background()
	if err := e.runtime.SnapshotRootfs(ctx, "vm1", "vm1@a"); err != nil {
		t.Fatalf("SnapshotRootfs: %v", err)
	}
	if err := e.runtime.SnapshotRootfs(ctx, "vm1", "vm1@b"); err != nil {
		t.Fatalf("second SnapshotRootfs: %v", err)
	}
	if err := e.runtime.RestoreRootfs(ctx, "vm1@a", "vm1"); err != nil {
		t.Fatalf("RestoreRootfs: %v", err)
	}
	wantSnapshots(t, "overlayfs", e.overlay, map[string]string{"vm1@a": "", "vm1@b": "vm1@a", "vm1-snap": "vm1@a"})

	if err := e.runtime.DeleteRootfsSnapshot(ctx, "vm1@a"); !errors.Is(err, domain.ErrSnapshotInUse) {
		t.Errorf("DeleteRootfsSnapshot of a parent = %v, want ErrSnapshotInUse", err)
	}
	if err := e.runtime.DeleteRootfsSnapshot(ctx, "vm1@b"); err != nil {
		t.Errorf("DeleteRootfsSnapshot: %v", err)
	}
	wantSnapshots(t, "overlayfs", e.overlay, map[string]string{"vm1@a": "", "vm1-snap": "vm1@a"})
	wantSnapshots(t, "btrfs", e.btrfs, map[string]string{})
}

func TestRestoreAcrossSnapshottersChangesNothing(t *testing.T) {
	e := newMixedEnv(t)
	ctx := context.Background()
	e.btrfs.parents["other@a"] = ""
	before := maps.Clone(e.overlay.parents)

	if err := e.runtime.RestoreRootfs(ctx, "other@a", "vm1"); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("across snapshotters: %v, want ErrValidation", err)
	}
	if err := e.runtime.RestoreRootfs(ctx, "vm1@gone", "vm1"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("missing snapshot: %v, want ErrNotFound", err)
	}
	wantSnapshots(t, "overlayfs", e.overlay, before)
}

func TestCheckCloneRootfs(t *testing.T) {
	e := newMixedEnv(t)
	e.overlay.parents["vm1@a"] = ""
	e.btrfs.parents["vm2@a"] = ""
	for name, want := range map[string]error{"vm2@a": nil, "vm1@a": domain.ErrValidation, "vm1@gone": domain.ErrNotFound} {
		if err := e.runtime.CheckCloneRootfs(context.Background(), name); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", name, err, want)
		}
	}
}

// The container goes before its snapshots when a VM is deleted.
func TestSnapshotsOfMissingContainerFoundOnOtherSnapshotter(t *testing.T) {
	ctx := context.Background()
	e := newMixedEnv(t)
	e.containers.record = nil
	e.overlay.parents = map[string]string{"vm1@a": "", "vm1@b": "vm1@a", "vm1@c": "vm1@b", "clone-snap": "vm1@a"}
	e.btrfs.parents = map[string]string{"vm2@a": ""}

	if err := e.runtime.DeleteRootfsSnapshot(ctx, "vm1@c"); err != nil {
		t.Errorf("DeleteRootfsSnapshot: %v", err)
	}
	if _, ok := e.overlay.parents["vm1@c"]; ok {
		t.Error("vm1@c still there")
	}
	if err := e.runtime.DeleteRootfsSnapshot(ctx, "vm1@gone"); err != nil {
		t.Errorf("missing snapshot: %v, want nil", err)
	}
	if err := e.runtime.CleanupRootfsSnapshots(ctx, "vm1"); err != nil {
		t.Errorf("CleanupRootfsSnapshots: %v", err)
	}
	wantSnapshots(t, "overlayfs", e.overlay, map[string]string{"vm1@a": "", "clone-snap": "vm1@a"})
	wantSnapshots(t, "btrfs", e.btrfs, map[string]string{"vm2@a": ""})

	// One failing snapshotter is reported, and doesn't stop the other.
	boom := errors.New("boom")
	e.btrfs.err = boom
	e.overlay.parents = map[string]string{"vm1@a": "", "vm1@b": "vm1@a"}
	err := e.runtime.DeleteRootfsSnapshot(ctx, "vm1@a")
	if !errors.Is(err, boom) || errors.Is(err, domain.ErrSnapshotInUse) {
		t.Errorf("DeleteRootfsSnapshot = %v, want only boom", err)
	}
	if err := e.runtime.CleanupRootfsSnapshots(ctx, "vm1"); !errors.Is(err, boom) {
		t.Errorf("CleanupRootfsSnapshots = %v, want boom", err)
	}
	wantSnapshots(t, "overlayfs", e.overlay, map[string]string{})
}

// An image update moves the container to the configured snapshotter and leaves
// its earlier snapshots on the old one.
func TestSnapshotsLeftOnOldSnapshotterAreRemoved(t *testing.T) {
	ctx := context.Background()
	e := newMixedEnv(t)
	e.containers.record.Snapshotter = "btrfs"
	e.btrfs.parents = map[string]string{"vm1@c": "", "vm1-snap": "vm1@c"}
	e.overlay.parents = map[string]string{"vm1@a": "", "vm1@b": "vm1@a", "vm1@d": "", "vm2@a": ""}

	if err := e.runtime.DeleteRootfsSnapshot(ctx, "vm1@a"); !errors.Is(err, domain.ErrSnapshotInUse) {
		t.Errorf("parent snapshot: %v, want ErrSnapshotInUse", err)
	}
	if err := e.runtime.DeleteRootfsSnapshot(ctx, "vm1@d"); err != nil {
		t.Errorf("DeleteRootfsSnapshot: %v", err)
	}
	wantSnapshots(t, "overlayfs", e.overlay, map[string]string{"vm1@a": "", "vm1@b": "vm1@a", "vm2@a": ""})

	if err := e.runtime.CleanupRootfsSnapshots(ctx, "vm1"); err != nil {
		t.Errorf("CleanupRootfsSnapshots: %v", err)
	}
	wantSnapshots(t, "overlayfs", e.overlay, map[string]string{"vm2@a": ""})
	wantSnapshots(t, "btrfs", e.btrfs, map[string]string{"vm1@c": "", "vm1-snap": "vm1@c"})

	// A failure on the old snapshotter is reported, not taken for success.
	boom := errors.New("boom")
	e.overlay.err = boom
	if err := e.runtime.DeleteRootfsSnapshot(ctx, "vm1@a"); !errors.Is(err, boom) {
		t.Errorf("failing snapshotter: %v, want boom", err)
	}
}

// CheckCreate refuses a root size that Create couldn't apply, and leaves
// nothing behind either way.
func TestCheckCreateRootSize(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(*mixedEnv)
		wantErr string // "" = accepted
		invalid bool   // wraps ErrValidation
	}{
		{name: "btrfs"},
		{name: "known unsupported", prepare: func(e *mixedEnv) { e.runtime.snapshotter = "overlayfs" },
			wantErr: "btrfs", invalid: true},
		{name: "unknown snapshotter", prepare: func(e *mixedEnv) { e.btrfs.mounts = e.overlay.mounts },
			wantErr: "btrfs", invalid: true},
		{name: "no quota helper", prepare: func(e *mixedEnv) { e.runtime.quotaHelper = "" },
			wantErr: "quota helper"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newMixedEnv(t)
			if tc.prepare != nil {
				tc.prepare(&e)
			}
			err := e.runtime.CheckCreate(context.Background(), "vm1", "img", "", domain.WithRootSize(4096))
			if tc.wantErr == "" && err != nil {
				t.Errorf("err = %v, want nil", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("err = %v, want it to name %q", err, tc.wantErr)
			}
			if errors.Is(err, domain.ErrValidation) != tc.invalid {
				t.Errorf("err = %v, want ErrValidation: %v", err, tc.invalid)
			}
			if e.containers.deleted || e.containers.createCtx != nil {
				t.Error("CheckCreate touched the container")
			}
			wantSnapshots(t, "overlayfs", e.overlay, map[string]string{"vm1-snap": ""})
			wantSnapshots(t, "btrfs", e.btrfs, map[string]string{})
		})
	}
}

// The throwaway snapshot goes even if the caller gives up during the check.
func TestCheckCreateRootSizeCleansUpAfterCallerGivesUp(t *testing.T) {
	e := newMixedEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.runtime.findMount = func(string) (string, error) {
		cancel()
		return "", context.Canceled
	}
	if err := e.runtime.CheckCreate(ctx, "vm1", "img", "", domain.WithRootSize(4096)); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	wantSnapshots(t, "btrfs", e.btrfs, map[string]string{})
	if !e.leases.deleted {
		t.Error("lease left behind")
	}
}

func TestRecreateMissingContainerKeepsRootfsOnOtherSnapshotter(t *testing.T) {
	e := newMixedEnv(t)
	e.containers.record = nil
	if err := e.recreate(); err != nil {
		t.Fatalf("Recreate: %v", err)
	}
	if rec := e.containers.record; rec.Snapshotter != "overlayfs" || rec.SnapshotKey != "vm1-snap" {
		t.Errorf("container on %s/%s, want overlayfs/vm1-snap", rec.Snapshotter, rec.SnapshotKey)
	}
	wantSnapshots(t, "btrfs", e.btrfs, map[string]string{})
}

func TestSetSnapshotQuotaUsesContainerSnapshotter(t *testing.T) {
	ctx := context.Background()
	e := newMixedEnv(t)
	if err := e.runtime.SetSnapshotQuota(ctx, "vm1-snap", 4096); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("overlayfs container: %v, want ErrValidation", err)
	}
	if got := e.helperRan(t); got != "" {
		t.Errorf("helper ran with %q", got)
	}

	// The other way round: overlayfs configured, the container on btrfs.
	e = newMixedEnv(t)
	e.runtime.snapshotter = "overlayfs"
	e.containers.record.Snapshotter = "btrfs"
	e.btrfs.parents["vm1-snap"] = ""
	if err := e.runtime.SetSnapshotQuota(ctx, "vm1-snap", 4096); err != nil {
		t.Errorf("btrfs container: %v", err)
	}
	if got := e.helperRan(t); got != "set-limit-subvol /data 512 4096\n" {
		t.Errorf("helper args = %q", got)
	}
}

func TestCreateRootSizeUnsupported(t *testing.T) {
	// Refused by name, before anything exists.
	e := newMixedEnv(t)
	e.containers.record = nil
	e.runtime.snapshotter = "overlayfs"
	before := maps.Clone(e.overlay.parents)
	err := e.runtime.Create(context.Background(), "vm2", "img", "", domain.WithRootSize(4096))
	if !errors.Is(err, domain.ErrValidation) || !strings.Contains(err.Error(), "btrfs") {
		t.Errorf("overlayfs: %v, want ErrValidation naming btrfs", err)
	}
	if e.containers.createCtx != nil {
		t.Error("container created")
	}
	wantSnapshots(t, "overlayfs", e.overlay, before)

	// An unknown snapshotter is only refused once its mount is seen.
	e = newMixedEnv(t)
	e.containers.record = nil
	e.btrfs.mounts = e.overlay.mounts
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err = e.runtime.Create(ctx, "vm2", "img", "", domain.WithRootSize(4096))
	if !errors.Is(err, domain.ErrValidation) {
		t.Errorf("overlay mount: %v, want ErrValidation", err)
	}
	if e.containers.createCtx == nil || e.containers.record != nil {
		t.Errorf("container created = %v, left = %v", e.containers.createCtx != nil, e.containers.record != nil)
	}
	wantSnapshots(t, "btrfs", e.btrfs, map[string]string{})
	if got := e.helperRan(t); got != "" {
		t.Errorf("helper ran with %q", got)
	}
}

// The caller giving up while the limit is being set must not leave an
// unlimited container.
func TestCreateCleansUpAfterCallerGivesUp(t *testing.T) {
	e := newMixedEnv(t)
	e.containers.record = nil
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.runtime.findMount = func(string) (string, error) {
		cancel()
		return "", context.Canceled
	}
	if err := e.runtime.Create(ctx, "vm2", "img", "", domain.WithRootSize(4096)); err == nil {
		t.Fatal("Create succeeded, want an error")
	}
	if e.containers.record != nil {
		t.Error("container left behind")
	}
	wantSnapshots(t, "btrfs", e.btrfs, map[string]string{})
}

func TestCreateWarnsAboutKataOnBtrfs(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	const kata, runc = "io.containerd.kata.v2", "io.containerd.runc.v2"
	var warned []string
	for _, c := range [][2]string{{kata, "btrfs"}, {kata, "overlayfs"}, {runc, "btrfs"}} {
		e := newMixedEnv(t)
		e.containers.record = nil
		e.runtime.snapshotter = c[1]
		out.Reset()
		if err := e.runtime.Create(context.Background(), "vm2", "img", c[0]); err != nil {
			t.Fatalf("%v: %v", c, err)
		}
		if strings.Contains(out.String(), "Kata container on the btrfs snapshotter") {
			warned = append(warned, c[0]+" "+c[1])
		}
	}
	if !slices.Equal(warned, []string{kata + " btrfs"}) {
		t.Errorf("warned for %v, want only Kata on btrfs", warned)
	}
}
