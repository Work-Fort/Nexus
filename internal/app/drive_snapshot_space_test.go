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
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

// spaceStorage is fakeStorage with snapshot groups, as btrfs with the quota
// helper has them.
type spaceStorage struct {
	*fakeStorage
	groups    map[string]domain.SnapshotGroupUsage // by qgroup
	members   map[string]string                    // volume -> qgroup
	ensured   []string                             // "<volume> <limit>" per EnsureSnapshotGroup
	exclusive map[string]uint64                    // snapshot ID -> measured bytes
}

func newSpaceStorage() *spaceStorage {
	return &spaceStorage{fakeStorage: newFakeStorage(), groups: map[string]domain.SnapshotGroupUsage{},
		members: map[string]string{}, exclusive: map[string]uint64{}}
}

func (s *spaceStorage) EnsureSnapshotGroup(_ context.Context, vol, driveID string, limit uint64) (string, error) {
	q := "1/" + driveID
	g := s.groups[q]
	g.LimitBytes = limit
	s.groups[q] = g
	s.members[vol] = q
	s.ensured = append(s.ensured, vol+" "+itoa(limit))
	s.calls = append(s.calls, "EnsureSnapshotGroup:"+vol)
	return q, nil
}

func (s *spaceStorage) LimitSnapshotGroup(_ context.Context, q string, limit uint64) error {
	g, ok := s.groups[q]
	if !ok {
		return errors.New("no such group")
	}
	g.LimitBytes = limit
	s.groups[q] = g
	return nil
}

func (s *spaceStorage) SnapshotUsage(_ context.Context, q string) (domain.SnapshotGroupUsage, error) {
	g, ok := s.groups[q]
	if !ok {
		return domain.SnapshotGroupUsage{}, errors.New("no such group")
	}
	return g, nil
}

func (s *spaceStorage) DriveSnapshotExclusiveBytes(_ context.Context, _, snapID string) (uint64, error) {
	n, ok := s.exclusive[snapID]
	if !ok {
		return 0, errors.New("not measured")
	}
	return n, nil
}

func (s *spaceStorage) use(q string, used uint64) {
	g := s.groups[q]
	g.UsedBytes = used
	s.groups[q] = g
}

func itoa(n uint64) string {
	var b [20]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
		if n == 0 {
			return string(b[i:])
		}
	}
}

// newSpaceEnv is newDriveSnapEnv with snapshot groups and, for "me", a 2 GiB
// storage quota.
func newSpaceEnv(t *testing.T) (driveSnapEnv, *spaceStorage) {
	t.Helper()
	sp := newSpaceStorage()
	return newSpaceEnvWith(t, sp, sp), sp
}

// newSpaceEnvWith is newSpaceEnv on storage st, whose fake volumes are sp's.
func newSpaceEnvWith(t *testing.T, st domain.Storage, sp *spaceStorage) driveSnapEnv {
	t.Helper()
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["me"], "capabilities": ["drive:create", "vm:launch"], "vm_scope": {"owner": "self"},
		 "limits": {"max_storage_gib": 2}},
		{"principals": ["backup"], "capabilities": ["drive:snapshot-admin"], "vm_scope": {"tags": ["state"]}},
		{"principals": ["root"], "capabilities": ["*"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	now := snapClockStart
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(store, st), app.WithDriveSnapshotStore(store), app.WithDriveSnapshotScheduleStore(store),
		app.WithStopClock(func() time.Time { return now }, func(time.Duration, func()) func() { return func() {} }))
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
	return driveSnapEnv{svc: svc, store: store, fs: sp.fakeStorage, now: &now}
}

// The first snapshot puts the drive into its snapshot group, limited to its
// size plus its snapshot space (by default its size), and records the group.
func TestSnapshotSpaceGroupJoined(t *testing.T) {
	e, sp := newSpaceEnv(t)
	ctx := context.Background()
	e.drive(t, "state", "me", "state")

	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"}); err != nil {
		t.Fatal(err)
	}
	if want := "state " + itoa(2<<20); len(sp.ensured) != 1 || sp.ensured[0] != want {
		t.Fatalf("ensured = %q, want [%q]", sp.ensured, want)
	}
	d, _ := e.store.GetDrive(ctx, "id-state")
	if d.SnapshotQgroup != "1/id-state" {
		t.Fatalf("snapshot_qgroup = %q", d.SnapshotQgroup)
	}
	// The group is joined before the snapshot is taken, so it joins too.
	if !strings.HasPrefix(e.fs.calls[len(e.fs.calls)-1], "SnapshotDrive:state->") {
		t.Fatalf("calls = %v", e.fs.calls)
	}
}

// Brand-new drives start in no snapshot group (only their own level-0
// qgroup): an eager group would later make their CoW clones leave the quota
// numbers inconsistent. They join with their first snapshot.
func TestSnapshotSpaceNewDriveStartsUngrouped(t *testing.T) {
	e, sp := newSpaceEnv(t)
	d, err := e.svc.CreateDrive(asCaller("me"), domain.CreateDriveParams{Name: "fresh", Size: "1Mi", MountPath: "/f"})
	if err != nil {
		t.Fatal(err)
	}
	if len(sp.ensured) != 0 || sp.members["fresh"] != "" {
		t.Fatalf("new drive joined a group: ensured = %q, members = %v", sp.ensured, sp.members)
	}
	got, _ := e.store.GetDrive(context.Background(), d.ID)
	if got.SnapshotQgroup != "" {
		t.Fatalf("snapshot_qgroup recorded before the first snapshot: %q", got.SnapshotQgroup)
	}
}

// The enabled schedules matching a drive set its snapshot space: the largest
// of theirs, a schedule's 0 counting as the drive's size (rule 9).
func TestSnapshotSpaceFollowsSchedules(t *testing.T) {
	const mib = 1 << 20
	e, sp := newSpaceEnv(t)
	e.drive(t, "state", "me", "state")
	e.drive(t, "other", "someone")

	sized := hourly("sized")
	sized.Tags = ptr([]string{"state"}) // 0: the drive's size
	e.schedule(t, sized)
	snap := func() string {
		t.Helper()
		if _, err := e.svc.CreateDriveSnapshot(asCaller("root"), app.CreateDriveSnapshotParams{DriveRef: "state"}); err != nil {
			t.Fatal(err)
		}
		*e.now = e.now.Add(time.Second)
		return sp.ensured[len(sp.ensured)-1]
	}
	if got, want := snap(), "state "+itoa(2*mib); got != want {
		t.Fatalf("with a 0 schedule: ensured %q, want %q", got, want)
	}

	big := hourly("big")
	big.Drive, big.SnapshotSpaceBytes = ptr("state"), ptr(uint64(3*mib))
	e.schedule(t, big)
	paused := hourly("paused")
	paused.Drive, paused.SnapshotSpaceBytes, paused.Enabled = ptr("state"), ptr(uint64(9*mib)), ptr(false)
	e.schedule(t, paused)
	unrelated := hourly("unrelated")
	unrelated.Drive, unrelated.SnapshotSpaceBytes = ptr("other"), ptr(uint64(7*mib))
	e.schedule(t, unrelated)
	if got, want := snap(), "state "+itoa(4*mib); got != want {
		t.Fatalf("with a 3 MiB schedule: ensured %q, want %q", got, want)
	}
}

// Rolling back replaces the drive's volume; the new one goes back into the
// drive's snapshot group (rule 10).
func TestSnapshotSpaceRollbackRejoinsGroup(t *testing.T) {
	e, _ := newSpaceEnv(t)
	e.drive(t, "state", "me", "state")
	old, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state", Name: "old"})
	if err != nil {
		t.Fatal(err)
	}
	mark := len(e.fs.calls)
	_, pre, err := e.svc.RollbackDriveSnapshot(asCaller("me"), old.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"EnsureSnapshotGroup:state",
		"SnapshotDrive:state->id-state/" + pre.ID,
		"RollbackFromDriveSnapshot:id-state/" + old.ID + "->state",
		"SetVolumeQuota:state=1048576",
		"EnsureSnapshotGroup:state",
	}
	if calls := e.callsFrom(mark); !slices.Equal(calls, want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}
}

// Snapshot space counts toward the owner's storage quota from the first
// snapshot on, for as long as the drive or its snapshots exist.
func TestSnapshotSpaceChargedToOwner(t *testing.T) {
	e, _ := newSpaceEnv(t)
	me, root := asCaller("me"), asCaller("root")
	if _, err := e.svc.CreateDrive(me, domain.CreateDriveParams{Name: "a", Size: "1Gi", MountPath: "/a"}); err != nil {
		t.Fatal(err)
	}
	// An admin's setting applies even past the quota.
	if _, err := e.svc.SetDriveSnapshotSpace(root, "a", 1536<<20); err != nil {
		t.Fatal(err)
	}
	// 1 GiB + 1.5 GiB of snapshot space is over 2 GiB: the first snapshot
	// doesn't fit the caller's quota, and nothing is left behind.
	if _, err := e.svc.CreateDriveSnapshot(me, app.CreateDriveSnapshotParams{DriveRef: "a"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("over-quota first snapshot: err = %v, want ErrForbidden", err)
	}
	if n, _ := e.store.CountDriveSnapshots(context.Background(), mustDriveID(t, e, "a")); n != 0 {
		t.Fatalf("%d snapshots after a refused one", n)
	}

	if _, err := e.svc.SetDriveSnapshotSpace(root, "a", 512<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateDriveSnapshot(me, app.CreateDriveSnapshotParams{DriveRef: "a"}); err != nil {
		t.Fatalf("first snapshot within quota: %v", err)
	}
	// 1 GiB + 512 MiB charged: a 1 GiB drive no longer fits, 512 MiB does.
	if _, err := e.svc.CreateDrive(me, domain.CreateDriveParams{Name: "b", Size: "1Gi", MountPath: "/b"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("drive past the snapshot charge: err = %v, want ErrForbidden", err)
	}
	if _, err := e.svc.CreateDrive(me, domain.CreateDriveParams{Name: "b", Size: "512Mi", MountPath: "/b"}); err != nil {
		t.Fatalf("drive within quota: %v", err)
	}
	// Further snapshots cost no more declared space.
	if _, err := e.svc.CreateDriveSnapshot(me, app.CreateDriveSnapshotParams{DriveRef: "a", Name: "second"}); err != nil {
		t.Fatalf("second snapshot: %v", err)
	}

	// The admin raises the space past the quota: it applies, and counts.
	if _, err := e.svc.SetDriveSnapshotSpace(root, "a", 4<<30); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateDrive(me, domain.CreateDriveParams{Name: "c", Size: "1Mi", MountPath: "/c"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("drive past an admin's snapshot space: err = %v, want ErrForbidden", err)
	}

	// Once the drive is deleted its snapshots still count, at the drive's
	// recorded size: 512 MiB (b) + 1 GiB (a's snapshots).
	if err := e.svc.DeleteDrive(root, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateDrive(me, domain.CreateDriveParams{Name: "c", Size: "512Mi", MountPath: "/c"}); err != nil {
		t.Fatalf("drive within quota after the delete: %v", err)
	}
	if _, err := e.svc.CreateDrive(me, domain.CreateDriveParams{Name: "d", Size: "1Mi", MountPath: "/d"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("deleted drive's snapshots not charged: err = %v, want ErrForbidden", err)
	}
}

func mustDriveID(t *testing.T, e driveSnapEnv, name string) string {
	t.Helper()
	d, err := e.store.GetDriveByName(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return d.ID
}

// Only drive:snapshot-admin covering the drive sets its snapshot space; a
// drive that has a group gets the new limit at once.
func TestSetDriveSnapshotSpace(t *testing.T) {
	e, sp := newSpaceEnv(t)
	e.drive(t, "state", "me", "state")
	e.drive(t, "other", "me")
	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"}); err != nil {
		t.Fatal(err)
	}

	if _, err := e.svc.SetDriveSnapshotSpace(asCaller("me"), "state", 4<<20); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("owner sets snapshot space: err = %v, want ErrForbidden", err)
	}
	if _, err := e.svc.SetDriveSnapshotSpace(asCaller("backup"), "other", 4<<20); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("snapshot admin outside its scope: err = %v, want ErrForbidden", err)
	}
	if _, err := e.svc.SetDriveSnapshotSpace(asCaller("backup"), "state", 1<<61); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("huge snapshot space: err = %v, want ErrValidation", err)
	}
	d, err := e.svc.SetDriveSnapshotSpace(asCaller("backup"), "state", 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	if d.SnapshotSpaceBytes != 4<<20 || d.Snapshots == nil || d.Snapshots.SpaceBytes != 4<<20 || d.Snapshots.Count != 1 {
		t.Fatalf("drive = %+v, summary = %+v", d, d.Snapshots)
	}
	if got := sp.groups["1/id-state"].LimitBytes; got != 5<<20 {
		t.Fatalf("group limit = %d, want size + snapshot space = %d", got, 5<<20)
	}
	stored, _ := e.store.GetDrive(context.Background(), "id-state")
	if stored.SnapshotSpaceBytes != 4<<20 {
		t.Fatalf("stored snapshot space = %d", stored.SnapshotSpaceBytes)
	}
	// 0 goes back to the drive's size.
	if d, err = e.svc.SetDriveSnapshotSpace(asCaller("root"), "state", 0); err != nil || d.Snapshots.SpaceBytes != 1<<20 {
		t.Fatalf("reset: %+v, %v", d, err)
	}
}

// The pass measures each group, reports full ones on the drive and as a
// health warning, applies changed limits, and refreshes exclusive bytes. It
// never deletes a snapshot.
func TestRefreshDriveSnapshotSpace(t *testing.T) {
	e, sp := newSpaceEnv(t)
	ctx := context.Background()
	e.drive(t, "state", "me", "state")
	snap, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"})
	if err != nil {
		t.Fatal(err)
	}
	check := app.NewDriveSnapshotSpaceCheck(time.Minute)
	if r := check.Check(ctx); r.Status != app.StatusHealthy {
		t.Fatalf("unbound check = %+v", r)
	}
	check.SetSource(e.svc.DriveSnapshotSpaceStatuses)

	limit := uint64(2 << 20)
	sp.use("1/id-state", limit/2)
	sp.exclusive[snap.ID] = 12345
	if err := e.svc.RefreshDriveSnapshotSpace(ctx); err != nil {
		t.Fatal(err)
	}
	st := e.svc.DriveSnapshotSpaceStatuses()
	if len(st) != 1 || st[0].Drive != "state" || st[0].Owner != "me" || st[0].UsedBytes != limit/2 ||
		st[0].LimitBytes != limit || st[0].Full || st[0].Ratio() != 0.5 {
		t.Fatalf("statuses = %+v", st)
	}
	if got, _ := e.store.GetDriveSnapshot(ctx, snap.ID); got.ExclusiveBytes != 12345 {
		t.Fatalf("exclusive_bytes = %d", got.ExclusiveBytes)
	}
	if r := check.Check(ctx); r.Status != app.StatusHealthy {
		t.Fatalf("check = %+v", r)
	}

	// Full: reported on the drive and in health; the snapshot stays.
	sp.use("1/id-state", limit)
	if err := e.svc.RefreshDriveSnapshotSpace(ctx); err != nil {
		t.Fatal(err)
	}
	d, _ := e.svc.GetDrive(ctx, "state")
	e.svc.AnnotateDriveSnapshots(ctx, d)
	if d.Snapshots == nil || !d.Snapshots.Full || d.Snapshots.Count != 1 {
		t.Fatalf("summary = %+v", d.Snapshots)
	}
	if r := check.Check(ctx); r.Status != app.StatusDegraded || !strings.Contains(r.Message, "snapshot_space_full") || !strings.Contains(r.Message, "state") {
		t.Fatalf("check = %+v", r)
	}
	if n, _ := e.store.CountDriveSnapshots(ctx, "id-state"); n != 1 {
		t.Fatalf("%d snapshots left; a full group must not cost a snapshot", n)
	}
	for _, c := range e.fs.calls {
		if strings.HasPrefix(c, "DeleteDriveSnapshot") {
			t.Fatalf("snapshot deleted: %v", e.fs.calls)
		}
	}

	// A changed snapshot space reaches the group at the next pass, and the
	// group is no longer full.
	if err := e.store.SetDriveSnapshotSpace(ctx, "id-state", 3<<20); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RefreshDriveSnapshotSpace(ctx); err != nil {
		t.Fatal(err)
	}
	if got := sp.groups["1/id-state"].LimitBytes; got != 4<<20 {
		t.Fatalf("group limit = %d, want %d", got, 4<<20)
	}
	if r := check.Check(ctx); r.Status != app.StatusHealthy {
		t.Fatalf("check after raising the space = %+v", r)
	}
}

// Without snapshot groups (quotas off, or a backend without them) snapshots
// still work and only the declared charge applies.
func TestSnapshotSpaceWithoutGroups(t *testing.T) {
	e := newDriveSnapEnv(t)
	ctx := context.Background()
	e.drive(t, "state", "me", "state")
	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"}); err != nil {
		t.Fatal(err)
	}
	if d, _ := e.store.GetDrive(ctx, "id-state"); d.SnapshotQgroup != "" {
		t.Fatalf("snapshot_qgroup = %q without groups", d.SnapshotQgroup)
	}
	if err := e.svc.RefreshDriveSnapshotSpace(ctx); err != nil {
		t.Fatal(err)
	}
	if st := e.svc.DriveSnapshotSpaceStatuses(); len(st) != 0 {
		t.Fatalf("statuses = %+v", st)
	}
	d, _ := e.svc.GetDrive(ctx, "state")
	e.svc.AnnotateDriveSnapshots(ctx, d)
	if d.Snapshots == nil || d.Snapshots.Count != 1 || d.Snapshots.SpaceBytes != 1<<20 || d.Snapshots.Full {
		t.Fatalf("summary = %+v", d.Snapshots)
	}
}

// detachingStorage is spaceStorage that can detach drives from their groups.
type detachingStorage struct {
	*spaceStorage
	detached []string
}

func (s *detachingStorage) DetachSnapshotGroup(_ context.Context, volume, _ string) error {
	s.detached = append(s.detached, volume)
	delete(s.members, volume)
	return nil
}

// Drives without snapshots are taken out of their group (older versions put
// them in at creation) and their recorded group cleared; drives with
// snapshots are left alone. A second pass is harmless.
func TestDetachUnusedSnapshotGroups(t *testing.T) {
	sp := newSpaceStorage()
	ds := &detachingStorage{spaceStorage: sp}
	e := newSpaceEnvWith(t, ds, sp)
	ctx := context.Background()
	e.drive(t, "kept", "me", "state")
	e.drive(t, "empty", "me")
	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "kept"}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetDriveSnapshotQgroup(ctx, "id-empty", "1/id-empty"); err != nil {
		t.Fatal(err)
	}
	for pass := range 2 {
		if _, err := e.svc.DetachUnusedSnapshotGroups(ctx); err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
	}
	for _, v := range ds.detached {
		if v != "empty" {
			t.Fatalf("detached %q, which has snapshots", v)
		}
	}
	if len(ds.detached) == 0 {
		t.Fatal("drive without snapshots not detached")
	}
	if d, _ := e.store.GetDrive(ctx, "id-empty"); d.SnapshotQgroup != "" {
		t.Fatalf("recorded group not cleared: %q", d.SnapshotQgroup)
	}
	if d, _ := e.store.GetDrive(ctx, "id-kept"); d.SnapshotQgroup != "1/id-kept" {
		t.Fatalf("grouped drive changed: %q", d.SnapshotQgroup)
	}
}

// fullCopySpaceStorage is spaceStorage with full copies. A drive snapshot
// is grouped when its volume was at the time it was taken.
type fullCopySpaceStorage struct {
	*spaceStorage
	snapGrouped map[string]bool // snapshot ID -> in a group
}

func newFullCopySpaceStorage(sp *spaceStorage) *fullCopySpaceStorage {
	return &fullCopySpaceStorage{spaceStorage: sp, snapGrouped: map[string]bool{}}
}

func (s *fullCopySpaceStorage) SnapshotDrive(ctx context.Context, vol, driveID, snapID string) error {
	if err := s.spaceStorage.SnapshotDrive(ctx, vol, driveID, snapID); err != nil {
		return err
	}
	s.snapGrouped[snapID] = s.members[vol] != ""
	return nil
}

func (s *fullCopySpaceStorage) DriveSnapshotInSnapshotGroup(_ context.Context, _, snapID string) (bool, error) {
	return s.snapGrouped[snapID], nil
}

func (s *fullCopySpaceStorage) VolumeInSnapshotGroup(_ context.Context, v string) (bool, error) {
	return s.members[v] != "", nil
}

func (s *fullCopySpaceStorage) FullCopyVolume(_ context.Context, src, dest string, _, _ uint64) error {
	s.calls = append(s.calls, "FullCopyVolume:"+src+"->"+dest)
	s.volumes[dest] = true
	return nil
}

func (s *fullCopySpaceStorage) FullCopyVolumeSnapshot(_ context.Context, snap, dest string, _, _ uint64) error {
	s.calls = append(s.calls, "FullCopyVolumeSnapshot:"+snap+"->"+dest)
	s.volumes[dest] = true
	return nil
}

var _ domain.VolumeFullCopier = (*fullCopySpaceStorage)(nil)

func (s *fullCopySpaceStorage) FullCopyFromDriveSnapshot(_ context.Context, driveID, snapID, dest string, _, _ uint64) error {
	s.calls = append(s.calls, "FullCopyFromDriveSnapshot:"+driveID+"/"+snapID+"->"+dest)
	s.volumes[dest] = true
	return nil
}

// A restore with allow_full_copy copies the snapshot instead of CoW-cloning
// it out of its group.
func TestRestoreDriveSnapshotFullCopy(t *testing.T) {
	sp := newSpaceStorage()
	e := newSpaceEnvWith(t, newFullCopySpaceStorage(sp), sp)
	e.drive(t, "state", "me", "state")
	snap, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RestoreDriveSnapshot(asCaller("me"), app.RestoreDriveSnapshotParams{
		SnapshotID: snap.ID, Name: "copy", AllowFullCopy: true,
	}); err != nil {
		t.Fatal(err)
	}
	var full, cow bool
	for _, c := range e.fs.calls {
		full = full || strings.HasPrefix(c, "FullCopyFromDriveSnapshot:id-state/"+snap.ID+"->copy")
		cow = cow || strings.HasPrefix(c, "CloneFromDriveSnapshot:")
	}
	if !full || cow {
		t.Fatalf("calls = %v", e.fs.calls)
	}
}

// A grouped snapshot restored without allow_full_copy fails with 409 before
// storage is touched: no copy, no CoW clone, no record.
func TestRestoreDriveSnapshotGroupedRefusedWithoutAllowFullCopy(t *testing.T) {
	sp := newSpaceStorage()
	e := newSpaceEnvWith(t, newFullCopySpaceStorage(sp), sp)
	e.drive(t, "state", "me", "state")
	snap, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"})
	if err != nil {
		t.Fatal(err)
	}
	before := len(e.fs.calls)
	_, err = e.svc.RestoreDriveSnapshot(asCaller("me"), app.RestoreDriveSnapshotParams{SnapshotID: snap.ID, Name: "copy"})
	if !errors.Is(err, domain.ErrInvalidState) || !strings.Contains(err.Error(), "allow_full_copy") {
		t.Fatalf("err = %v, want ErrInvalidState naming allow_full_copy", err)
	}
	if extra := e.fs.calls[before:]; len(extra) != 0 {
		t.Fatalf("storage touched before refusing: %v", extra)
	}
	if _, err := e.store.GetDriveByName(context.Background(), "copy"); err == nil {
		t.Fatal("restored drive record created")
	}
}

// allow_full_copy never forces a full copy of an ungrouped snapshot.
func TestRestoreDriveSnapshotUngroupedStaysCoW(t *testing.T) {
	sp := newSpaceStorage()
	fc := newFullCopySpaceStorage(sp)
	e := newSpaceEnvWith(t, fc, sp)
	e.drive(t, "state", "me", "state")
	snap, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"})
	if err != nil {
		t.Fatal(err)
	}
	delete(fc.snapGrouped, snap.ID) // a backend that keeps no group for it
	if _, err := e.svc.RestoreDriveSnapshot(asCaller("me"), app.RestoreDriveSnapshotParams{
		SnapshotID: snap.ID, Name: "copy", AllowFullCopy: true,
	}); err != nil {
		t.Fatal(err)
	}
	var full, cow bool
	for _, c := range e.fs.calls {
		full = full || strings.HasPrefix(c, "FullCopyFromDriveSnapshot:")
		cow = cow || strings.HasPrefix(c, "CloneFromDriveSnapshot:")
	}
	if full || !cow {
		t.Fatalf("calls = %v", e.fs.calls)
	}
}

// A grouped snapshot of a deleted drive is judged by the snapshot itself,
// not by a drive of that name: a new ungrouped drive reusing the name does
// not make a CoW restore safe.
func TestRestoreDeletedDriveSnapshotJudgedBySnapshot(t *testing.T) {
	sp := newSpaceStorage()
	fc := newFullCopySpaceStorage(sp)
	e := newSpaceEnvWith(t, fc, sp)
	e.drive(t, "state", "me", "state")
	snap, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state"})
	if err != nil {
		t.Fatal(err)
	}
	if !fc.snapGrouped[snap.ID] {
		t.Fatal("snapshot not grouped")
	}
	if err := e.svc.DeleteDrive(asCaller("root"), "state"); err != nil {
		t.Fatal(err)
	}
	// Another, ungrouped drive takes the old name.
	delete(sp.members, "state")
	e.fs.volumes["state"] = true

	before := len(e.fs.calls)
	_, err = e.svc.RestoreDriveSnapshot(asCaller("me"), app.RestoreDriveSnapshotParams{
		SnapshotID: snap.ID, Name: "copy", MountPath: "/state",
	})
	if !errors.Is(err, domain.ErrInvalidState) || !strings.Contains(err.Error(), "allow_full_copy") {
		t.Fatalf("err = %v, want ErrInvalidState naming allow_full_copy", err)
	}
	if extra := e.fs.calls[before:]; len(extra) != 0 {
		t.Fatalf("storage touched before refusing: %v", extra)
	}
	if _, err := e.svc.RestoreDriveSnapshot(asCaller("me"), app.RestoreDriveSnapshotParams{
		SnapshotID: snap.ID, Name: "copy", MountPath: "/state", AllowFullCopy: true,
	}); err != nil {
		t.Fatal(err)
	}
	var full, cow bool
	for _, c := range e.fs.calls[before:] {
		full = full || strings.HasPrefix(c, "FullCopyFromDriveSnapshot:id-state/"+snap.ID+"->copy")
		cow = cow || strings.HasPrefix(c, "CloneFromDriveSnapshot:")
	}
	if !full || cow {
		t.Fatalf("calls = %v", e.fs.calls[before:])
	}
}

// flakyDetachStorage is detachingStorage whose detach of the volumes in
// fail refuses, as the quota helper does while a transient clone still sits
// in the group.
type flakyDetachStorage struct {
	*detachingStorage
	fail map[string]bool
}

func (s *flakyDetachStorage) DetachSnapshotGroup(ctx context.Context, volume, driveID string) error {
	if s.fail[volume] {
		return errors.New("group has another member")
	}
	return s.detachingStorage.DetachSnapshotGroup(ctx, volume, driveID)
}

func newFlakyDetachEnv(t *testing.T) (driveSnapEnv, *flakyDetachStorage) {
	t.Helper()
	sp := newSpaceStorage()
	fs := &flakyDetachStorage{detachingStorage: &detachingStorage{spaceStorage: sp}, fail: map[string]bool{}}
	return newSpaceEnvWith(t, fs, sp), fs
}

// A drive the startup pass fails to detach (a transient clone was still in
// its group) is retried, and detached once the clone is gone.
func TestRetryFailedSnapshotGroupDetach(t *testing.T) {
	e, fs := newFlakyDetachEnv(t)
	ctx := context.Background()
	e.drive(t, "seed", "me")
	if err := e.store.SetDriveSnapshotQgroup(ctx, "id-seed", "1/id-seed"); err != nil {
		t.Fatal(err)
	}
	fs.fail["seed"] = true
	if n, err := e.svc.DetachUnusedSnapshotGroups(ctx); err != nil || n != 0 {
		t.Fatalf("startup pass = %d, %v", n, err)
	}
	if n, left := e.svc.RetryFailedSnapshotGroupDetaches(ctx); n != 0 || left != 1 {
		t.Fatalf("retry while still failing = %d detached, %d left", n, left)
	}
	fs.fail["seed"] = false
	if n, left := e.svc.RetryFailedSnapshotGroupDetaches(ctx); n != 1 || left != 0 {
		t.Fatalf("retry = %d detached, %d left", n, left)
	}
	if !slices.Equal(fs.detached, []string{"seed"}) {
		t.Fatalf("detached = %v", fs.detached)
	}
	if d, _ := e.store.GetDrive(ctx, "id-seed"); d.SnapshotQgroup != "" {
		t.Fatalf("recorded group not cleared: %q", d.SnapshotQgroup)
	}
	if n, left := e.svc.RetryFailedSnapshotGroupDetaches(ctx); n != 0 || left != 0 || len(fs.detached) != 1 {
		t.Fatalf("second retry = %d detached, %d left, detached %v", n, left, fs.detached)
	}
}

// A drive that gets a real snapshot before its retry leaves the retry set
// and keeps its group.
func TestRetryFailedSnapshotGroupDetachDropsSnapshotted(t *testing.T) {
	e, fs := newFlakyDetachEnv(t)
	ctx := context.Background()
	e.drive(t, "seed", "me", "state")
	fs.fail["seed"] = true
	if _, err := e.svc.DetachUnusedSnapshotGroups(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "seed"}); err != nil {
		t.Fatal(err)
	}
	fs.fail["seed"] = false
	if n, left := e.svc.RetryFailedSnapshotGroupDetaches(ctx); n != 0 || left != 0 {
		t.Fatalf("retry = %d detached, %d left", n, left)
	}
	if len(fs.detached) != 0 {
		t.Fatalf("detached a drive with a snapshot: %v", fs.detached)
	}
	if d, _ := e.store.GetDrive(ctx, "id-seed"); d.SnapshotQgroup != "1/id-seed" {
		t.Fatalf("group = %q", d.SnapshotQgroup)
	}
}

// A drive that had snapshots at startup and lost them at runtime is never
// detached by the periodic passes: that would flip the quota numbers
// inconsistent without the operator asking.
func TestPeriodicPassLeavesRuntimeEmptiedDrive(t *testing.T) {
	e, fs := newFlakyDetachEnv(t)
	ctx := context.Background()
	e.drive(t, "kept", "me", "state")
	snap, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "kept"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.DetachUnusedSnapshotGroups(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteDriveSnapshot(asCaller("root"), snap.ID); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if n, left := e.svc.RetryFailedSnapshotGroupDetaches(ctx); n != 0 || left != 0 {
			t.Fatalf("retry = %d detached, %d left", n, left)
		}
		if err := e.svc.RefreshDriveSnapshotSpace(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(fs.detached) != 0 {
		t.Fatalf("detached a drive emptied at runtime: %v", fs.detached)
	}
	if d, _ := e.store.GetDrive(ctx, "id-kept"); d.SnapshotQgroup != "1/id-kept" {
		t.Fatalf("group = %q", d.SnapshotQgroup)
	}
}
