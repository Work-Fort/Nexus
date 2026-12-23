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
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

func ptr[T any](v T) *T { return &v }

func hourly(name string) app.DriveSnapshotScheduleParams {
	return app.DriveSnapshotScheduleParams{Name: ptr(name), Interval: ptr(time.Hour), Keep: ptr(3)}
}

func (e driveSnapEnv) schedule(t *testing.T, p app.DriveSnapshotScheduleParams) *domain.DriveSnapshotSchedule {
	t.Helper()
	sc, err := e.svc.CreateDriveSnapshotSchedule(asCaller("root"), p)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func (e driveSnapEnv) pass(t *testing.T, at time.Time) app.DriveSchedulerPass {
	t.Helper()
	*e.now = at
	return e.svc.RunDriveSnapshotSchedules(context.Background(), at)
}

func (e driveSnapEnv) snapNames(t *testing.T, drive string) []string {
	t.Helper()
	snaps, err := e.svc.ListDriveSnapshots(asCaller("root"), drive, false)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, s := range snaps {
		out = append(out, s.Name)
	}
	return out
}

// Only drive:snapshot-admin changes schedules, and only for drives its scope
// covers; reads are filtered (rule 4).
func TestDriveScheduleAuthorization(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")
	e.drive(t, "other", "someone")

	tagged := hourly("tagged")
	tagged.Tags = ptr([]string{"state"})
	if _, err := e.svc.CreateDriveSnapshotSchedule(asCaller("me"), tagged); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("an agent creates a schedule: err = %v", err)
	}
	sc, err := e.svc.CreateDriveSnapshotSchedule(asCaller("backup"), tagged)
	if err != nil {
		t.Fatalf("snapshot admin for tag state: %v", err)
	}
	if sc.CreatedBy != "backup" || !sc.Enabled || !sc.CreatedAt.Equal(snapClockStart) {
		t.Fatalf("schedule = %+v", sc)
	}
	for name, p := range map[string]app.DriveSnapshotScheduleParams{
		"other drive": func() app.DriveSnapshotScheduleParams { p := hourly("x"); p.Drive = ptr("other"); return p }(),
		"owner":       func() app.DriveSnapshotScheduleParams { p := hourly("x"); p.Owner = ptr("me"); return p }(),
		"all":         func() app.DriveSnapshotScheduleParams { p := hourly("x"); p.All = ptr(true); return p }(),
		"wider tags": func() app.DriveSnapshotScheduleParams {
			p := hourly("x")
			p.Tags = ptr([]string{"state", "web"})
			return p
		}(),
	} {
		if _, err := e.svc.CreateDriveSnapshotSchedule(asCaller("backup"), p); !errors.Is(err, domain.ErrForbidden) {
			t.Errorf("backup creates a schedule for %s: err = %v", name, err)
		}
	}
	own := hourly("own")
	own.Drive = ptr("state")
	if _, err := e.svc.CreateDriveSnapshotSchedule(asCaller("backup"), own); err != nil {
		t.Fatalf("backup schedules a state drive: %v", err)
	}
	all := hourly("all")
	all.All = ptr(true)
	if _, err := e.svc.CreateDriveSnapshotSchedule(asCaller("root"), all); err != nil {
		t.Fatalf("root schedules every drive: %v", err)
	}

	// Widening a schedule beyond the scope, or changing root's, is refused.
	if _, err := e.svc.UpdateDriveSnapshotSchedule(asCaller("backup"), "tagged", app.DriveSnapshotScheduleParams{All: ptr(true)}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("backup widens to all: err = %v", err)
	}
	if _, err := e.svc.UpdateDriveSnapshotSchedule(asCaller("backup"), "all", app.DriveSnapshotScheduleParams{Enabled: ptr(false)}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("backup pauses root's schedule: err = %v", err)
	}
	if _, err := e.svc.UpdateDriveSnapshotSchedule(asCaller("me"), "tagged", app.DriveSnapshotScheduleParams{Enabled: ptr(false)}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("an agent pauses a schedule: err = %v", err)
	}
	if err := e.svc.DeleteDriveSnapshotSchedule(asCaller("me"), "tagged", true); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("an agent deletes a schedule: err = %v", err)
	}
	*e.now = snapClockStart.Add(time.Minute)
	paused, err := e.svc.UpdateDriveSnapshotSchedule(asCaller("backup"), sc.ID, app.DriveSnapshotScheduleParams{Enabled: ptr(false), Keep: ptr(5)})
	if err != nil || paused.Enabled || paused.Keep != 5 || len(paused.Tags) != 1 || !paused.UpdatedAt.Equal(*e.now) {
		t.Fatalf("pause = %+v, %v", paused, err)
	}

	// Reads: the agent sees what covers its drive; others see what reaches
	// their scope.
	for caller, want := range map[string][]string{
		"me":     {"all", "own", "tagged"},
		"reader": {"all", "own", "tagged"},
		"root":   {"all", "own", "tagged"},
		"backup": {"all"},
	} {
		got, err := e.svc.ListDriveSnapshotSchedules(asCaller(caller))
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, sc := range got {
			names = append(names, sc.Name)
		}
		if !slices.Equal(names, want) {
			t.Errorf("%s lists %v, want %v", caller, names, want)
		}
	}
}

func TestDriveScheduleValidation(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")
	for name, mod := range map[string]func(*app.DriveSnapshotScheduleParams){
		"no selector":    func(p *app.DriveSnapshotScheduleParams) {},
		"two selectors":  func(p *app.DriveSnapshotScheduleParams) { p.All, p.Drive = ptr(true), ptr("state") },
		"short interval": func(p *app.DriveSnapshotScheduleParams) { p.All, p.Interval = ptr(true), ptr(14*time.Minute) },
		"offset too big": func(p *app.DriveSnapshotScheduleParams) { p.All, p.Offset = ptr(true), ptr(time.Hour) },
		"keep 0":         func(p *app.DriveSnapshotScheduleParams) { p.All, p.Keep = ptr(true), ptr(0) },
		"keep 1001":      func(p *app.DriveSnapshotScheduleParams) { p.All, p.Keep = ptr(true), ptr(1001) },
		"bad name":       func(p *app.DriveSnapshotScheduleParams) { p.All, p.Name = ptr(true), ptr("Bad Name") },
		"long name":      func(p *app.DriveSnapshotScheduleParams) { p.All, p.Name = ptr(true), ptr("abcdefghijk") },
		"part seconds":   func(p *app.DriveSnapshotScheduleParams) { p.All, p.MaxAge = ptr(true), ptr(1500*time.Millisecond) },
	} {
		p := hourly("x")
		mod(&p)
		if _, err := e.svc.CreateDriveSnapshotSchedule(asCaller("root"), p); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	p := hourly("x")
	p.Drive = ptr("missing")
	if _, err := e.svc.CreateDriveSnapshotSchedule(asCaller("root"), p); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("missing drive: err = %v", err)
	}
}

// A schedule name of the maximum length (10) still gives snapshot names that
// pass the 24-character name rule, and renaming to a longer one is refused.
func TestDriveScheduleMaxNameLength(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")
	p := hourly("abcdefghij")
	p.All = ptr(true)
	e.schedule(t, p)
	if got := e.pass(t, snapClockStart.Add(time.Hour)); got.Runs != 1 || got.Taken != 1 {
		t.Fatalf("run: %+v", got)
	}
	names := e.snapNames(t, "state")
	if len(names) != 1 || names[0] != "abcdefghij-261223-040000" {
		t.Fatalf("snapshots = %v", names)
	}
	if err := nxid.ValidateName(names[0]); err != nil {
		t.Fatalf("scheduled snapshot name %q invalid: %v", names[0], err)
	}
	if _, err := e.svc.UpdateDriveSnapshotSchedule(asCaller("root"), "abcdefghij",
		app.DriveSnapshotScheduleParams{Name: ptr("abcdefghijk")}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("rename to 11 characters: err = %v", err)
	}
}

// Runs fall on the schedule's UTC times, a missed stretch is caught up with
// one snapshot, and each drive keeps the newest Keep (rules 6 to 8).
func TestDriveScheduleRunsAndRetention(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")
	e.drive(t, "other", "someone")
	p := hourly("hourly")
	p.Tags, p.Offset, p.Keep = ptr([]string{"state"}), ptr(15*time.Minute), ptr(2)
	sc := e.schedule(t, p) // created 03:00

	if got := e.pass(t, snapClockStart.Add(10*time.Minute)); got.Runs != 0 {
		t.Fatalf("ran before its first run time: %+v", got)
	}
	first := snapClockStart.Add(15 * time.Minute)
	if got := e.pass(t, first); got.Runs != 1 || got.Taken != 1 {
		t.Fatalf("first run: %+v", got)
	}
	if got := e.pass(t, first.Add(30*time.Second)); got.Runs != 0 {
		t.Fatalf("ran twice in one slot: %+v", got)
	}
	snaps, _ := e.svc.ListDriveSnapshots(asCaller("root"), "state", false)
	if len(snaps) != 1 || snaps[0].Name != "hourly-261223-031500" || snaps[0].Kind != domain.DriveSnapshotScheduled ||
		snaps[0].ScheduleID != sc.ID || snaps[0].CreatedBy != "daemon" || snaps[0].ExpiresAt != nil {
		t.Fatalf("snapshots = %+v", snaps)
	}
	if got := e.snapNames(t, "other"); len(got) != 0 {
		t.Fatalf("unmatched drive snapshotted: %v", got)
	}
	got, _ := e.svc.GetDriveSnapshotSchedule(asCaller("root"), "hourly")
	if got.LastRunAt == nil || !got.LastRunAt.Equal(first) || got.LastError != "" {
		t.Fatalf("run record = %v %q", got.LastRunAt, got.LastError)
	}

	// A manual snapshot doesn't count towards keep.
	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state", Name: "mine"}); err != nil {
		t.Fatal(err)
	}
	// The daemon was down from 04:15 to 09:40: one catch-up run.
	if got := e.pass(t, snapClockStart.Add(75*time.Minute)); got.Taken != 1 {
		t.Fatalf("second run: %+v", got)
	}
	if got := e.pass(t, snapClockStart.Add(6*time.Hour+40*time.Minute)); got.Runs != 1 || got.Taken != 1 || got.Expired != 1 {
		t.Fatalf("catch-up run: %+v", got)
	}
	if got := e.snapNames(t, "state"); !slices.Equal(got, []string{"hourly-261223-094000", "hourly-261223-041500", "mine"}) {
		t.Fatalf("after retention: %v", got)
	}
	dead, _ := e.svc.ListDriveSnapshots(asCaller("root"), "state", true)
	if len(dead) != 1 || dead[0].Name != "hourly-261223-031500" || dead[0].DeletedBy != "daemon" ||
		dead[0].DeleteReason != domain.DriveSnapshotDeletedByRetention {
		t.Fatalf("tombstones = %+v", dead)
	}
	if _, ok := e.fs.snapshots[".drive-snapshots/id-state/"+dead[0].ID]; ok {
		t.Fatal("expired snapshot's data left")
	}
}

// max_age expires older snapshots but always keeps the newest; snapshots of
// a deleted drive keep expiring; a paused schedule takes none.
func TestDriveScheduleMaxAgeDeletedDriveAndPause(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")
	p := hourly("h")
	p.Drive, p.Keep, p.MaxAge = ptr("state"), ptr(100), ptr(90*time.Minute)
	e.schedule(t, p)
	for i := 1; i <= 3; i++ {
		e.pass(t, snapClockStart.Add(time.Duration(i)*time.Hour))
	}
	if got := e.snapNames(t, "state"); len(got) != 2 {
		t.Fatalf("max_age 90m after 3 hourly runs: %v", got)
	}
	if err := e.svc.DeleteDrive(asCaller("root"), "state"); err != nil {
		t.Fatal(err)
	}
	// The pre-delete snapshot never expires; the scheduled ones do, down to
	// the newest.
	e.pass(t, snapClockStart.Add(30*time.Hour))
	snaps, _ := e.svc.ListDriveSnapshots(asCaller("root"), "id-state", false)
	var kinds []domain.DriveSnapshotKind
	for _, s := range snaps {
		kinds = append(kinds, s.Kind)
	}
	slices.Sort(kinds)
	if !slices.Equal(kinds, []domain.DriveSnapshotKind{domain.DriveSnapshotPreDelete, domain.DriveSnapshotScheduled}) {
		t.Fatalf("snapshots of the deleted drive: %+v", snaps)
	}

	e2 := newDriveSnapEnv(t)
	e2.drive(t, "state", "me", "state")
	p = hourly("h")
	p.All, p.Enabled = ptr(true), ptr(false)
	e2.schedule(t, p)
	if got := e2.pass(t, snapClockStart.Add(5*time.Hour)); got.Runs != 0 {
		t.Fatalf("a paused schedule ran: %+v", got)
	}
}

// A failed run is recorded and retried at the next run time.
func TestDriveScheduleFailureRecorded(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")
	p := hourly("h")
	p.All = ptr(true)
	e.schedule(t, p)
	e.fs.failOn = "SnapshotDrive"
	if got := e.pass(t, snapClockStart.Add(time.Hour)); got.Failed != 1 {
		t.Fatalf("pass = %+v", got)
	}
	sc, _ := e.svc.GetDriveSnapshotSchedule(asCaller("root"), "h")
	if !strings.Contains(sc.LastError, "drive state:") || !strings.Contains(sc.LastError, "synthetic failure") {
		t.Fatalf("last_error = %q", sc.LastError)
	}
	e.fs.failOn = ""
	if got := e.pass(t, snapClockStart.Add(time.Hour+time.Minute)); got.Runs != 0 {
		t.Fatalf("retried before the next run time: %+v", got)
	}
	if got := e.pass(t, snapClockStart.Add(2*time.Hour)); got.Taken != 1 {
		t.Fatalf("retry: %+v", got)
	}
	if sc, _ = e.svc.GetDriveSnapshotSchedule(asCaller("root"), "h"); sc.LastError != "" {
		t.Fatalf("last_error after success = %q", sc.LastError)
	}
}

// Snapshots expire by their own expiry, only through the daemon; pre-delete
// snapshots never do.
func TestDriveSnapshotExpiresAt(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")
	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state", Name: "short", ExpiresIn: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateDriveSnapshot(asCaller("me"), app.CreateDriveSnapshotParams{DriveRef: "state", Name: "forever"}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteDrive(asCaller("root"), "state"); err != nil {
		t.Fatal(err)
	}
	snaps, _ := e.svc.ListDriveSnapshots(asCaller("root"), "id-state", false)
	for _, s := range snaps {
		if s.Kind == domain.DriveSnapshotPreDelete {
			at := snapClockStart.Add(time.Minute)
			if _, err := e.svc.SetDriveSnapshotExpiry(asCaller("root"), s.ID, &at); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := e.pass(t, snapClockStart.Add(59*time.Minute)); got.Expired != 0 {
		t.Fatalf("expired early: %+v", got)
	}
	if got := e.pass(t, snapClockStart.Add(time.Hour)); got.Expired != 1 {
		t.Fatalf("pass = %+v", got)
	}
	names := e.snapNames(t, "id-state")
	if len(names) != 2 || slices.Contains(names, "short") || !slices.Contains(names, "forever") {
		t.Fatalf("left = %v", names)
	}
}

// Deleting a schedule keeps its snapshots as manual ones by default, or
// deletes them.
func TestDriveScheduleDelete(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")
	keep, del := hourly("keep"), hourly("del")
	keep.Drive, del.Drive = ptr("state"), ptr("state")
	e.schedule(t, keep)
	e.schedule(t, del)
	e.pass(t, snapClockStart.Add(time.Hour))
	if got := e.snapNames(t, "state"); len(got) != 2 {
		t.Fatalf("both schedules snapshot the drive: %v", got)
	}
	if err := e.svc.DeleteDriveSnapshotSchedule(asCaller("backup"), "keep", false); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteDriveSnapshotSchedule(asCaller("backup"), "del", true); err != nil {
		t.Fatal(err)
	}
	snaps, _ := e.svc.ListDriveSnapshots(asCaller("root"), "state", false)
	if len(snaps) != 1 || snaps[0].Kind != domain.DriveSnapshotManual || snaps[0].ScheduleID != "" ||
		!strings.HasPrefix(snaps[0].Name, "keep-") {
		t.Fatalf("kept = %+v", snaps)
	}
	dead, _ := e.svc.ListDriveSnapshots(asCaller("root"), "state", true)
	if len(dead) != 1 || dead[0].DeleteReason != domain.DriveSnapshotDeletedBySchedule || dead[0].DeletedBy != "backup" {
		t.Fatalf("deleted = %+v", dead)
	}
	if _, err := e.svc.GetDriveSnapshotSchedule(asCaller("root"), "keep"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("schedule left: %v", err)
	}
	// The kept snapshot no longer expires by any schedule.
	if got := e.pass(t, snapClockStart.Add(1000*time.Hour)); got.Expired != 0 {
		t.Fatalf("pass = %+v", got)
	}
}

// A drive an enabled schedule matches gets a pre-delete snapshot even
// without snapshots of its own (rule 3).
func TestDriveSchedulePreDelete(t *testing.T) {
	e := newDriveSnapEnv(t)
	e.drive(t, "state", "me", "state")
	e.drive(t, "scratch", "me")
	p := hourly("h")
	p.Tags = ptr([]string{"state"})
	e.schedule(t, p)
	for _, name := range []string{"state", "scratch"} {
		if err := e.svc.DeleteDrive(asCaller("root"), name); err != nil {
			t.Fatal(err)
		}
	}
	if got := e.snapNames(t, "id-state"); len(got) != 1 || !strings.HasPrefix(got[0], "pre-delete-") {
		t.Fatalf("scheduled drive: %v", got)
	}
	if got := e.snapNames(t, "id-scratch"); len(got) != 0 {
		t.Fatalf("unscheduled drive: %v", got)
	}
}

// Cold drives: offloading a scheduled drive takes a pre-offload snapshot
// under the schedule, and a run on a cold drive is skipped, not staged back
// (rule 11).
func TestDriveScheduleColdDrive(t *testing.T) {
	_, cold := newColdDir(t, false)
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	ds, st := newMockDriveStore(), newTierStorage()
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(ds, st), app.WithDriveSnapshotStore(store), app.WithDriveSnapshotScheduleStore(store),
		app.WithColdDrives(app.ColdDriveConfig{Enabled: true, IdleCooldown: testCooldown, MaxConcurrent: 2}, cold))
	ctx := context.Background()
	d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "data", Size: "1Mi", MountPath: "/data"})
	if err != nil {
		t.Fatal(err)
	}
	sc, err := svc.CreateDriveSnapshotSchedule(ctx, app.DriveSnapshotScheduleParams{
		Name: ptr("h"), All: ptr(true), Interval: ptr(time.Hour), Keep: ptr(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := svc.TierIdleDrives(ctx, later()); n != 1 {
		t.Fatalf("offloaded %d, want 1", n)
	}
	snaps, err := svc.ListDriveSnapshots(ctx, d.ID, false)
	if err != nil || len(snaps) != 1 || snaps[0].Kind != domain.DriveSnapshotPreOffload || snaps[0].ScheduleID != sc.ID ||
		snaps[0].CreatedBy != "daemon" {
		t.Fatalf("pre-offload snapshots = %+v, %v", snaps, err)
	}

	pass := svc.RunDriveSnapshotSchedules(ctx, time.Now().UTC().Add(2*time.Hour))
	if pass.Runs != 1 || pass.Skipped != 1 || pass.Taken != 0 {
		t.Fatalf("pass = %+v", pass)
	}
	got, _ := svc.GetDriveSnapshotSchedule(ctx, "h")
	if got.LastError != "drive data: skipped: cold" {
		t.Fatalf("last_error = %q", got.LastError)
	}
	if cur, _ := ds.GetDrive(ctx, d.ID); cur.EffectiveTier() != domain.DriveTierCold {
		t.Fatalf("a scheduled run staged the drive back: %s", cur.EffectiveTier())
	}
	// Retention leaves the pre-offload snapshot alone (keep 1 counts only
	// scheduled ones).
	if snaps, _ := svc.ListDriveSnapshots(ctx, d.ID, false); len(snaps) != 1 {
		t.Fatalf("snapshots = %+v", snaps)
	}
}
