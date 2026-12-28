// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"io"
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

const driveScopePolicy = `{"nexus": [
	{"principals": ["me"], "capabilities": ["drive:create", "vm:launch"], "vm_scope": {"owner": "self"}},
	{"principals": ["tagged"], "capabilities": ["drive:create"], "vm_scope": {"tags": ["web"]}},
	{"principals": ["open"], "capabilities": ["drive:create", "vm:launch"]},
	{"principals": ["root"], "capabilities": ["*"]}
]}`

type driveScopeEnv struct {
	svc   *app.VMService
	store infra.Store
}

func asCaller(subject string) context.Context {
	return auth.WithPrincipal(context.Background(), auth.Principal{Subject: subject, AuthMethod: "apikey"})
}

// newDriveScopeEnv is a node with a stopped VM "box" owned by "me".
func newDriveScopeEnv(t *testing.T) driveScopeEnv {
	t.Helper()
	pe, err := auth.ParsePolicy([]byte(driveScopePolicy))
	if err != nil {
		t.Fatal(err)
	}
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(store, newMockStorage()), app.WithSnapshotStore(store))
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
	if err := store.Create(context.Background(), &domain.VM{
		ID: "vm-box", Name: "box", Owner: "me", State: domain.VMStateStopped, Image: "alpine:latest",
		Runtime: "io.containerd.runc.v2", CreatedAt: time.Now().UTC(),
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
	}); err != nil {
		t.Fatal(err)
	}
	return driveScopeEnv{svc: svc, store: store}
}

// drive stores a drive, attached to "box" when attached is set.
func (e driveScopeEnv) drive(t *testing.T, name, owner string, attached bool, tags ...string) *domain.Drive {
	t.Helper()
	ctx := context.Background()
	d := &domain.Drive{ID: "id-" + name, Name: name, Owner: owner, Tags: tags,
		SizeBytes: 1 << 20, MountPath: "/mnt/" + name, CreatedAt: time.Now().UTC()}
	if err := e.store.CreateDrive(ctx, d); err != nil {
		t.Fatal(err)
	}
	if attached {
		if err := e.store.AttachDrive(ctx, d.ID, "vm-box", false); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func (e driveScopeEnv) get(t *testing.T, name string) *domain.Drive {
	t.Helper()
	d, err := e.store.ResolveDrive(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

type driveAction struct {
	name     string
	attached bool // the drive is attached to "box" first
	run      func(e driveScopeEnv, ctx context.Context, drive string) error
}

func driveActions() []driveAction {
	attach := func(readOnly bool) func(driveScopeEnv, context.Context, string) error {
		return func(e driveScopeEnv, ctx context.Context, d string) error {
			return e.svc.AttachDriveWithOptions(ctx, d, "box", app.AttachDriveOptions{ReadOnly: readOnly})
		}
	}
	return []driveAction{
		{"get", false, func(e driveScopeEnv, ctx context.Context, d string) error {
			_, err := e.svc.GetDrive(ctx, d)
			return err
		}},
		{"delete", false, func(e driveScopeEnv, ctx context.Context, d string) error {
			return e.svc.DeleteDrive(ctx, d)
		}},
		{"attach", false, attach(false)},
		{"attach read-only", false, attach(true)},
		{"detach", true, func(e driveScopeEnv, ctx context.Context, d string) error {
			return e.svc.DetachDriveFromVM(ctx, d, "box")
		}},
		{"detach without a VM", true, func(e driveScopeEnv, ctx context.Context, d string) error {
			return e.svc.DetachDriveFromVM(ctx, d, "")
		}},
		{"clone", false, func(e driveScopeEnv, ctx context.Context, d string) error {
			_, err := e.svc.CloneDrive(ctx, app.CloneDriveParams{SourceVolumeRef: d, Name: "copy"})
			return err
		}},
		{"pin hot", false, func(e driveScopeEnv, ctx context.Context, d string) error {
			_, err := e.svc.SetDrivePinHot(ctx, d, true)
			return err
		}},
		// Tiering is not configured: the scope is still checked.
		{"stage hot", false, func(e driveScopeEnv, ctx context.Context, d string) error {
			_, err := e.svc.StageDriveHot(ctx, d)
			return err
		}},
	}
}

func wantRefused(t *testing.T, err error, contains ...string) {
	t.Helper()
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("err = %v, want ErrForbidden", err)
	}
	for _, s := range contains {
		if !strings.Contains(err.Error(), s) {
			t.Fatalf("err = %v, want it to contain %q", err, s)
		}
	}
}

// Every drive action checks the drive's own owner, even when the VM involved
// is the caller's.
func TestDriveScopeOwnerSelf(t *testing.T) {
	for _, a := range driveActions() {
		t.Run(a.name, func(t *testing.T) {
			e := newDriveScopeEnv(t)
			e.drive(t, "theirs", "else", a.attached)
			before := e.get(t, "theirs")
			wantRefused(t, a.run(e, asCaller("me"), "theirs"), `"theirs"`)
			after := e.get(t, "theirs")
			if after.PinHot || !slices.Equal(after.Attachments, before.Attachments) {
				t.Errorf("a refused action changed the drive: %+v", after)
			}
			if _, err := e.store.GetDriveByName(context.Background(), "copy"); err == nil {
				t.Error("a refused clone stored a drive")
			}

			e = newDriveScopeEnv(t)
			e.drive(t, "mine", "me", a.attached)
			if err := a.run(e, asCaller("me"), "mine"); err != nil {
				t.Fatalf("own drive: %v", err)
			}
		})
	}
}

// An unowned drive is for operators only, whatever a caller's rules cover.
func TestDriveScopeUnowned(t *testing.T) {
	for _, a := range driveActions() {
		t.Run(a.name, func(t *testing.T) {
			e := newDriveScopeEnv(t)
			e.drive(t, "legacy", "", a.attached)
			for _, who := range []string{"me", "open"} {
				wantRefused(t, a.run(e, asCaller(who), "legacy"), "no owner", "nexus drive set-owner legacy")
			}
			if err := a.run(e, context.Background(), "legacy"); err != nil {
				t.Fatalf("no principal: %v", err)
			}
		})
	}
}

func TestDriveScopeList(t *testing.T) {
	e := newDriveScopeEnv(t)
	e.drive(t, "mine", "me", false)
	e.drive(t, "theirs", "else", false)
	e.drive(t, "web", "else", false, "web")
	e.drive(t, "legacy", "", false)
	for _, c := range []struct {
		name string
		ctx  context.Context
		want []string
	}{
		{"owner self", asCaller("me"), []string{"mine"}},
		{"tags", asCaller("tagged"), []string{"web"}},
		{"unscoped", asCaller("open"), []string{"mine", "theirs", "web"}},
		{"star", asCaller("root"), []string{"legacy", "mine", "theirs", "web"}},
		{"no principal", context.Background(), []string{"legacy", "mine", "theirs", "web"}},
	} {
		drives, err := e.svc.ListDrives(c.ctx)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var names []string
		for _, d := range drives {
			names = append(names, d.Name)
		}
		slices.Sort(names)
		if !slices.Equal(names, c.want) {
			t.Errorf("%s: drives = %v, want %v", c.name, names, c.want)
		}
	}
}

// Actions on a VM that copy or roll back its drives check each drive.
func TestDriveScopeVMActions(t *testing.T) {
	actions := map[string]func(e driveScopeEnv, ctx context.Context) error{
		"snapshot": func(e driveScopeEnv, ctx context.Context) error {
			_, err := e.svc.CreateSnapshot(ctx, "box", "new")
			return err
		},
		"restore": func(e driveScopeEnv, ctx context.Context) error {
			return e.svc.RestoreSnapshot(ctx, "box", "s")
		},
		"clone from snapshot": func(e driveScopeEnv, ctx context.Context) error {
			_, err := e.svc.CloneSnapshot(ctx, "box", "s", "box2")
			return err
		},
		"export": func(e driveScopeEnv, ctx context.Context) error {
			return e.svc.ExportVM(ctx, "box", false, io.Discard)
		},
	}
	for name, run := range actions {
		for _, owner := range []string{"else", ""} {
			t.Run(name+" with a drive of "+`"`+owner+`"`, func(t *testing.T) {
				e := newDriveScopeEnv(t)
				if _, err := e.svc.CreateSnapshot(context.Background(), "box", "s"); err != nil {
					t.Fatal(err)
				}
				e.drive(t, "theirs", owner, true)
				wantRefused(t, run(e, asCaller("me")), `"theirs"`)
			})
		}
		t.Run(name+" with own drive", func(t *testing.T) {
			e := newDriveScopeEnv(t)
			if _, err := e.svc.CreateSnapshot(context.Background(), "box", "s"); err != nil {
				t.Fatal(err)
			}
			e.drive(t, "mine", "me", true)
			if err := run(e, asCaller("me")); err != nil {
				t.Fatal(err)
			}
		})
	}

	// Migration is only checked for the refusal: success needs a peer.
	t.Run("migrate", func(t *testing.T) {
		e := newDriveScopeEnv(t)
		e.drive(t, "theirs", "else", true)
		_, err := e.svc.MigrateVM(asCaller("me"), "box", "node-b", "http://192.0.2.1", false)
		wantRefused(t, err, `"theirs"`)
	})
}

func TestSetDriveOwner(t *testing.T) {
	e := newDriveScopeEnv(t)
	e.drive(t, "legacy", "", false, "old")

	for _, who := range []string{"me", "open", "tagged"} {
		_, err := e.svc.SetDriveOwner(asCaller(who), "legacy", who, nil)
		wantRefused(t, err)
	}
	for name, c := range map[string]struct {
		owner string
		tags  []string
	}{
		"empty owner":  {"", nil},
		"blank owner":  {"  ", nil},
		"invalid tag":  {"me", []string{"ok", "has space"}},
		"empty tag":    {"me", []string{""}},
		"too many tag": {"me", strings.Fields("a b c d e f g h i j k l m n o p q r s t u")},
	} {
		if _, err := e.svc.SetDriveOwner(asCaller("root"), "legacy", c.owner, c.tags); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("%s: err = %v, want ErrValidation", name, err)
		}
	}
	if d := e.get(t, "legacy"); d.Owner != "" || !slices.Equal(d.Tags, []string{"old"}) {
		t.Fatalf("a refused call changed the drive: owner %q tags %v", d.Owner, d.Tags)
	}
	if _, err := e.svc.SetDriveOwner(asCaller("root"), "missing", "me", nil); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("missing drive: err = %v, want ErrNotFound", err)
	}

	for _, c := range []struct {
		name       string
		ctx        context.Context
		owner      string
		tags, want []string
	}{
		{"star, dedup", asCaller("root"), " me ", []string{"web", "db", "web"}, []string{"web", "db"}},
		{"no principal, tags replaced", context.Background(), "else", nil, nil},
	} {
		got, err := e.svc.SetDriveOwner(c.ctx, "legacy", c.owner, c.tags)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, d := range []*domain.Drive{got, e.get(t, "legacy")} {
			if d.Owner != strings.TrimSpace(c.owner) || !slices.Equal(d.Tags, c.want) {
				t.Errorf("%s: owner %q tags %v, want %q %v", c.name, d.Owner, d.Tags, strings.TrimSpace(c.owner), c.want)
			}
		}
	}
}

func TestCreateDriveScope(t *testing.T) {
	e := newDriveScopeEnv(t)
	params := func(name string, tags ...string) domain.CreateDriveParams {
		return domain.CreateDriveParams{Name: name, Size: "1M", MountPath: "/" + name, Tags: tags}
	}
	d, err := e.svc.CreateDrive(asCaller("tagged"), params("web", "web", "web", "extra"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"web", "extra"}
	if got := e.get(t, d.Name); got.Owner != "tagged" || !slices.Equal(got.Tags, want) {
		t.Errorf("stored owner %q tags %v, want tagged %v", got.Owner, got.Tags, want)
	}

	for name, p := range map[string]domain.CreateDriveParams{
		"untagged":  params("plain"),
		"other tag": params("db", "db"),
	} {
		_, err := e.svc.CreateDrive(asCaller("tagged"), p)
		t.Run(name, func(t *testing.T) { wantRefused(t, err) })
	}
	// "web" is protected by the scope that names it.
	_, err = e.svc.CreateDrive(asCaller("me"), params("sneaky", "web"))
	wantRefused(t, err, "protected")
	if drives, err := e.store.ListDrives(context.Background()); err != nil || len(drives) != 1 {
		t.Errorf("drives = %d, %v; want only the accepted one", len(drives), err)
	}
	if _, err := e.svc.CreateDrive(asCaller("tagged"), params("bad", "has space")); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("invalid tag: err = %v, want ErrValidation", err)
	}
}

// Clone does not copy the source's tags; the new drive's tags are checked.
func TestCloneDriveTags(t *testing.T) {
	e := newDriveScopeEnv(t)
	e.drive(t, "src", "me", false, "web")
	_, err := e.svc.CloneDrive(asCaller("me"), app.CloneDriveParams{SourceVolumeRef: "src", Name: "sneaky", Tags: []string{"web"}})
	wantRefused(t, err, "protected")
	d, err := e.svc.CloneDrive(asCaller("me"), app.CloneDriveParams{SourceVolumeRef: "src", Name: "plain"})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.get(t, d.Name); got.Owner != "me" || len(got.Tags) != 0 {
		t.Errorf("clone: owner %q tags %v, want me and none", got.Owner, got.Tags)
	}
}

// Every drive change logs who made it.
func TestDriveChangesLogPrincipal(t *testing.T) {
	e := newDriveScopeEnv(t)
	logs := captureLogs(t)
	me := asCaller("me")
	steps := []struct {
		msg string
		run func() error
	}{
		{"drive created", func() error {
			_, err := e.svc.CreateDrive(me, domain.CreateDriveParams{Name: "data", Size: "1M", MountPath: "/data"})
			return err
		}},
		{"drive attached", func() error { return e.svc.AttachDriveWithOptions(me, "data", "box", app.AttachDriveOptions{}) }},
		{"drive detached", func() error { return e.svc.DetachDriveFromVM(me, "data", "box") }},
		{"drive cloned", func() error {
			_, err := e.svc.CloneDrive(me, app.CloneDriveParams{SourceVolumeRef: "data", Name: "copy"})
			return err
		}},
		{"drive pin_hot changed", func() error { _, err := e.svc.SetDrivePinHot(me, "data", true); return err }},
		{"drive deleted", func() error { return e.svc.DeleteDrive(me, "copy") }},
	}
	for _, s := range steps {
		if err := s.run(); err != nil {
			t.Fatalf("%s: %v", s.msg, err)
		}
	}
	if _, err := e.svc.SetDriveOwner(asCaller("root"), "data", "else", nil); err != nil {
		t.Fatal(err)
	}
	out := logs.String()
	for _, want := range []string{"drive created", "drive attached", "drive detached", "drive cloned",
		"drive pin_hot changed", "drive deleted"} {
		if !logLineHas(out, want, "principal=me") {
			t.Errorf("no %q line with principal=me in:\n%s", want, out)
		}
	}
	if !logLineHas(out, "drive owner assigned", "principal=root") {
		t.Errorf("no owner assignment line with principal=root in:\n%s", out)
	}
}

func logLineHas(out, msg, field string) bool {
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, msg) && strings.Contains(line, field) {
			return true
		}
	}
	return false
}
