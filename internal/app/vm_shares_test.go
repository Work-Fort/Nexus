// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

// shareEnv has these shares, whose host paths are real directories:
//
//	accounts  subpaths only; has a/, b/, a/deep/, file and some symlinks
//	tools     exact name only; has x/
//	work      subpaths, writable; has x/
//	ca        attached to every VM
//	clash     mounted where accounts/a is
type shareEnv struct {
	svc   *app.VMService
	store *mockStore
	rt    *mockRuntime
	dir   string
}

func newShareEnv(t *testing.T) shareEnv {
	t.Helper()
	e := shareEnv{store: newMockStore(), rt: newMockRuntime(), dir: t.TempDir()}
	for _, d := range []string{"accounts/a/deep", "accounts/b", "tools/x", "work/x", "ca", "clash", "outside", "accounts-evil"} {
		if err := os.MkdirAll(filepath.Join(e.dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(e.dir, "accounts/file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"escape": "../outside", "prefix": "../accounts-evil", "self": ".", "inside": "b", "dangling": "gone",
	} {
		if err := os.Symlink(target, filepath.Join(e.dir, "accounts", link)); err != nil {
			t.Fatal(err)
		}
	}
	e.svc = app.NewVMService(e.store, e.rt, &cni.NoopNetwork{})
	e.configure(e.shares())
	return e
}

func (e shareEnv) shares() []domain.HostShare {
	return []domain.HostShare{
		{Name: "accounts", HostPath: filepath.Join(e.dir, "accounts"), ContainerPath: "/run/accounts", AllowSubpaths: true, SubpathsOnly: true},
		{Name: "tools", HostPath: filepath.Join(e.dir, "tools"), ContainerPath: "/tools"},
		{Name: "work", HostPath: filepath.Join(e.dir, "work"), ContainerPath: "/work", AllowSubpaths: true, Writable: true},
		{Name: "ca", HostPath: filepath.Join(e.dir, "ca"), ContainerPath: "/ca", AutoAttach: true},
		{Name: "clash", HostPath: filepath.Join(e.dir, "clash"), ContainerPath: "/run/accounts/a"},
	}
}

func (e shareEnv) configure(shares []domain.HostShare) {
	app.WithConfig(app.VMServiceConfig{HostShares: shares})(e.svc)
}

func (e shareEnv) mount(hostPath, containerPath string, readOnly bool) domain.Mount {
	return domain.Mount{HostPath: filepath.Join(e.dir, hostPath), ContainerPath: containerPath, ReadOnly: readOnly, NoSuid: true, NoDev: true}
}

func (e shareEnv) create(t *testing.T, shares ...string) *domain.VM {
	t.Helper()
	vm, err := e.svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "vm", Shares: shares})
	if err != nil {
		t.Fatal(err)
	}
	return vm
}

func (e shareEnv) wantShares(t *testing.T, id string, want ...string) {
	t.Helper()
	vm, err := e.store.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(vm.Shares, want) {
		t.Errorf("stored shares = %v, want %v", vm.Shares, want)
	}
}

func TestHostShareSubpathMounts(t *testing.T) {
	ctx := context.Background()
	e := newShareEnv(t)
	vm := e.create(t, "work/x", "accounts/a", "accounts/inside", "accounts/a")
	e.wantShares(t, vm.ID, "accounts/a", "accounts/inside", "ca", "work/x")
	want := []domain.Mount{
		e.mount("accounts/a", "/run/accounts/a", true),
		e.mount("accounts/inside", "/run/accounts/inside", true),
		e.mount("ca", "/ca", true),
		e.mount("work/x", "/work/x", false),
	}
	if !slices.Equal(e.rt.lastMounts, want) {
		t.Errorf("create mounts:\n got %+v\nwant %+v", e.rt.lastMounts, want)
	}

	if _, err := e.svc.UpdateImage(ctx, vm.ID, "other"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(e.rt.lastMounts, want) {
		t.Errorf("image update mounts: %+v", e.rt.lastMounts)
	}
	if err := e.svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(e.rt.lastStartMounts, want) {
		t.Errorf("start mounts: %+v", e.rt.lastStartMounts)
	}
}

func TestHostShareSubpathRejected(t *testing.T) {
	ctx := context.Background()
	for name, shares := range map[string][]string{
		"subpath not allowed":   {"tools/x"},
		"root of subpaths_only": {"accounts"},
		"unknown parent":        {"nope/a"},
		"missing":               {"accounts/c"},
		"dangling symlink":      {"accounts/dangling"},
		"file":                  {"accounts/file"},
		"traversal":             {"accounts/../outside"},
		"absolute":              {"accounts//etc"},
		"empty":                 {"accounts/"},
		"symlink out":           {"accounts/escape"},
		"symlink to lookalike":  {"accounts/prefix"},
		"symlink to the root":   {"accounts/self"},
		"same container_path":   {"accounts/a", "clash"},
		"nested read-only":      {"accounts/a", "accounts/a/deep"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newShareEnv(t)
			if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "new", Shares: shares}); !errors.Is(err, domain.ErrValidation) {
				t.Errorf("create: %v, want ErrValidation", err)
			}
			vm := e.create(t, "tools")
			e.rt.opOrder = nil
			if _, err := e.svc.UpdateShares(ctx, vm.ID, shares); !errors.Is(err, domain.ErrValidation) {
				t.Errorf("update: %v, want ErrValidation", err)
			}
			if _, err := e.svc.PatchShares(ctx, vm.ID, shares, nil); !errors.Is(err, domain.ErrValidation) {
				t.Errorf("patch: %v, want ErrValidation", err)
			}
			e.wantShares(t, vm.ID, "ca", "tools")
			if len(e.rt.opOrder) != 0 {
				t.Errorf("runtime calls = %v, want none", e.rt.opOrder)
			}
		})
	}
}

// What was fine at create time is checked again before the VM runs.
func TestHostShareSubpathRecheckedOnStart(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(t *testing.T, e shareEnv){
		"directory removed": func(t *testing.T, e shareEnv) {
			if err := os.Remove(filepath.Join(e.dir, "accounts/b")); err != nil {
				t.Fatal(err)
			}
		},
		"replaced by a symlink out": func(t *testing.T, e shareEnv) {
			p := filepath.Join(e.dir, "accounts/b")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(e.dir, "outside"), p); err != nil {
				t.Fatal(err)
			}
		},
		"subpaths no longer allowed": func(_ *testing.T, e shareEnv) {
			shares := e.shares()
			shares[0].AllowSubpaths, shares[0].SubpathsOnly = false, false
			e.configure(shares)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newShareEnv(t)
			vm := e.create(t, "accounts/b")
			change(t, e)
			e.rt.opOrder = nil
			if err := e.svc.StartVM(ctx, vm.ID); !errors.Is(err, domain.ErrValidation) {
				t.Errorf("start: %v, want ErrValidation", err)
			}
			if _, err := e.svc.UpdateImage(ctx, vm.ID, "other"); !errors.Is(err, domain.ErrValidation) {
				t.Errorf("update image: %v, want ErrValidation", err)
			}
			if _, err := e.svc.UpdateRestartPolicy(ctx, vm.ID, domain.RestartPolicyAlways, domain.RestartStrategyImmediate); err != nil {
				t.Fatal(err)
			}
			e.svc.RestoreVMs(ctx)
			for _, op := range e.rt.opOrder {
				if op == "start" || op == "create" || op == "delete" {
					t.Errorf("runtime calls = %v", e.rt.opOrder)
				}
			}
			// Detaching the entry makes the VM usable again.
			if _, err := e.svc.PatchShares(ctx, vm.ID, nil, []string{"accounts/b"}); err != nil {
				t.Fatal(err)
			}
			if err := e.svc.StartVM(ctx, vm.ID); err != nil {
				t.Errorf("start without it: %v", err)
			}
		})
	}
}

// A root attached before subpaths_only was set must not stay reachable.
func TestHostShareRootRefusedOnceSubpathsOnly(t *testing.T) {
	ctx := context.Background()
	e := newShareEnv(t)
	vm := e.create(t, "tools")
	shares := e.shares()
	shares[1].SubpathsOnly = true
	e.configure(shares)
	if err := e.svc.StartVM(ctx, vm.ID); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("start: %v, want ErrValidation", err)
	}
}

func TestImportVMHostShares(t *testing.T) {
	ctx := context.Background()
	e := newShareEnv(t)
	for _, bad := range []string{"accounts", "accounts/c", "accounts/escape", "tools/x"} {
		_, err := e.svc.ImportVM(ctx, archive(t, app.ExportManifest{VM: app.ManifestVM{Shares: []string{bad}}}, 0), false)
		if !errors.Is(err, domain.ErrValidation) {
			t.Errorf("import with %q: %v, want ErrValidation", bad, err)
		}
	}
	res, err := e.svc.ImportVM(ctx, archive(t, app.ExportManifest{VM: app.ManifestVM{Shares: []string{"accounts/a", "elsewhere"}}}, 0), false)
	if err != nil {
		t.Fatal(err)
	}
	if want := []domain.Mount{e.mount("accounts/a", "/run/accounts/a", true)}; !slices.Equal(e.rt.lastMounts, want) {
		t.Errorf("import mounts = %+v, want %+v", e.rt.lastMounts, want)
	}
	if err := e.svc.StartVM(ctx, res.VM.ID); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateAndPatchShares(t *testing.T) {
	ctx := context.Background()
	e := newShareEnv(t)
	vm := e.create(t, "tools")
	e.rt.opOrder = nil

	for _, step := range []struct {
		name string
		do   func() (*domain.VM, error)
		want []string
	}{
		{"add", func() (*domain.VM, error) {
			return e.svc.PatchShares(ctx, "vm", []string{"accounts/a"}, nil)
		}, []string{"accounts/a", "ca", "tools"}},
		{"swap", func() (*domain.VM, error) {
			return e.svc.PatchShares(ctx, "vm", []string{"accounts/b"}, []string{"accounts/a"})
		}, []string{"accounts/b", "ca", "tools"}},
		{"remove, also one it doesn't have", func() (*domain.VM, error) {
			return e.svc.PatchShares(ctx, "vm", nil, []string{"tools", "accounts/a"})
		}, []string{"accounts/b", "ca"}},
		{"replace", func() (*domain.VM, error) {
			return e.svc.UpdateShares(ctx, "vm", []string{"work/x", "accounts/a"})
		}, []string{"accounts/a", "ca", "work/x"}},
	} {
		got, err := step.do()
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if !slices.Equal(got.Shares, step.want) {
			t.Errorf("%s: returned %v, want %v", step.name, got.Shares, step.want)
		}
		e.wantShares(t, vm.ID, step.want...)
		if len(e.rt.lastMounts) != len(step.want) {
			t.Errorf("%s: mounts = %+v", step.name, e.rt.lastMounts)
		}
	}
	// Create and Delete would discard the root filesystem.
	for _, op := range e.rt.opOrder {
		if op != "stop" && op != "recreate" {
			t.Errorf("runtime calls = %v", e.rt.opOrder)
			break
		}
	}

	if err := e.svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	want := []domain.Mount{e.mount("accounts/a", "/run/accounts/a", true), e.mount("ca", "/ca", true), e.mount("work/x", "/work/x", false)}
	if !slices.Equal(e.rt.lastStartMounts, want) {
		t.Errorf("start mounts = %+v, want %+v", e.rt.lastStartMounts, want)
	}

	// Running.
	if _, err := e.svc.UpdateShares(ctx, vm.ID, nil); !errors.Is(err, domain.ErrInvalidState) {
		t.Errorf("update while running: %v, want ErrInvalidState", err)
	}
	if _, err := e.svc.PatchShares(ctx, vm.ID, nil, []string{"work/x"}); !errors.Is(err, domain.ErrInvalidState) {
		t.Errorf("patch while running: %v, want ErrInvalidState", err)
	}
	e.wantShares(t, vm.ID, "accounts/a", "ca", "work/x")

	if err := e.svc.StopVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.UpdateShares(ctx, vm.ID, nil); err != nil {
		t.Fatal(err)
	}
	e.wantShares(t, vm.ID, "ca")
}

func TestPatchSharesBadInput(t *testing.T) {
	ctx := context.Background()
	e := newShareEnv(t)
	vm := e.create(t, "tools")
	for name, in := range map[string][2][]string{
		"nothing":             {},
		"blank":               {{" "}, nil},
		"added and removed":   {{"work/x"}, {"work/x"}},
		"removes auto_attach": {nil, {"ca"}},
	} {
		if _, err := e.svc.PatchShares(ctx, vm.ID, in[0], in[1]); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("%s: %v, want ErrValidation", name, err)
		}
	}
	if _, err := e.svc.PatchShares(ctx, "missing", []string{"tools"}, nil); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("missing VM: %v, want ErrNotFound", err)
	}
	e.wantShares(t, vm.ID, "ca", "tools")
}

func TestUpdateSharesRollsBackAndSyncs(t *testing.T) {
	ctx := context.Background()
	e := newShareEnv(t)
	vm := e.create(t, "tools")
	syncer := &fakeClusterSyncer{}
	e.svc.SetClusterSync(syncer, "node-a")

	e.rt.createErr = errors.New("boom")
	if _, err := e.svc.UpdateShares(ctx, vm.ID, []string{"accounts/a"}); !errors.Is(err, domain.ErrRuntimeFailed) {
		t.Errorf("err = %v, want ErrRuntimeFailed", err)
	}
	e.wantShares(t, vm.ID, "ca", "tools")
	if len(syncer.syncedVMs) != 0 {
		t.Errorf("synced after a failure: %v", syncer.syncedVMs)
	}

	e.rt.createErr = nil
	if _, err := e.svc.UpdateShares(ctx, vm.ID, []string{"accounts/a"}); err != nil {
		t.Fatal(err)
	}
	if len(syncer.syncedVMs) != 1 {
		t.Errorf("synced = %v, want once", syncer.syncedVMs)
	}
}

func TestShareMounts(t *testing.T) {
	e := newShareEnv(t)
	vm := &domain.VM{Shares: []string{"work/x", "tools", "ca", "gone", "tools", " ", "accounts"}}
	got := e.svc.ShareMounts(vm)
	want := []domain.ShareMount{
		{Entry: "work/x", ContainerPath: "/work/x", Writable: true},
		{Entry: "tools", ContainerPath: "/tools"},
		{Entry: "ca", ContainerPath: "/ca"},
		// "gone" isn't configured and "accounts" is subpaths only: left out.
	}
	if !slices.Equal(got, want) {
		t.Errorf("ShareMounts = %+v, want %+v", got, want)
	}
	if got := e.svc.ShareMounts(&domain.VM{}); got != nil {
		t.Errorf("no shares: %+v, want nil", got)
	}
	var none *app.VMService
	if got := none.ShareMounts(vm); got != nil {
		t.Errorf("nil service: %+v, want nil", got)
	}
}
