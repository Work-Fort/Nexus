// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charmbracelet/log"
	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

const secretCanary = "nexus-secret-canary-3f9a"

// fakeSecretFS keeps what SecretFS would put on the host in memory.
type fakeSecretFS struct {
	mu        sync.Mutex
	setups    map[string][]string // per VM, the content of each setup's files
	mounted   map[string][]domain.SecretInfo
	teardowns map[string]int
	setupErr  error
}

func newFakeSecretFS() *fakeSecretFS {
	return &fakeSecretFS{setups: map[string][]string{}, mounted: map[string][]domain.SecretInfo{}, teardowns: map[string]int{}}
}

func (f *fakeSecretFS) Setup(_ context.Context, id string, files []domain.SecretFile) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.setupErr != nil {
		return "", f.setupErr
	}
	var content []string
	var infos []domain.SecretInfo
	for _, file := range files {
		content = append(content, file.Name+"="+string(file.Content.Bytes()))
		infos = append(infos, file.Info())
	}
	f.setups[id] = append(f.setups[id], strings.Join(content, ","))
	f.mounted[id] = infos
	return "/secrets/" + id, nil
}

func (f *fakeSecretFS) Teardown(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.mounted[id]; ok {
		f.teardowns[id]++
	}
	delete(f.mounted, id)
	return nil
}

func (f *fakeSecretFS) Inspect(id string) ([]domain.SecretInfo, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	infos, ok := f.mounted[id]
	return infos, ok
}

func (f *fakeSecretFS) List() ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var ids []string
	for id := range f.mounted {
		ids = append(ids, id)
	}
	return ids, nil
}

func (f *fakeSecretFS) state(id string) (setups []string, mounted bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, mounted = f.mounted[id]
	return append([]string(nil), f.setups[id]...), mounted
}

func secretParams(name string, onRestart domain.SecretsOnRestart) domain.CreateVMParams {
	return domain.CreateVMParams{
		Name:                 name,
		RestartPolicy:        domain.RestartPolicyAlways,
		RestartStrategy:      domain.RestartStrategyImmediate,
		SecretFiles:          []domain.SecretFile{{Name: "token", Content: domain.SecretContent(secretCanary), UID: 1000, GID: 1000}},
		SecretFilesOnRestart: onRestart,
	}
}

// captureLogs sends the daemon's log output, at debug level, to a buffer.
func captureLogs(t *testing.T) *lockedBuffer {
	buf := &lockedBuffer{}
	log.SetOutput(buf)
	level := log.GetLevel()
	log.SetLevel(log.DebugLevel)
	t.Cleanup(func() {
		log.SetOutput(os.Stderr)
		log.SetLevel(level)
	})
	return buf
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// wantNoCanary fails if v, printed or marshalled, has the secret content.
func wantNoCanary(t *testing.T, what string, v any) {
	t.Helper()
	raw, _ := json.Marshal(v)
	for _, s := range []string{fmt.Sprintf("%v", v), fmt.Sprintf("%+v", v), fmt.Sprintf("%#v", v), string(raw)} {
		if strings.Contains(s, secretCanary) {
			t.Fatalf("%s has the secret content: %s", what, s)
		}
	}
}

func hasSecretMount(mounts []domain.Mount) bool {
	for _, m := range mounts {
		if m.ContainerPath == domain.SecretsMountPath {
			return m.ReadOnly && m.NoSuid && m.NoDev && m.NoExec && m.HostPath != ""
		}
	}
	return false
}

func TestSecretFiles_Lifecycle(t *testing.T) {
	logs := captureLogs(t)
	fs := newFakeSecretFS()
	e := newCrashEnvWith(t, &cni.NoopNetwork{}, func(*app.VMServiceConfig) {}, app.WithSecretFS(fs))
	ctx := context.Background()

	vm, err := e.svc.CreateVM(ctx, secretParams("web", ""))
	if err != nil {
		t.Fatal(err)
	}
	want := []domain.SecretInfo{{Name: "token", Mode: 0o400, UID: 1000, GID: 1000}}
	if !slices.Equal(vm.Secrets, want) || vm.SecretsMissing || vm.AllLabels() != nil {
		t.Fatalf("created: secrets %+v, missing %v", vm.Secrets, vm.SecretsMissing)
	}
	wantNoCanary(t, "the created VM", vm)
	stored, err := e.store.Get(ctx, vm.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !stored.SecretsExpected || stored.Secrets != nil {
		t.Fatalf("stored: expected %v, secrets %+v", stored.SecretsExpected, stored.Secrets)
	}
	wantNoCanary(t, "the stored VM", stored)
	if setups, _ := fs.state(vm.ID); len(setups) != 0 {
		t.Fatalf("set up before the start: %v", setups)
	}

	if err := e.svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if setups, mounted := fs.state(vm.ID); !slices.Equal(setups, []string{"token=" + secretCanary}) || !mounted {
		t.Fatalf("after start: setups %v, mounted %v", setups, mounted)
	}
	if !hasSecretMount(e.rt.lastStartMounts) {
		t.Fatalf("no read-only secrets mount: %+v", e.rt.lastStartMounts)
	}
	got := e.get(vm.ID)
	if !slices.Equal(got.Secrets, want) || got.SecretsMissing {
		t.Fatalf("running: secrets %+v, missing %v", got.Secrets, got.SecretsMissing)
	}
	list, err := e.svc.ListVMs(ctx, domain.VMFilter{})
	if err != nil || len(list) != 1 || !slices.Equal(list[0].Secrets, want) {
		t.Fatalf("list: %+v, %v", list, err)
	}
	wantNoCanary(t, "the listed VMs", list)

	// An explicit stop wipes them, and the VM no longer expects any.
	e.rt.signalFn = func() error { e.rt.exit(vm.ID); return nil }
	if err := e.svc.StopVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if _, mounted := fs.state(vm.ID); mounted {
		t.Fatal("still on the host after the stop")
	}
	got = e.get(vm.ID)
	if len(got.Secrets) != 0 || got.Secrets == nil || got.SecretsMissing || got.SecretsExpected {
		t.Fatalf("stopped: secrets %#v, missing %v, expected %v", got.Secrets, got.SecretsMissing, got.SecretsExpected)
	}

	// A start without secret files has none, and drops the mount.
	if err := e.svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if setups, _ := fs.state(vm.ID); len(setups) != 1 {
		t.Fatalf("set up again without secret files: %v", setups)
	}
	if hasSecretMount(e.rt.lastStartMounts) || !slices.Contains(e.rt.lastStartRemoved, domain.SecretsMountPath) {
		t.Fatalf("start without secret files: mounts %+v, removed %v", e.rt.lastStartMounts, e.rt.lastStartRemoved)
	}

	// Stop and start with new ones.
	if err := e.svc.StopVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	err = e.svc.StartVMWithOptions(ctx, vm.ID, app.StartVMOptions{
		ReplaceSecrets: true,
		SecretFiles:    []domain.SecretFile{{Name: "cap", Content: domain.SecretContent("second"), Mode: 0o440}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if setups, _ := fs.state(vm.ID); len(setups) != 2 || setups[1] != "cap=second" {
		t.Fatalf("start with new secret files: %v", setups)
	}
	if got := e.get(vm.ID); !got.SecretsExpected || !slices.Equal(got.Secrets, []domain.SecretInfo{{Name: "cap", Mode: 0o440}}) {
		t.Fatalf("restarted: %+v", got)
	}

	if err := e.svc.DeleteVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if _, mounted := fs.state(vm.ID); mounted {
		t.Fatal("still on the host after the delete")
	}
	if strings.Contains(logs.String(), secretCanary) || strings.Contains(logs.String(), "second") {
		t.Fatalf("the logs have the secret content:\n%s", logs.String())
	}
}

func TestSecretFiles_CrashRestart(t *testing.T) {
	for _, tc := range []struct {
		onRestart   domain.SecretsOnRestart
		wantSetups  int
		wantMissing bool
	}{
		{"", 1, true},
		{domain.SecretsDrop, 1, true},
		{domain.SecretsKeep, 2, false},
	} {
		t.Run(string(tc.onRestart), func(t *testing.T) {
			fs := newFakeSecretFS()
			e := newCrashEnvWith(t, &cni.NoopNetwork{}, func(*app.VMServiceConfig) {}, app.WithSecretFS(fs))
			events, unsubscribe := e.svc.SubscribeEvents()
			defer unsubscribe()
			id := e.run(secretParams("web", tc.onRestart))

			e.crash(id)
			eventually(t, "the restart", func() bool { return e.starts(id) == 2 })
			setups, mounted := fs.state(id)
			if len(setups) != tc.wantSetups || mounted != !tc.wantMissing {
				t.Fatalf("setups %v, mounted %v", setups, mounted)
			}
			vm := e.get(id)
			if vm.SecretsMissing != tc.wantMissing {
				t.Fatalf("missing = %v, secrets %+v", vm.SecretsMissing, vm.Secrets)
			}
			if tc.wantMissing && vm.AllLabels()[domain.SecretsLabel] != domain.SecretsLabelMissing {
				t.Fatalf("labels = %v", vm.AllLabels())
			}
			// The crash monitor publishes the event just after the runtime
			// counts the start, so wait for it when one is expected.
			var missingEvent *app.VMEvent
			var deadline <-chan time.Time
			if tc.wantMissing {
				deadline = time.After(5 * time.Second)
			}
			for done := false; !done && missingEvent == nil; {
				if deadline == nil {
					select {
					case ev := <-events:
						if ev.Type == app.VMEventSecretsMissing {
							missingEvent = &ev
						}
					default:
						done = true
					}
					continue
				}
				select {
				case ev := <-events:
					if ev.Type == app.VMEventSecretsMissing {
						missingEvent = &ev
					}
				case <-deadline:
					done = true
				}
			}
			if (missingEvent != nil) != tc.wantMissing {
				t.Fatalf("secrets_missing event: %+v", missingEvent)
			}
			if missingEvent != nil && missingEvent.Labels[domain.SecretsLabel] != domain.SecretsLabelMissing {
				t.Fatalf("event labels = %v", missingEvent.Labels)
			}

			// Re-supplying them is a stop and a start with new files.
			e.rt.signalFn = func() error { e.rt.exit(id); return nil }
			if err := e.svc.StopVM(context.Background(), id); err != nil {
				t.Fatal(err)
			}
			if err := e.svc.StartVMWithOptions(context.Background(), id, app.StartVMOptions{
				ReplaceSecrets: true, SecretFiles: []domain.SecretFile{{Name: "token", Content: domain.SecretContent("fresh")}},
			}); err != nil {
				t.Fatal(err)
			}
			if vm := e.get(id); vm.SecretsMissing || len(vm.Secrets) != 1 {
				t.Fatalf("re-supplied: %+v", vm)
			}
		})
	}
}

func TestSecretFiles_DaemonRestart(t *testing.T) {
	fs := newFakeSecretFS()
	e := newCrashEnvWith(t, &cni.NoopNetwork{}, func(*app.VMServiceConfig) {}, app.WithSecretFS(fs))
	ctx := context.Background()
	p := secretParams("kept", "")
	p.RestartPolicy = domain.RestartPolicyNone
	kept := e.run(p)
	p.Name = "lost"
	lost := e.run(p)
	p.Name = "booted"
	p.RestartPolicy = domain.RestartPolicyOnBoot
	booted := e.run(p)
	e.stopMonitor()

	// A new daemon: "kept" is still running, the others died with the host.
	e.rt.setRunning(lost, false)
	e.rt.setRunning(booted, false)
	svc := app.NewVMService(e.store, e.cr, &cni.NoopNetwork{}, app.WithConfig(e.cfg),
		app.WithStopClock(e.clock.now, e.clock.after), app.WithSecretFS(fs))
	events, unsubscribe := svc.SubscribeEvents()
	defer unsubscribe()
	svc.RestoreVMs(ctx)
	t.Cleanup(func() { svc.Shutdown(context.Background()) })

	get := func(id string) *domain.VM {
		vm, err := svc.GetVM(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return vm
	}
	// Still mounted: shown, without content, but not usable for a restart.
	if vm := get(kept); vm.SecretsMissing || len(vm.Secrets) != 1 || vm.Secrets[0].UID != 1000 {
		t.Fatalf("kept: %+v", vm)
	}
	for _, id := range []string{lost, booted} {
		vm := get(id)
		if !vm.SecretsMissing || len(vm.Secrets) != 0 || vm.AllLabels()[domain.SecretsLabel] != domain.SecretsLabelMissing {
			t.Fatalf("%s: missing %v, secrets %+v", vm.Name, vm.SecretsMissing, vm.Secrets)
		}
		if _, mounted := fs.state(id); mounted {
			t.Fatalf("%s: left on the host", vm.Name)
		}
	}
	if vm := get(booted); vm.State != domain.VMStateRunning {
		t.Fatalf("booted: state %s; it must start without its secret files", vm.State)
	}
	if !slices.Contains(e.rt.lastStartRemoved, domain.SecretsMountPath) {
		t.Fatalf("booted: the stale mount was not dropped: %v", e.rt.lastStartRemoved)
	}
	select {
	case ev := <-events:
		if ev.Type != app.VMEventSecretsMissing || ev.VMID != booted {
			t.Fatalf("event = %+v", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no secrets_missing event")
	}

	// An explicit start without secret files clears the label.
	if err := svc.StartVM(ctx, lost); err != nil {
		t.Fatal(err)
	}
	if vm := get(lost); vm.SecretsMissing || vm.SecretsExpected {
		t.Fatalf("lost, started: %+v", vm)
	}
}

func TestSecretFiles_Validation(t *testing.T) {
	ctx := context.Background()
	disabled := newCrashEnv(t)
	if _, err := disabled.svc.CreateVM(ctx, secretParams("web", "")); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("without a SecretFS: %v", err)
	}
	id := disabled.run(domain.CreateVMParams{Name: "plain"})
	disabled.rt.signalFn = func() error { disabled.rt.exit(id); return nil }
	if err := disabled.svc.StopVM(ctx, id); err != nil {
		t.Fatal(err)
	}
	err := disabled.svc.StartVMWithOptions(ctx, id, app.StartVMOptions{ReplaceSecrets: true, SecretFiles: secretParams("", "").SecretFiles})
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("start without a SecretFS: %v", err)
	}

	e := newCrashEnvWith(t, &cni.NoopNetwork{}, func(*app.VMServiceConfig) {}, app.WithSecretFS(newFakeSecretFS()))
	many := make([]domain.SecretFile, domain.MaxSecretFiles+1)
	for i := range many {
		many[i] = domain.SecretFile{Name: fmt.Sprintf("f%d", i)}
	}
	big := domain.SecretContent(make([]byte, domain.MaxSecretFileBytes+1))
	quarter := domain.SecretContent(make([]byte, domain.MaxSecretFileBytes))
	for name, p := range map[string]domain.CreateVMParams{
		"path name":   {SecretFiles: []domain.SecretFile{{Name: "a/b"}}},
		"dot dot":     {SecretFiles: []domain.SecretFile{{Name: ".."}}},
		"long name":   {SecretFiles: []domain.SecretFile{{Name: strings.Repeat("a", 65)}}},
		"duplicate":   {SecretFiles: []domain.SecretFile{{Name: "a"}, {Name: "a"}}},
		"too many":    {SecretFiles: many},
		"big file":    {SecretFiles: []domain.SecretFile{{Name: "a", Content: big}}},
		"too much":    {SecretFiles: []domain.SecretFile{{Name: "a", Content: quarter}, {Name: "b", Content: quarter}, {Name: "c", Content: quarter}, {Name: "d", Content: quarter}, {Name: "e", Content: domain.SecretContent("x")}}},
		"setuid mode": {SecretFiles: []domain.SecretFile{{Name: "a", Mode: 0o4755}}},
		"on restart":  {SecretFiles: []domain.SecretFile{{Name: "a"}}, SecretFilesOnRestart: "maybe"},
	} {
		p.Name = "web"
		if _, err := e.svc.CreateVM(ctx, p); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSecretFiles_SetupFailure(t *testing.T) {
	fs := newFakeSecretFS()
	e := newCrashEnvWith(t, &cni.NoopNetwork{}, func(*app.VMServiceConfig) {}, app.WithSecretFS(fs))
	ctx := context.Background()
	vm, err := e.svc.CreateVM(ctx, secretParams("web", ""))
	if err != nil {
		t.Fatal(err)
	}
	fs.setupErr = errors.New("helper failed")
	if err := e.svc.StartVM(ctx, vm.ID); !errors.Is(err, domain.ErrRuntimeFailed) {
		t.Fatalf("start: %v", err)
	}
	if got := e.get(vm.ID); got.State == domain.VMStateRunning || len(got.Secrets) != 1 {
		t.Fatalf("after a failed start: %+v", got)
	}
	fs.setupErr = nil
	if err := e.svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if setups, _ := fs.state(vm.ID); len(setups) != 1 {
		t.Fatalf("setups = %v", setups)
	}
}

func TestSecretFiles_NotExported(t *testing.T) {
	ctx := context.Background()
	fs := newFakeSecretFS()
	e := newCrashEnvWith(t, &cni.NoopNetwork{}, func(*app.VMServiceConfig) {}, app.WithSecretFS(fs))
	vm, err := e.svc.CreateVM(ctx, secretParams("src", ""))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := e.svc.ExportVM(ctx, vm.ID, false, &buf); err != nil {
		t.Fatal(err)
	}
	zr, err := zstd.NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(secretCanary)) || bytes.Contains(raw, []byte("token")) {
		t.Fatal("the export archive has the secret files")
	}
	if err := e.svc.DeleteVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.ImportVM(ctx, &buf, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := e.get(res.VM.ID); len(got.Secrets) != 0 || got.SecretsMissing || got.SecretsExpected {
		t.Fatalf("imported: %+v", got)
	}
}

// A create or start that fails after the files are decoded and validated, but
// before the VM holds them, wipes them.
func TestSecretFiles_WipedOnEarlyFailure(t *testing.T) {
	ctx := context.Background()
	e := newCrashEnvWith(t, &cni.NoopNetwork{}, func(*app.VMServiceConfig) {}, app.WithSecretFS(newFakeSecretFS()))
	content := domain.SecretContent(secretCanary)
	p := secretParams("web", "")
	p.SecretFiles[0].Content = content
	p.Init = true // templates are not enabled: fails after normalizing
	if _, err := e.svc.CreateVM(ctx, p); err == nil {
		t.Fatal("create with init and no templates succeeded")
	}
	if !bytes.Equal(content, make([]byte, len(secretCanary))) {
		t.Fatalf("create: content not wiped: %q", content.Bytes())
	}

	content = domain.SecretContent(secretCanary)
	err := e.svc.StartVMWithOptions(ctx, "no-such-vm", app.StartVMOptions{
		ReplaceSecrets: true,
		SecretFiles:    []domain.SecretFile{{Name: "token", Content: content}},
	})
	if err == nil {
		t.Fatal("start of a missing VM succeeded")
	}
	if !bytes.Equal(content, make([]byte, len(secretCanary))) {
		t.Fatalf("start: content not wiped: %q", content.Bytes())
	}

	content = domain.SecretContent(secretCanary)
	big := domain.SecretContent(make([]byte, domain.MaxSecretFileBytes+1))
	err = e.svc.StartVMWithOptions(ctx, "no-such-vm", app.StartVMOptions{
		ReplaceSecrets: true,
		SecretFiles:    []domain.SecretFile{{Name: "token", Content: content}, {Name: "big", Content: big}},
	})
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("start with an oversized file: %v", err)
	}
	if !bytes.Equal(content, make([]byte, len(secretCanary))) {
		t.Fatalf("start validation: content not wiped: %q", content.Bytes())
	}

	content = domain.SecretContent(secretCanary)
	if _, err := e.svc.CreateVM(ctx, domain.CreateVMParams{
		SecretFiles: []domain.SecretFile{{Name: "token", Content: content}},
	}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("create without a name: %v", err)
	}
	if !bytes.Equal(content, make([]byte, len(secretCanary))) {
		t.Fatalf("create validation: content not wiped: %q", content.Bytes())
	}
}
