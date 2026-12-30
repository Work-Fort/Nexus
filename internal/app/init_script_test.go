// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

const (
	runcRuntime = "io.containerd.runc.v2"
	kataRuntime = "io.containerd.kata.v2"
	cgroupDir   = "/sys/fs/cgroup/init"
)

type initEnv struct {
	svc       *app.VMService
	store     *mockStore
	runtime   *mockRuntime
	templates *mockTemplateStore
}

// newInitEnv has one template, "custom", which is also the one for alpine.
func newInitEnv(t *testing.T, defaultRuntime, script string, metrics app.MetricsConfig) *initEnv {
	t.Helper()
	t.Setenv("TMPDIR", t.TempDir()) // where init scripts are written
	e := &initEnv{store: newMockStore(), runtime: newMockRuntime(), templates: newMockTemplateStore()}
	e.runtime.detectDistro = "alpine"
	e.templates.templates["tpl"] = &domain.Template{ID: "tpl", Name: "custom", Distro: "alpine", Script: script}
	e.svc = app.NewVMService(e.store, e.runtime, &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{DefaultImage: "alpine", DefaultRuntime: defaultRuntime, Metrics: metrics}),
		app.WithTemplateStore(e.templates),
		app.WithDeviceStore(newMockDeviceStore()))
	return e
}

// takeScript returns the VM's init script and removes it, so that the next call
// sees only what was written since.
func takeScript(t *testing.T, vmID string) string {
	t.Helper()
	path := filepath.Join(os.TempDir(), "nexus-init", vmID+".sh")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestInitScriptExecCgroup(t *testing.T) {
	const script = "#!/bin/sh\nexport container=docker\nexec /lib/systemd/systemd"
	for _, tc := range []struct {
		name, defaultRuntime, runtime, template, script string
		before                                          string // what precedes the added line
		kata                                            bool
	}{
		{name: "kata", defaultRuntime: runcRuntime, runtime: kataRuntime, script: script, before: "#!/bin/sh\n", kata: true},
		{name: "runc", defaultRuntime: kataRuntime, runtime: runcRuntime, script: script},
		{name: "default kata", defaultRuntime: kataRuntime, script: script, before: "#!/bin/sh\n", kata: true},
		{name: "default runc", defaultRuntime: runcRuntime, script: script},
		{name: "template by name", runtime: kataRuntime, template: "custom", script: "#!/bin/bash -e\nexec /sbin/init\n", before: "#!/bin/bash -e\n", kata: true},
		{name: "no shebang", runtime: kataRuntime, script: "# comment\nexec /sbin/init", kata: true},
		{name: "no shebang on runc", runtime: runcRuntime, script: "exec /sbin/init"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newInitEnv(t, tc.defaultRuntime, tc.script, app.MetricsConfig{})
			vm, err := e.svc.CreateVM(context.Background(), domain.CreateVMParams{
				Name: "vm", Init: true, Runtime: tc.runtime, TemplateName: tc.template,
			})
			if err != nil {
				t.Fatal(err)
			}
			got := takeScript(t, vm.ID)
			if !tc.kata {
				if got != tc.script {
					t.Fatalf("script = %q, want it unchanged", got)
				}
				return
			}
			rest, ok := strings.CutPrefix(got, tc.before)
			line, rest, _ := strings.Cut(rest, "\n")
			if !ok || !strings.HasPrefix(line, "mkdir -p "+cgroupDir+" ") {
				t.Fatalf("script = %q, want the cgroup created right after %q", got, tc.before)
			}
			if tc.before+rest != tc.script {
				t.Fatalf("script = %q, want the rest unchanged", got)
			}
		})
	}
}

// Every path that writes the script adds the line, also for a VM whose record
// has no runtime.
func TestInitScriptExecCgroupOnEveryWrite(t *testing.T) {
	ctx := context.Background()
	e := newInitEnv(t, kataRuntime, "#!/bin/sh\nexec /sbin/init", app.MetricsConfig{})
	vm := &domain.VM{ID: "vm-1", Name: "vm", Image: "alpine", Init: true, TemplateID: "tpl", State: domain.VMStateStopped, MemoryMiB: 512}
	if err := e.store.Create(ctx, vm); err != nil {
		t.Fatal(err)
	}
	device, err := e.svc.CreateDevice(ctx, domain.CreateDeviceParams{
		Name: "dev", HostPath: "/dev/null", ContainerPath: "/dev/x", Permissions: "rw",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		name string
		run  func() error
	}{
		{"recreate", func() error { return e.svc.AttachDevice(ctx, device.ID, vm.ID) }},
		{"update image", func() error { _, err := e.svc.UpdateImage(ctx, vm.ID, "alpine:2"); return err }},
		{"start", func() error { return e.svc.StartVM(ctx, vm.ID) }},
	} {
		if err := step.run(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if got := takeScript(t, vm.ID); strings.Count(got, cgroupDir) != 1 {
			t.Errorf("%s: script = %q, want one line creating the cgroup", step.name, got)
		}
	}
}

func TestInitScriptExecCgroupFailureDoesNotStopBoot(t *testing.T) {
	metrics := app.MetricsConfig{NodeExporterPath: "/opt/node_exporter", ListenPort: 9100}
	e := newInitEnv(t, kataRuntime, "#!/bin/sh\nset -e\necho booted\nexit 0\nexec /sbin/init", metrics)
	vm, err := e.svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "vm", Init: true})
	if err != nil {
		t.Fatal(err)
	}
	script := takeScript(t, vm.ID)
	if !strings.Contains(script, "rc-update add node_exporter") {
		t.Errorf("script = %q, want the metrics service too", script)
	}
	script = strings.ReplaceAll(script, cgroupDir, "/dev/null/init") // can't be created
	out, err := exec.Command("/bin/sh", "-e", "-c", script).CombinedOutput()
	if err != nil || string(out) != "booted\n" {
		t.Fatalf("output %q, err %v; want it to carry on silently", out, err)
	}
}
