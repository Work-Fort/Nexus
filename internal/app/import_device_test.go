// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cdi"
)

const devicePolicy = `{
	"nexus": [
		{"principals": ["agent-launch"], "capabilities": ["vm:launch"], "limits": {}},
		{"principals": ["agent-attach"], "capabilities": ["vm:launch", "device:attach"], "limits": {}},
		{"principals": ["agent-dev"], "capabilities": ["vm:launch", "node:admin"], "limits": {"vm_device_classes": ["device", "npu"]}},
		{"principals": ["agent-gpu"], "capabilities": ["vm:launch", "node:admin"], "limits": {"job_device_classes": ["gpu"], "vm_device_classes": ["gpu", "device"]}}
	]
}`

// newDeviceEnv is a quota env under devicePolicy, with one CDI device defined.
func newDeviceEnv(t *testing.T) quotaEnv {
	t.Helper()
	dir := t.TempDir()
	spec := `{"cdiVersion":"0.6.0","kind":"vendor.example/npu","devices":[{"name":"0","containerEdits":{}}]}`
	if err := os.WriteFile(filepath.Join(dir, "npu.json"), []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	gpu := `{"cdiVersion":"0.6.0","kind":"vendor.example/gpu","devices":[{"name":"0","containerEdits":{}}]}`
	if err := os.WriteFile(filepath.Join(dir, "gpu.json"), []byte(gpu), 0o600); err != nil {
		t.Fatal(err)
	}
	e := newQuotaEnv(t, 9)
	e.openGate()
	app.WithConfig(app.VMServiceConfig{CDIDirs: []string{dir}})(e.svc)
	app.WithCDIResolver(cdi.Resolver{})(e.svc)
	pe, err := auth.ParsePolicy([]byte(devicePolicy))
	if err != nil {
		t.Fatal(err)
	}
	e.svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
	return e
}

func as(subject string) context.Context {
	return auth.WithPrincipal(context.Background(), auth.Principal{Subject: subject, AuthMethod: "apikey"})
}

func dev(hostPath string) app.ManifestDevice {
	return app.ManifestDevice{Name: "dev0", HostPath: hostPath, ContainerPath: "/dev/x", Permissions: "rw"}
}

func (e quotaEnv) importDevices(t *testing.T, ctx context.Context, strict bool, devices ...app.ManifestDevice) (*app.ImportResult, error) {
	t.Helper()
	return e.svc.ImportVM(ctx, archive(t, app.ExportManifest{
		VM:      app.ManifestVM{MemoryMiB: 512},
		Devices: devices,
		Drives:  []app.ManifestDrive{drive("data", "1Mi")},
	}, 16), strict)
}

func (e quotaEnv) devices(t *testing.T) []*domain.Device {
	t.Helper()
	devices, err := e.store.ListDevices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return devices
}

func TestImportDevicesRejected(t *testing.T) {
	plain := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(plain, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	with := func(edit func(*app.ManifestDevice)) app.ManifestDevice {
		d := dev("/dev/null")
		edit(&d)
		return d
	}
	tests := []struct {
		name    string
		subject string
		strict  bool
		device  app.ManifestDevice
		want    error
	}{
		{"no node:admin", "agent-launch", false, dev("/dev/null"), domain.ErrForbidden},
		{"no node:admin for a missing device", "agent-launch", false, dev("/dev/nope"), domain.ErrForbidden},
		{"device:attach alone does not define", "agent-attach", false, dev("/dev/null"), domain.ErrForbidden},
		{"dangerous device", "agent-dev", false, dev("/dev/mem"), domain.ErrForbidden},
		{"raw disk even when missing", "agent-dev", false, dev("/dev/sdz"), domain.ErrForbidden},
		{"unknown principal", "stranger", false, dev("/dev/null"), domain.ErrForbidden},
		{"gpu without the gpu limit", "agent-dev", false, dev("/dev/dri/renderD128"), domain.ErrForbidden},
		{"CDI gpu without the gpu limit", "agent-dev", false, dev("vendor.example/gpu=0"), domain.ErrForbidden},
		{"bad name", "agent-dev", false, with(func(d *app.ManifestDevice) { d.Name = "../x" }), domain.ErrValidation},
		{"no host path", "agent-dev", false, dev(""), domain.ErrValidation},
		{"relative host path", "agent-dev", false, dev("dev/dri/renderD128"), domain.ErrValidation},
		{"bad permissions", "agent-dev", false, with(func(d *app.ManifestDevice) { d.Permissions = "rx" }), domain.ErrValidation},
		{"relative container path", "agent-dev", false, with(func(d *app.ManifestDevice) { d.ContainerPath = "x" }), domain.ErrValidation},
		{"not a device file", "agent-dev", false, dev(plain), domain.ErrValidation},
		{"missing device when strict", "agent-dev", true, dev("/dev/nope"), domain.ErrValidation},
		{"unknown CDI device when strict", "agent-dev", true, dev("vendor.example/npu=9"), domain.ErrValidation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newDeviceEnv(t)
			_, err := e.importDevices(t, as(tt.subject), tt.strict, tt.device)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			vms, drives := e.counts(t)
			if vms != 0 || drives != 0 || len(e.devices(t)) != 0 {
				t.Fatalf("left %d VMs, %d drives, %d devices", vms, drives, len(e.devices(t)))
			}
		})
	}
}

func TestImportDevicesAllowed(t *testing.T) {
	tests := []struct {
		name          string
		ctx           context.Context
		device        app.ManifestDevice
		containerPath string
		perms         string
	}{
		{"node:admin", as("agent-dev"), dev("/dev/null"), "/dev/x", "rw"},
		{"gpu device with the gpu limit", as("agent-gpu"), app.ManifestDevice{Name: "gpu", HostPath: "vendor.example/gpu=0"}, "vendor.example/gpu=0", "rwm"},
		{"loopback", context.Background(), dev("/dev/null"), "/dev/x", "rw"},
		{"CDI defaults", as("agent-dev"), app.ManifestDevice{Name: "npu", HostPath: "vendor.example/npu=0"}, "vendor.example/npu=0", "rwm"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newDeviceEnv(t)
			res, err := e.importDevices(t, tt.ctx, true, tt.device)
			if err != nil {
				t.Fatal(err)
			}
			got := e.devices(t)
			if len(got) != 1 || len(res.Warnings) != 0 {
				t.Fatalf("devices = %d, warnings = %v", len(got), res.Warnings)
			}
			if got[0].VMID != res.VM.ID || got[0].ContainerPath != tt.containerPath || got[0].Permissions != tt.perms {
				t.Fatalf("device = %+v", got[0])
			}
		})
	}
}

func TestImportMissingDeviceWarns(t *testing.T) {
	for _, hostPath := range []string{"/dev/nope", "vendor.example/npu=9"} {
		t.Run(hostPath, func(t *testing.T) {
			e := newDeviceEnv(t)
			res, err := e.importDevices(t, as("agent-dev"), false, dev(hostPath))
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Warnings) != 1 || len(e.devices(t)) != 0 {
				t.Fatalf("warnings = %v, devices = %d", res.Warnings, len(e.devices(t)))
			}
		})
	}
}

func TestCreateDeviceNeedsNodeAdmin(t *testing.T) {
	e := newDeviceEnv(t)
	params := domain.CreateDeviceParams{Name: "null", HostPath: "/dev/null", ContainerPath: "/dev/x", Permissions: "rw"}
	for _, subject := range []string{"agent-launch", "agent-attach", "stranger"} {
		if _, err := e.svc.CreateDevice(as(subject), params); !errors.Is(err, domain.ErrForbidden) {
			t.Fatalf("%s: err = %v, want ErrForbidden", subject, err)
		}
	}
	if len(e.devices(t)) != 0 {
		t.Fatalf("devices = %d after refused creates", len(e.devices(t)))
	}
	if _, err := e.svc.CreateDevice(as("agent-dev"), params); err != nil {
		t.Fatalf("node:admin create: %v", err)
	}
}

func TestCreateDeviceRefusesDangerousEvenForNodeAdmin(t *testing.T) {
	for _, hostPath := range []string{"/dev/mem", "/dev/kmem", "/dev/port", "/dev/sda", "/dev/nvme0n1"} {
		t.Run(hostPath, func(t *testing.T) {
			e := newDeviceEnv(t)
			for _, ctx := range []context.Context{as("agent-dev"), context.Background()} {
				_, err := e.svc.CreateDevice(ctx, domain.CreateDeviceParams{Name: "d", HostPath: hostPath, ContainerPath: "/dev/x", Permissions: "rw"})
				if !errors.Is(err, domain.ErrForbidden) {
					t.Fatalf("err = %v, want ErrForbidden", err)
				}
			}
		})
	}
}

func TestCreateDeviceDangerousAllowlisted(t *testing.T) {
	e := newDeviceEnv(t)
	// The guard skips a listed path; /dev/sdz is listed but missing, so the
	// presence check, not the guard, refuses it.
	app.WithConfig(app.VMServiceConfig{DangerousDeviceAllow: []string{"/dev/sdz"}})(e.svc)
	_, err := e.svc.CreateDevice(as("agent-dev"), domain.CreateDeviceParams{Name: "d", HostPath: "/dev/sdz", ContainerPath: "/dev/x", Permissions: "rw"})
	if errors.Is(err, domain.ErrForbidden) || !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("err = %v, want the presence check's validation error, not the guard", err)
	}
}
