// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

type fakeInventory struct {
	inv domain.HostInventory
	err error
}

func (f *fakeInventory) Probe(context.Context) (domain.HostInventory, error) { return f.inv, f.err }

func gpuInventory() *fakeInventory {
	return &fakeInventory{inv: domain.HostInventory{Devices: map[domain.DeviceClass][]domain.HostDevice{
		domain.DeviceClassGPU: {{Path: "/dev/kfd", Shared: true}, {Path: "/dev/dri/renderD128", Shared: true}},
	}}}
}

func lastCreateDevices(rt *mockRuntime) []string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.createCfgs) == 0 {
		return nil
	}
	var out []string
	for _, d := range rt.createCfgs[len(rt.createCfgs)-1].Devices {
		out = append(out, d.HostPath)
	}
	return out
}

func TestCreateVM_DeviceClassesValidation(t *testing.T) {
	ctx := context.Background()
	gpu := []domain.DeviceClass{domain.DeviceClassGPU}
	for _, tc := range []struct {
		name    string
		params  domain.CreateVMParams
		wantErr error
	}{
		{"host class refused", domain.CreateVMParams{MemoryMiB: 512, DeviceClasses: []domain.DeviceClass{domain.DeviceClassHost}}, domain.ErrValidation},
		{"unknown class refused", domain.CreateVMParams{MemoryMiB: 512, DeviceClasses: []domain.DeviceClass{"fpga"}}, domain.ErrValidation},
		{"unbounded memory refused", domain.CreateVMParams{DeviceClasses: gpu}, domain.ErrValidation},
		{"kata refused", domain.CreateVMParams{MemoryMiB: 512, Runtime: "io.containerd.kata.v2", DeviceClasses: gpu}, domain.ErrValidation},
		{"class missing on host", domain.CreateVMParams{MemoryMiB: 512, DeviceClasses: []domain.DeviceClass{domain.DeviceClassNPU}}, domain.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, store, _, _ := newSvcWithDevices()
			svc.SetInventoryProvider(gpuInventory())
			tc.params.Name, tc.params.Image = "vm", "alpine:latest"
			if _, err := svc.CreateVM(ctx, tc.params); !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if vms, _ := store.List(ctx, domain.VMFilter{}); len(vms) != 0 {
				t.Fatalf("refused VM was stored: %+v", vms)
			}
		})
	}
}

func TestCreateVM_DeviceClassesResolveThroughInventory(t *testing.T) {
	ctx := context.Background()
	svc, store, rt, _ := newSvcWithDevices()
	inv := gpuInventory()
	svc.SetInventoryProvider(inv)
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "gpu-vm", Image: "alpine:latest", MemoryMiB: 1024,
		DeviceClasses: []domain.DeviceClass{domain.DeviceClassGPU, domain.DeviceClassGPU}})
	if err != nil {
		t.Fatal(err)
	}
	if got := lastCreateDevices(rt); !slices.Equal(got, []string{"/dev/kfd", "/dev/dri/renderD128"}) {
		t.Fatalf("create devices = %v", got)
	}
	stored, _ := store.Get(ctx, vm.ID)
	if !slices.Equal(stored.DeviceClasses, []domain.DeviceClass{domain.DeviceClassGPU}) {
		t.Fatalf("stored classes = %v", stored.DeviceClasses)
	}

	// Gone from the host: start fails unavailable and the claim is kept.
	inv.inv = domain.HostInventory{}
	if err := svc.StartVM(ctx, vm.ID); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("start without gpu: err = %v, want ErrUnavailable", err)
	}
	if stored, _ = store.Get(ctx, vm.ID); len(stored.DeviceClasses) != 1 {
		t.Fatalf("claim lost: %v", stored.DeviceClasses)
	}
	// Recreate (image update) resolves again too.
	if _, err := svc.UpdateImage(ctx, vm.ID, "alpine:2"); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("update image without gpu: err = %v, want ErrUnavailable", err)
	}
	inv.inv = gpuInventory().inv
	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatalf("start with gpu back: %v", err)
	}
}

func TestSetVMDeviceClasses(t *testing.T) {
	ctx := context.Background()
	svc, store, rt, ds := newSvcWithDevices()
	ds.vms = store
	svc.SetInventoryProvider(gpuInventory())
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm", Image: "alpine:latest", MemoryMiB: 512})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetVMDeviceClasses(ctx, vm.ID, []domain.DeviceClass{domain.DeviceClassRDMA}); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("rdma missing: err = %v", err)
	}
	if _, err := svc.SetVMDeviceClasses(ctx, vm.ID, []domain.DeviceClass{domain.DeviceClassHost}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("host class: err = %v", err)
	}
	if _, err := svc.SetVMDeviceClasses(ctx, vm.ID, []domain.DeviceClass{domain.DeviceClassGPU}); err != nil {
		t.Fatal(err)
	}
	if got := lastCreateDevices(rt); !slices.Contains(got, "/dev/kfd") {
		t.Fatalf("recreated container devices = %v", got)
	}
	if stored, _ := store.Get(ctx, vm.ID); !slices.Equal(stored.DeviceClasses, []domain.DeviceClass{domain.DeviceClassGPU}) {
		t.Fatalf("stored = %v", stored.DeviceClasses)
	}
	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetVMDeviceClasses(ctx, vm.ID, nil); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("running VM: err = %v, want ErrInvalidState", err)
	}
}

func TestAttachDevice_BoundedMemoryAndKata(t *testing.T) {
	ctx := context.Background()
	svc, store, _, ds := newSvcWithDevices()
	dev, err := svc.CreateDevice(ctx, domain.CreateDeviceParams{Name: "null", HostPath: "/dev/null", ContainerPath: "/dev/x", Permissions: "rw"})
	if err != nil {
		t.Fatal(err)
	}
	unbounded, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "unbounded", Image: "alpine:latest"})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.AttachDevice(ctx, dev.ID, unbounded.ID); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("unbounded memory attach: err = %v, want ErrValidation", err)
	}

	kata := &domain.VM{ID: "kata-1", Name: "kata", Image: "alpine", Runtime: "io.containerd.kata.v2", MemoryMiB: 512, State: domain.VMStateStopped}
	if err := store.Create(ctx, kata); err != nil {
		t.Fatal(err)
	}
	shared, err := svc.CreateDevice(ctx, domain.CreateDeviceParams{Name: "shared", HostPath: "/dev/zero", ContainerPath: "/dev/y", Permissions: "rw", Shared: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.AttachDevice(ctx, shared.ID, kata.ID); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("shared on kata: err = %v, want ErrValidation", err)
	}
	if got, _ := ds.GetDevicesByVM(ctx, kata.ID); len(got) != 0 {
		t.Fatalf("kata devices = %+v", got)
	}
}

func TestAttachDevice_SharedAcrossVMs(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _ := newSvcWithDevices()
	shared, err := svc.CreateDevice(ctx, domain.CreateDeviceParams{Name: "shared", HostPath: "/dev/zero", ContainerPath: "/dev/y", Permissions: "rw", Shared: true})
	if err != nil {
		t.Fatal(err)
	}
	if shared.PhysicalKey == "" || shared.Class != domain.DeviceClassHost {
		t.Fatalf("device not classified from the host: %+v", shared)
	}
	excl, err := svc.CreateDevice(ctx, domain.CreateDeviceParams{Name: "excl", HostPath: "/dev/zero", ContainerPath: "/dev/z", Permissions: "rw"})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, name := range []string{"a", "b"} {
		vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: name, Image: "alpine:latest", MemoryMiB: 512})
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.AttachDevice(ctx, shared.ID, vm.ID); err != nil {
			t.Fatalf("shared attach to %s: %v", name, err)
		}
		ids = append(ids, vm.ID)
	}
	// The exclusive alias of the same physical device can't join.
	if err := svc.AttachDevice(ctx, excl.ID, ids[0]); err != nil && !errors.Is(err, domain.ErrDeviceAttached) {
		t.Fatalf("exclusive alias: err = %v", err)
	} else if err == nil {
		t.Fatal("exclusive alias of a shared hold attached")
	}
	if err := svc.DeleteVM(ctx, ids[0]); err != nil {
		t.Fatal(err)
	}
	got, err := svc.GetDevice(ctx, shared.ID)
	if err != nil || !slices.Equal(got.VMIDs, ids[1:]) {
		t.Fatalf("after delete: %+v, %v", got, err)
	}
}

func TestImportExport_DeviceClasses(t *testing.T) {
	gpu := []domain.DeviceClass{domain.DeviceClassGPU}
	e := newQuotaEnv(t, 9)
	e.openGate()
	ctx := e.loopback
	if _, err := e.svc.ImportVM(ctx, archive(t, app.ExportManifest{VM: app.ManifestVM{Name: "unbounded", DeviceClasses: gpu}}, 16), false); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("unbounded memory import: err = %v, want ErrValidation", err)
	}
	if _, err := e.svc.ImportVM(ctx, archive(t, app.ExportManifest{VM: app.ManifestVM{Name: "noinv", MemoryMiB: 512, DeviceClasses: gpu}}, 16), false); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("import without inventory: err = %v, want ErrUnavailable", err)
	}
	if _, err := e.svc.ImportVM(ctx, archive(t, app.ExportManifest{VM: app.ManifestVM{Name: "kata", MemoryMiB: 512, Runtime: "io.containerd.kata.v2", DeviceClasses: gpu}}, 16), false); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("kata import: err = %v, want ErrValidation", err)
	}
	e.svc.SetInventoryProvider(gpuInventory())
	res, err := e.svc.ImportVM(ctx, archive(t, app.ExportManifest{VM: app.ManifestVM{Name: "gpu", MemoryMiB: 512, DeviceClasses: gpu}}, 16), false)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := e.store.Get(context.Background(), res.VM.ID)
	if err != nil || !slices.Equal(stored.DeviceClasses, gpu) {
		t.Fatalf("imported classes = %v, %v", stored.DeviceClasses, err)
	}
	var buf bytes.Buffer
	if err := e.svc.ExportVM(ctx, res.VM.ID, false, &buf); err != nil {
		t.Fatalf("export: %v", err)
	}
	if err := e.svc.DeleteVM(ctx, res.VM.ID); err != nil {
		t.Fatal(err)
	}
	again, err := e.svc.ImportVM(ctx, bytes.NewReader(buf.Bytes()), false)
	if err != nil {
		t.Fatalf("re-import: %v", err)
	}
	if got, _ := e.store.Get(context.Background(), again.VM.ID); !slices.Equal(got.DeviceClasses, gpu) {
		t.Fatalf("round-tripped classes = %v", got.DeviceClasses)
	}
}

// A VM's declared device classes count when it changes owner: the new owner
// must be granted them, as for attached devices.
func TestSetVMOwner_DeviceClassesNeedGrant(t *testing.T) {
	e := newPolicyEnv(t, `{"nexus": [
		{"principals": ["agent-a"], "capabilities": ["vm:launch"], "vm_scope": {"owner": "self"}, "limits": {"max_vms": 5, "max_cores": 8, "vm_device_classes": ["gpu"]}},
		{"principals": ["agent-b"], "capabilities": ["vm:launch"], "vm_scope": {"owner": "self"}, "limits": {"max_vms": 5, "max_cores": 8}},
		{"principals": ["agent-c"], "capabilities": ["vm:launch"], "vm_scope": {"owner": "self"}, "limits": {"max_vms": 5, "max_cores": 8, "vm_device_classes": ["gpu"]}},
		{"principals": ["agent-admin"], "capabilities": ["node:admin"]}]}`)
	e.openGate()
	ctx := context.Background()
	if err := e.store.Create(ctx, &domain.VM{ID: "gpu", Name: "gpu", Owner: "agent-a", State: domain.VMStateStopped,
		Image: "img", Cores: 1, MemoryMiB: 512, DeviceClasses: []domain.DeviceClass{domain.DeviceClassGPU},
		RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff}); err != nil {
		t.Fatal(err)
	}
	hwForbidden(t, "transfer GPU-class VM to ungranted owner", func() error {
		_, err := e.svc.SetVMOwner(e.admin, "gpu", "agent-b", "agent-a")
		return err
	}())
	if got, _ := e.store.Get(ctx, "gpu"); got.Owner != "agent-a" {
		t.Fatalf("owner changed to %q on a refused transfer", got.Owner)
	}
	if _, err := e.svc.SetVMOwner(e.admin, "gpu", "agent-c", "agent-a"); err != nil {
		t.Fatalf("transfer to granted owner: %v", err)
	}
}

// A VM holding hardware can't have its memory limit cleared to unbounded.
func TestUpdateResources_HardwareVMKeepsBoundedMemory(t *testing.T) {
	ctx := context.Background()
	zero := 0
	for _, tc := range []struct {
		name   string
		attach bool
	}{{"device classes", false}, {"attached device", true}} {
		t.Run(tc.name, func(t *testing.T) {
			svc, store, _, ds := newSvcWithDevices()
			ds.vms = store
			svc.SetInventoryProvider(gpuInventory())
			params := domain.CreateVMParams{Name: "hw", Image: "alpine:latest", MemoryMiB: 512}
			if !tc.attach {
				params.DeviceClasses = []domain.DeviceClass{domain.DeviceClassGPU}
			}
			vm, err := svc.CreateVM(ctx, params)
			if err != nil {
				t.Fatal(err)
			}
			if tc.attach {
				if _, err := svc.CreateDevice(ctx, domain.CreateDeviceParams{Name: "null", HostPath: "/dev/null", ContainerPath: "/dev/x", Permissions: "rw"}); err != nil {
					t.Fatal(err)
				}
				if err := svc.AttachDevice(ctx, "null", vm.ID); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := svc.UpdateResources(ctx, vm.ID, nil, &zero); !errors.Is(err, domain.ErrValidation) {
				t.Fatalf("clear memory: err = %v, want ErrValidation", err)
			}
			if got, _ := store.Get(ctx, vm.ID); got.MemoryMiB != 512 {
				t.Fatalf("memory = %d after refused update, want 512", got.MemoryMiB)
			}
		})
	}
}

// Every start passes the host's current class devices, so a renumbered
// device replaces the one the container was created with.
func TestStartVM_RefreshesClassDevices(t *testing.T) {
	ctx := context.Background()
	svc, _, rt, _ := newSvcWithDevices()
	inv := gpuInventory()
	svc.SetInventoryProvider(inv)
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "gpu", Image: "alpine:latest", MemoryMiB: 512,
		DeviceClasses: []domain.DeviceClass{domain.DeviceClassGPU}})
	if err != nil {
		t.Fatal(err)
	}
	inv.inv.Devices[domain.DeviceClassGPU] = []domain.HostDevice{{Path: "/dev/kfd", Shared: true}, {Path: "/dev/dri/renderD129", Shared: true}}
	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	rt.mu.Lock()
	r := rt.lastStartRefresh
	rt.mu.Unlock()
	if r == nil {
		t.Fatal("start passed no device refresh")
	}
	var got []string
	for _, d := range r.Devices {
		got = append(got, d.HostPath)
	}
	if !slices.Equal(got, []string{"/dev/kfd", "/dev/dri/renderD129"}) || !slices.Equal(r.Classes, vm.DeviceClasses) {
		t.Fatalf("refresh = %+v", r)
	}
}
