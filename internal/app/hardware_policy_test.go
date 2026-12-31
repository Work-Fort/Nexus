// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

func hwPolicy(t *testing.T, raw string) *auth.PolicyEngine {
	t.Helper()
	pe, err := auth.ParsePolicy([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return pe
}

func hwCtx(subject string) context.Context {
	return auth.WithPrincipal(context.Background(), auth.Principal{Subject: subject, AuthMethod: "apikey"})
}

func hwForbidden(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("%s: want ErrForbidden, got %v", what, err)
	}
}

// A regular-VM grant never becomes a persistent one: tagging a VM holding a
// GPU do-not-reap is refused.
func TestHardwarePolicy_RegularGrantCannotBecomePersistent(t *testing.T) {
	pe := hwPolicy(t, `{"nexus": [{"principals": ["agent"], "capabilities": ["vm:launch", "device:attach"],
		"limits": {"vm_device_classes": ["gpu"], "allow_do_not_reap": true, "allow_persistent_hardware": false}}]}`)
	svc, _, _, devStore := newSvcWithDevices()
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
	ctx := hwCtx("agent")
	devStore.devices["kfd"] = &domain.Device{ID: "kfd", Name: "kfd", HostPath: "/dev/kfd"}

	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{MemoryMiB: 512, Name: "reg"})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.AttachDevice(ctx, "kfd", vm.ID); err != nil {
		t.Fatalf("attach GPU to regular VM: %v", err)
	}
	_, err = svc.SetTags(ctx, vm.ID, []string{domain.TagDoNotReap})
	hwForbidden(t, "SetTags do-not-reap on GPU VM", err)

	// Without hardware the same tag is fine.
	vm2, err := svc.CreateVM(ctx, domain.CreateVMParams{MemoryMiB: 512, Name: "plain"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetTags(ctx, vm2.ID, []string{domain.TagDoNotReap}); err != nil {
		t.Fatalf("SetTags do-not-reap without hardware: %v", err)
	}
}

// A jobs-only grant gives no VM hardware, regular or persistent, on attach,
// import or start.
func TestHardwarePolicy_JobsOnlyDeniesVMs(t *testing.T) {
	pe := hwPolicy(t, `{"nexus": [{"principals": ["agent"], "capabilities": ["vm:launch", "device:attach", "node:admin"],
		"limits": {"job_device_classes": ["gpu"], "allow_do_not_reap": true}}]}`)
	svc, _, _, devStore := newSvcWithDevices()
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
	ctx := hwCtx("agent")
	devStore.devices["kfd"] = &domain.Device{ID: "kfd", Name: "kfd", HostPath: "/dev/kfd"}

	reg, err := svc.CreateVM(ctx, domain.CreateVMParams{MemoryMiB: 512, Name: "reg"})
	if err != nil {
		t.Fatal(err)
	}
	hwForbidden(t, "attach GPU to regular VM", svc.AttachDevice(ctx, "kfd", reg.ID))
	pers, err := svc.CreateVM(ctx, domain.CreateVMParams{MemoryMiB: 512, Name: "pers", Tags: []string{domain.TagDoNotReap}})
	if err != nil {
		t.Fatal(err)
	}
	hwForbidden(t, "attach GPU to persistent VM", svc.AttachDevice(ctx, "kfd", pers.ID))

	gpu := []app.ManifestDevice{{Name: "gpu", HostPath: "/dev/kfd", ContainerPath: "/dev/kfd", Permissions: "rwm"}}
	p := auth.Principal{Subject: "agent", AuthMethod: "apikey"}
	hwForbidden(t, "import GPU regular VM", svc.CheckImportDevices(p, "agent", nil, gpu))
	hwForbidden(t, "import GPU persistent VM", svc.CheckImportDevices(p, "agent", []string{domain.TagDoNotReap}, gpu))

	// A device mapped some other way (e.g. before the policy) is refused at start.
	for _, vm := range []*domain.VM{reg, pers} {
		devStore.devices["kfd"].VMID = vm.ID
		hwForbidden(t, "start "+vm.Name, svc.StartVM(ctx, vm.ID))
	}
}

// Tightening the policy leaves running VMs alone and keeps detach working, but
// every new acquisition (start, crash restart, recreate) is refused.
func TestHardwarePolicy_AcquisitionRecheck(t *testing.T) {
	loose := hwPolicy(t, `{"nexus": [{"principals": ["agent"], "capabilities": ["vm:launch", "device:attach", "vm:delete"],
		"limits": {"vm_device_classes": ["gpu"]}}]}`)
	tight := hwPolicy(t, `{"nexus": [{"principals": ["agent"], "capabilities": ["vm:launch", "device:attach", "vm:delete"],
		"limits": {"job_device_classes": ["gpu"]}}]}`)
	var cur atomic.Pointer[auth.PolicyEngine]
	cur.Store(loose)
	svc, store, _, devStore := newSvcWithDevices()
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return cur.Load() }))
	ctx := hwCtx("agent")
	devStore.devices["kfd"] = &domain.Device{ID: "kfd", Name: "kfd", HostPath: "/dev/kfd"}

	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{MemoryMiB: 512, Name: "gpu-vm"})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.AttachDevice(ctx, "kfd", vm.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}

	cur.Store(tight)
	if got, _ := store.Get(context.Background(), vm.ID); got.State != domain.VMStateRunning {
		t.Fatalf("running VM state after policy change = %s, want running", got.State)
	}
	if err := svc.StopVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	hwForbidden(t, "start after tightening", svc.StartVM(ctx, vm.ID))
	got, _ := store.Get(context.Background(), vm.ID)
	hwForbidden(t, "crash restart after tightening", svc.StartAgain(context.Background(), got))
	_, err = svc.UpdateImage(ctx, vm.ID, "docker.io/library/alpine:3")
	hwForbidden(t, "recreate after tightening", err)

	if err := svc.DetachDevice(ctx, "kfd"); err != nil {
		t.Fatalf("detach after tightening: %v", err)
	}
	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatalf("start without hardware: %v", err)
	}
}

// max_persistent_hardware_vms counts each persistent VM once, however many
// classes it holds.
func TestHardwarePolicy_PersistentHardwareCapCountsVMsOnce(t *testing.T) {
	pe := hwPolicy(t, `{"nexus": [{"principals": ["agent"], "capabilities": ["vm:launch", "device:attach"],
		"limits": {"allow_do_not_reap": true, "allow_persistent_hardware": true,
			"persistent_device_classes": ["gpu", "rdma"], "max_persistent_hardware_vms": 2}}]}`)
	svc, _, _, devStore := newSvcWithDevices()
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
	ctx := hwCtx("agent")
	for _, d := range []*domain.Device{
		{ID: "kfd", Name: "kfd", HostPath: "/dev/kfd"},
		{ID: "ib", Name: "ib", HostPath: "/dev/infiniband/uverbs0"},
		{ID: "dri", Name: "dri", HostPath: "/dev/dri/renderD128"},
		{ID: "dri2", Name: "dri2", HostPath: "/dev/dri/renderD129"},
	} {
		devStore.devices[d.ID] = d
	}
	mk := func(name string) *domain.VM {
		vm, err := svc.CreateVM(ctx, domain.CreateVMParams{MemoryMiB: 512, Name: name, Tags: []string{domain.TagDoNotReap}})
		if err != nil {
			t.Fatal(err)
		}
		return vm
	}
	a, b, c := mk("a"), mk("b"), mk("c")
	if err := svc.AttachDevice(ctx, "kfd", a.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.AttachDevice(ctx, "ib", a.ID); err != nil {
		t.Fatalf("second class on the same VM counts once: %v", err)
	}
	if err := svc.AttachDevice(ctx, "dri", b.ID); err != nil {
		t.Fatal(err)
	}
	hwForbidden(t, "third persistent hardware VM", svc.AttachDevice(ctx, "dri2", c.ID))
}

// A VM whose owner the policy no longer names holds no hardware on anyone
// else's grant: neither an admin's start nor the daemon's own restart falls
// back to a wider principal.
func TestHardwarePolicy_RevokedOwnerFailsClosed(t *testing.T) {
	before := hwPolicy(t, `{"nexus": [
		{"principals": ["agent"], "capabilities": ["vm:launch", "device:attach"], "limits": {"vm_device_classes": ["gpu"]}},
		{"principals": ["admin"], "capabilities": ["*"], "limits": {"vm_device_classes": ["gpu"], "allow_persistent_hardware": true, "persistent_device_classes": ["gpu"]}}]}`)
	revoked := hwPolicy(t, `{"nexus": [
		{"principals": ["admin"], "capabilities": ["*"], "limits": {"vm_device_classes": ["gpu"], "allow_persistent_hardware": true, "persistent_device_classes": ["gpu"]}}]}`)
	var cur atomic.Pointer[auth.PolicyEngine]
	cur.Store(before)
	svc, store, _, devStore := newSvcWithDevices()
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return cur.Load() }))
	devStore.devices["kfd"] = &domain.Device{ID: "kfd", Name: "kfd", HostPath: "/dev/kfd"}

	ctx := hwCtx("agent")
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{MemoryMiB: 512, Name: "owned"})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.AttachDevice(ctx, "kfd", vm.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := store.Get(context.Background(), vm.ID); got.Owner != "agent" {
		t.Fatalf("owner = %q, want agent", got.Owner)
	}

	cur.Store(revoked)
	hwForbidden(t, "admin start of revoked owner's GPU VM", svc.StartVM(hwCtx("admin"), vm.ID))
	got, _ := store.Get(context.Background(), vm.ID)
	hwForbidden(t, "daemon restart of revoked owner's GPU VM", svc.StartAgain(context.Background(), got))
	if err := svc.DetachDevice(hwCtx("admin"), "kfd"); err != nil {
		t.Fatalf("detach after revocation: %v", err)
	}
}

// hwVMs checks attaching a GPU to a VM of subject's and creating one with the gpu
// class, for a regular and (with persistent) a do-not-reap VM.
func hwVMs(t *testing.T, policy, subject string, persistent, allowed bool) {
	t.Helper()
	pe := hwPolicy(t, policy)
	svc, store, _, devStore := newSvcWithDevices()
	devStore.vms = store
	svc.SetInventoryProvider(gpuInventory())
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
	ctx := hwCtx(subject)
	devStore.devices["kfd"] = &domain.Device{ID: "kfd", Name: "kfd", HostPath: "/dev/kfd"}
	kind, tags := "regular", []string(nil)
	if persistent {
		kind, tags = "persistent", []string{domain.TagDoNotReap}
	}
	check := func(what string, err error) {
		t.Helper()
		if what = subject + ": " + what + " " + kind + " VM"; !allowed {
			hwForbidden(t, what, err)
		} else if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{MemoryMiB: 512, Name: "plain", Tags: tags})
	if err != nil {
		t.Fatal(err)
	}
	check("attach GPU to", svc.AttachDevice(ctx, "kfd", vm.ID))
	_, err = svc.CreateVM(ctx, domain.CreateVMParams{MemoryMiB: 512, Name: "hw", Tags: tags, DeviceClasses: []domain.DeviceClass{domain.DeviceClassGPU}})
	check("create GPU", err)
}

// Neither a "*" admin beside a restricted worker, nor anyone on a Fort whose
// policy sets no hardware limit, meets a hidden hardware refusal on VMs.
func TestWildcardAdminAllowedHardwareWithoutHiddenLimits(t *testing.T) {
	const admin = `{"nexus": [
		{"principals": ["admin"], "capabilities": ["*"], "limits": {"allow_do_not_reap": true}},
		{"principals": ["worker"], "capabilities": ["vm:launch", "device:attach", "build:submit"], "limits": {"job_device_classes": ["gpu"]}}]}`
	hwVMs(t, admin, "admin", false, true)
	hwVMs(t, admin, "admin", true, true)
	hwVMs(t, admin, "worker", false, false)

	const standard = `{"nexus": [
		{"principals": ["dev"], "capabilities": ["vm:launch", "device:attach", "build:submit"], "limits": {"allow_do_not_reap": true}}]}`
	hwVMs(t, standard, "dev", false, true)
	hwVMs(t, standard, "dev", true, true)
}

// A jobs-only rule keeps hardware off its principals' VMs, and off those of
// every other principal without a grant.
func TestExplicitJobsOnlyPolicyBlocksVMHardwareAndAllowsGPUJob(t *testing.T) {
	const policy = `{"nexus": [
		{"principals": ["dev"], "capabilities": ["vm:launch", "device:attach", "build:submit"], "limits": {"job_device_classes": ["gpu"], "allow_do_not_reap": true}},
		{"principals": ["other"], "capabilities": ["vm:launch", "device:attach", "build:submit"], "limits": {"allow_do_not_reap": true}}]}`
	for _, who := range []string{"dev", "other"} {
		hwVMs(t, policy, who, false, false)
		hwVMs(t, policy, who, true, false)
	}
}
