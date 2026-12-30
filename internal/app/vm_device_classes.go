// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/Work-Fort/Nexus/pkg/nxid"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// vmClaimableClasses are the hardware classes a VM may claim in device_classes.
var vmClaimableClasses = []domain.DeviceClass{domain.DeviceClassGPU, domain.DeviceClassNPU, domain.DeviceClassRDMA}

// normalizeVMDeviceClasses refuses the policy-only class "device" and unknown
// classes, and drops duplicates, keeping order.
func normalizeVMDeviceClasses(classes []domain.DeviceClass) ([]domain.DeviceClass, error) {
	var out []domain.DeviceClass
	for _, c := range classes {
		if c == domain.DeviceClassHost {
			return nil, fmt.Errorf("device_classes: %q is not claimable; attach an explicit device mapping instead: %w", c, domain.ErrValidation)
		}
		if !slices.Contains(vmClaimableClasses, c) {
			return nil, fmt.Errorf("device_classes: unknown class %q (want gpu, npu or rdma): %w", c, domain.ErrValidation)
		}
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out, nil
}

// validateVMHardware checks a VM's hardware claim against its runtime and
// memory limit: Kata takes no device classes, shared devices or CDI devices,
// and any VM holding hardware needs a bounded memory limit, so its claim is
// never counted as zero.
func validateVMHardware(runtime string, memoryMiB int, classes []domain.DeviceClass, devices []*domain.Device) error {
	if isKataRuntime(runtime) {
		if len(classes) > 0 {
			return fmt.Errorf("device_classes %v are not supported under Kata isolation: %w", classes, domain.ErrValidation)
		}
		for _, d := range devices {
			if domain.IsCDIDevice(d.HostPath) {
				return fmt.Errorf("CDI device %q is not supported under Kata isolation: %w", d.HostPath, domain.ErrValidation)
			}
			if d.Shared {
				return fmt.Errorf("shared device %q is not supported under Kata isolation: %w", d.HostPath, domain.ErrValidation)
			}
		}
	}
	if (len(classes) > 0 || len(devices) > 0) && memoryMiB <= 0 {
		return fmt.Errorf("a VM holding hardware needs a bounded memory limit (memory_mib > 0): %w", domain.ErrValidation)
	}
	return nil
}

// SetInventoryProvider sets the host inventory VM device classes resolve
// through. Without one, a VM declaring device classes can't get a container.
func (s *VMService) SetInventoryProvider(p domain.InventoryProvider) { s.inventory = p }

// resolveVMDeviceClasses turns vm's device classes into concrete device
// mappings through the host inventory. A class missing on the host fails with
// ErrUnavailable; the declared claim is kept as it is.
func (s *VMService) resolveVMDeviceClasses(ctx context.Context, vm *domain.VM) ([]domain.DeviceInfo, error) {
	if len(vm.DeviceClasses) == 0 {
		return nil, nil
	}
	if s.inventory == nil {
		return nil, fmt.Errorf("device_classes %v: no host inventory: %w", vm.DeviceClasses, domain.ErrUnavailable)
	}
	inv, err := s.inventory.Probe(ctx)
	if err != nil {
		return nil, fmt.Errorf("probe host inventory: %v: %w", err, domain.ErrUnavailable)
	}
	spec, err := inv.ResolveSpec(domain.WorkloadSpec{DeviceClasses: vm.DeviceClasses})
	if err != nil {
		return nil, fmt.Errorf("device_classes of VM %s: %v: %w", vm.Name, err, domain.ErrUnavailable)
	}
	out := make([]domain.DeviceInfo, 0, len(spec.Devices))
	for _, d := range spec.Devices {
		out = append(out, domain.DeviceInfo{HostPath: d.HostPath, ContainerPath: d.ContainerPath, Permissions: d.Permissions})
	}
	return out, nil
}

// vmDeviceInfos returns every device mapping vm's container gets: its attached
// mappings, then the devices its classes resolve to (each host path once).
func (s *VMService) vmDeviceInfos(ctx context.Context, vm *domain.VM) ([]domain.DeviceInfo, error) {
	var out []domain.DeviceInfo
	seen := map[string]bool{}
	if s.deviceStore != nil {
		devices, err := s.deviceStore.GetDevicesByVM(ctx, vm.ID)
		if err != nil {
			return nil, fmt.Errorf("get devices: %w", err)
		}
		for _, d := range devices {
			seen[d.HostPath] = true
			out = append(out, domain.DeviceInfo{HostPath: d.HostPath, ContainerPath: d.ContainerPath, Permissions: d.Permissions, GID: d.GID})
		}
	}
	resolved, err := s.resolveVMDeviceClasses(ctx, vm)
	if err != nil {
		return nil, err
	}
	for _, d := range resolved {
		if !seen[d.HostPath] {
			seen[d.HostPath] = true
			out = append(out, d)
		}
	}
	return out, nil
}

// classDeviceRefresh describes how Start replaces the device-class devices of
// a VM's reused container spec: devices of classes are dropped, except the
// explicitly attached mappings among all (every mapping the VM gets), and the
// freshly resolved class devices resolved are added.
func classDeviceRefresh(classes []domain.DeviceClass, all, resolved []domain.DeviceInfo) domain.DeviceRefresh {
	fromClass := map[string]bool{}
	for _, d := range resolved {
		fromClass[d.HostPath] = true
	}
	r := domain.DeviceRefresh{Classes: append([]domain.DeviceClass(nil), classes...)}
	for _, d := range all {
		if domain.IsCDIDevice(d.HostPath) {
			continue
		}
		if fromClass[d.HostPath] {
			r.Devices = append(r.Devices, d)
			continue
		}
		p := d.ContainerPath
		if p == "" {
			p = d.HostPath
		}
		r.Keep = append(r.Keep, p)
	}
	return r
}

// vmAllHardwareClasses is the classes vm holds: its declared device classes
// plus those of its attached devices and of extra host paths.
func (s *VMService) vmAllHardwareClasses(ctx context.Context, vm *domain.VM, extra ...string) ([]domain.DeviceClass, error) {
	classes, err := s.vmHardwareClasses(ctx, vm.ID, extra...)
	if err != nil {
		return nil, err
	}
	for _, c := range vm.DeviceClasses {
		if !domain.HasDeviceClass(classes, c) {
			classes = append(classes, c)
		}
	}
	return classes, nil
}

// SetVMDeviceClasses replaces the device classes a stopped VM claims, checking
// them against its runtime, memory limit, the host inventory and the hardware
// policy, then recreates its container.
func (s *VMService) SetVMDeviceClasses(ctx context.Context, vmRef string, classes []domain.DeviceClass) (*domain.VM, error) {
	classes, err := normalizeVMDeviceClasses(classes)
	if err != nil {
		return nil, err
	}
	vm, err := s.resolveToChange(ctx, vmRef, capDeviceAttach)
	if err != nil {
		return nil, err
	}
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return nil, err
	}
	if vm.State == domain.VMStateRunning {
		return nil, fmt.Errorf("VM must be stopped to change device classes: %w", domain.ErrInvalidState)
	}
	var devices []*domain.Device
	if s.deviceStore != nil {
		if devices, err = s.deviceStore.GetDevicesByVM(ctx, vm.ID); err != nil {
			return nil, fmt.Errorf("get devices: %w", err)
		}
	}
	if err := validateVMHardware(vm.Runtime, vm.MemoryMiB, classes, devices); err != nil {
		return nil, err
	}
	next := *vm
	next.DeviceClasses = classes
	if _, err := s.resolveVMDeviceClasses(ctx, &next); err != nil {
		return nil, err
	}
	if pe := s.currentPolicy(); pe != nil && pe.Bound() {
		all, err := s.vmAllHardwareClasses(ctx, &next)
		if err != nil {
			return nil, err
		}
		if err := s.checkHardwarePolicy(ctx, pe, hardwareCheck{
			owner: vm.Owner, vmID: vm.ID, persistent: domain.HasTag(vm.Tags, domain.TagDoNotReap), classes: all,
		}); err != nil {
			return nil, err
		}
	}
	if s.deviceStore == nil {
		return nil, fmt.Errorf("devices not enabled: %w", domain.ErrValidation)
	}
	if err := s.deviceStore.SetVMDeviceClasses(ctx, vm.ID, classes); err != nil {
		return nil, fmt.Errorf("store device classes: %w", err)
	}
	if err := s.recreateContainer(ctx, &next); err != nil {
		s.deviceStore.SetVMDeviceClasses(ctx, vm.ID, vm.DeviceClasses) //nolint:errcheck // best-effort rollback
		return nil, fmt.Errorf("recreate container: %w", err)
	}
	return &next, nil
}

// physicalDeviceKey names the physical device behind hostPath: its device
// number when it resolves to a device node, so every alias of one node
// (/dev/char/<maj>:<min>, by-path links) shares one key; else the cleaned,
// symlink-resolved path. CDI names key on themselves.
func physicalDeviceKey(hostPath string) string {
	if domain.IsCDIDevice(hostPath) {
		return "cdi:" + hostPath
	}
	p := filepath.Clean(hostPath)
	if r, err := evalSymlinks(p); err == nil {
		p = r
	}
	if key, ok := statDeviceKey(p); ok {
		return key
	}
	return "path:" + p
}

// statDeviceKey is replaced in tests.
var statDeviceKey = func(p string) (string, bool) {
	fi, err := os.Stat(p)
	if err != nil || fi.Mode()&os.ModeDevice == 0 {
		return "", false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", false
	}
	kind := "block"
	if fi.Mode()&os.ModeCharDevice != 0 {
		kind = "char"
	}
	return fmt.Sprintf("%s:%d:%d", kind, unixMajor(uint64(st.Rdev)), unixMinor(uint64(st.Rdev))), true
}

func unixMajor(dev uint64) uint64 { return ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xfffff000) }
func unixMinor(dev uint64) uint64 { return (dev & 0xff) | ((dev >> 12) & 0xffffff00) }

// newDeviceMapping builds a device mapping from params, classifying it from
// the real device (never a caller's label) and keying it by physical device.
func newDeviceMapping(params domain.CreateDeviceParams) *domain.Device {
	return &domain.Device{
		ID:            nxid.New(),
		Name:          params.Name,
		HostPath:      params.HostPath,
		ContainerPath: params.ContainerPath,
		Permissions:   params.Permissions,
		GID:           params.GID,
		Shared:        params.Shared,
		Class:         HardwareClassOf(params.HostPath),
		PhysicalKey:   physicalDeviceKey(params.HostPath),
		CreatedAt:     time.Now().UTC(),
	}
}
