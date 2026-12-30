// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"fmt"
	"sync/atomic"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// hardwareLedger is the node-local hardware claim ledger shared with the
// scheduler (nil: no local reservation).
type hardwareLedger = atomic.Pointer[domain.HardwareClaimLedger]

// SetHardwareClaimLedger sets the node-local ledger every hardware VM start
// reserves its bounded memory and exclusive physical devices in, shared with
// the scheduler's job admission. Call ReconcileHardwareClaims after it.
func (s *VMService) SetHardwareClaimLedger(l *domain.HardwareClaimLedger) { s.hwLedger.Store(l) }

// HardwareClaimLedger returns the ledger SetHardwareClaimLedger set, or nil.
func (s *VMService) HardwareClaimLedger() *domain.HardwareClaimLedger { return s.hwLedger.Load() }

// hardwareClaimFor is vm's claim: its bounded memory, its classes (declared
// and of attached devices) and the physical keys of its exclusive attached
// devices. ok is false for a VM that holds no hardware.
func (s *VMService) hardwareClaimFor(ctx context.Context, vm *domain.VM) (domain.HardwareClaim, bool, error) {
	var devs []*domain.Device
	if s.deviceStore != nil {
		d, err := s.deviceStore.GetDevicesByVM(ctx, vm.ID)
		if err != nil {
			return domain.HardwareClaim{}, false, fmt.Errorf("devices of VM %s: %w", vm.ID, err)
		}
		devs = d
	}
	if len(vm.DeviceClasses) == 0 && len(devs) == 0 {
		return domain.HardwareClaim{}, false, nil
	}
	classes := append([]domain.DeviceClass(nil), vm.DeviceClasses...)
	var keys, shared []string
	for _, d := range devs {
		if d.Class != "" && !domain.HasDeviceClass(classes, d.Class) {
			classes = append(classes, d.Class)
		}
		key := d.PhysicalKey
		if key == "" {
			key = physicalDeviceKey(d.HostPath)
		}
		if d.Shared {
			shared = append(shared, key)
		} else {
			keys = append(keys, key)
		}
	}
	return domain.HardwareClaim{
		Owner:         domain.HardwareClaimVMPrefix + vm.ID,
		VM:            vm.Name,
		Persistent:    domain.HasTag(vm.Tags, domain.TagDoNotReap),
		Classes:       classes,
		MemoryBytes:   int64(max(vm.MemoryMiB, 0)) * int64(mib),
		ExclusiveKeys: keys,
		SharedKeys:    shared,
	}, true, nil
}

// reserveHardware reserves vm's hardware claim in the ledger before a start.
// The returned release drops it; a start that succeeds keeps it (until the VM
// stops or is deleted). It is never nil.
func (s *VMService) reserveHardware(ctx context.Context, vm *domain.VM) (func(), error) {
	noop := func() {}
	l := s.hwLedger.Load()
	if l == nil {
		return noop, nil
	}
	c, ok, err := s.hardwareClaimFor(ctx, vm)
	if err != nil || !ok {
		return noop, err
	}
	if err := l.Reserve(c); err != nil {
		return noop, fmt.Errorf("reserve hardware for VM %s: %w", vm.Name, err)
	}
	return func() { l.Release(c.Owner) }, nil
}

// releaseHardware drops VM id's hardware claim (it stopped or was deleted).
func (s *VMService) releaseHardware(id string) {
	if l := s.hwLedger.Load(); l != nil {
		l.Release(domain.HardwareClaimVMPrefix + id)
	}
}

// ReconcileHardwareClaims rebuilds the ledger's VM claims from the VMs the
// store shows running, so no reservation of an earlier daemon run survives a
// crash or restart, and every running hardware VM is counted.
func (s *VMService) ReconcileHardwareClaims(ctx context.Context) error {
	l := s.hwLedger.Load()
	if l == nil {
		return nil
	}
	vms, err := s.store.List(ctx, domain.VMFilter{})
	if err != nil {
		return fmt.Errorf("list VMs for hardware claims: %w", err)
	}
	var claims []domain.HardwareClaim
	for _, vm := range vms {
		if vm.State != domain.VMStateRunning {
			continue
		}
		c, ok, err := s.hardwareClaimFor(ctx, vm)
		if err != nil {
			return err
		}
		if ok {
			claims = append(claims, c)
		}
	}
	l.ReconcileVMs(claims)
	return nil
}
