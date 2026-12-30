// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// NormalizeVMDeviceClasses parses and normalizes requested VM device classes:
// gpu, npu and rdma, duplicates dropped in first-seen order. Unknown classes
// and the policy-only class "device" fail with ErrValidation.
func NormalizeVMDeviceClasses(in []string) ([]domain.DeviceClass, error) {
	if len(in) == 0 {
		return nil, nil
	}
	classes := make([]domain.DeviceClass, len(in))
	for i, c := range in {
		classes[i] = domain.DeviceClass(c)
	}
	return normalizeVMDeviceClasses(classes)
}

// VMHardware returns the hardware vm claims and holds, or nil when it holds
// none. Resolved devices are listed only while the VM runs; no raw host path
// is ever returned. Lookup failures leave the affected part out.
func (s *VMService) VMHardware(ctx context.Context, vm *domain.VM) *domain.VMHardware {
	if s == nil || vm == nil {
		return nil
	}
	var devs []*domain.Device
	if s.deviceStore != nil {
		devs, _ = s.deviceStore.GetDevicesByVM(ctx, vm.ID) //nolint:errcheck // a read view; a failed lookup shows no devices
	}
	if len(vm.DeviceClasses) == 0 && len(devs) == 0 {
		return nil
	}
	hw := &domain.VMHardware{DeviceClasses: append([]domain.DeviceClass(nil), vm.DeviceClasses...)}
	for _, d := range devs {
		class := d.Class
		if class == "" {
			class = HardwareClassOf(d.HostPath)
		}
		hw.Devices = append(hw.Devices, domain.VMHardwareDevice{ID: d.ID, Name: d.Name, Class: class, Shared: d.Shared})
	}
	if vm.State == domain.VMStateRunning && len(vm.DeviceClasses) > 0 && s.inventory != nil {
		if inv, err := s.inventory.Probe(ctx); err == nil {
			for _, c := range vm.DeviceClasses {
				for _, hd := range inv.Devices[c] {
					hw.Resolved = append(hw.Resolved, domain.VMResolvedDevice{Class: c, Shared: hd.Shared})
				}
			}
		}
	}
	return hw
}
