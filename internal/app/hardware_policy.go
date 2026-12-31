// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"fmt"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// hardwareCheck is one hardware policy question: may the VM's owner hold
// hardware of these classes in a VM of this kind?
type hardwareCheck struct {
	// owner is the VM's owner ("" when it has none).
	owner string
	// vmID is excluded from the persistent hardware count.
	vmID string
	// persistent is whether the VM is (or becomes) do-not-reap.
	persistent bool
	// classes are the hardware classes the VM holds (or would hold).
	classes []domain.DeviceClass
}

// checkHardwarePolicy refuses VM hardware the policy doesn't grant. A VM with an
// owner is checked against the owner's limits only, and is refused when no rule
// names the owner (a revoked owner); an unowned VM against the caller's. A regular VM
// needs every class in vm_device_classes; a persistent VM needs
// allow_persistent_hardware, every class in persistent_device_classes, and room
// under max_persistent_hardware_vms. Job grants never count. Without a bound
// policy (or one that sets no hardware limit on any rule), for the loopback caller, with no hardware, or for a daemon call (no
// caller) on a VM without an owner, nothing is refused.
func (s *VMService) checkHardwarePolicy(ctx context.Context, pe domain.AppPolicy, c hardwareCheck) error {
	if pe == nil || !pe.Bound() || len(c.classes) == 0 {
		return nil
	}
	if r, ok := pe.(interface{ HasHardwareRestrictions() bool }); ok && !r.HasHardwareRestrictions() {
		return nil // hardware limits are opt-in, as for jobs
	}
	caller, hasCaller := domain.PrincipalFromContext(ctx)
	if hasCaller && caller.AuthMethod == "loopback" && caller.Subject == "loopback" {
		return nil
	}
	owner := strings.TrimSpace(c.owner)
	var (
		limits  domain.NexusPolicyLimits
		matched bool
		who     = owner
	)
	switch {
	case owner != "":
		// A VM with an owner holds hardware on the owner's grant alone: a caller's
		// (an admin's, or the daemon's own restart) never stands in for an owner
		// the policy no longer names.
		p := domain.Principal{Subject: owner}
		if hasCaller && (owner == strings.TrimSpace(caller.Subject) || owner == caller.Identity()) {
			p = caller // the owner itself, with its groups
		}
		limits, matched = pe.EffectiveLimits(p)
	case hasCaller:
		limits, matched = pe.EffectiveLimits(caller)
		who = caller.Subject
	default:
		// The daemon's own call (crash restart, boot recovery) for a VM without
		// an owner: there is no principal to check.
		return nil
	}
	if !matched {
		return fmt.Errorf("hardware access denied by policy for %q: %w", who, domain.ErrForbidden)
	}
	if !c.persistent {
		if miss := domain.MissingDeviceClass(limits.VMDeviceClasses, c.classes); miss != "" {
			return fmt.Errorf("policy does not grant %q hardware on VMs for %q: %w", miss, who, domain.ErrForbidden)
		}
		return nil
	}
	if !limits.AllowPersistentHardware {
		return fmt.Errorf("policy does not allow hardware on persistent VMs for %q: %w", who, domain.ErrForbidden)
	}
	if miss := domain.MissingDeviceClass(limits.PersistentDeviceClasses, c.classes); miss != "" {
		return fmt.Errorf("policy does not grant %q hardware on persistent VMs for %q: %w", miss, who, domain.ErrForbidden)
	}
	if limits.MaxPersistentHardwareVMs > 0 {
		n, err := s.countPersistentHardwareVMs(ctx, owner, c.vmID)
		if err != nil {
			return err
		}
		if n+1 > limits.MaxPersistentHardwareVMs {
			return fmt.Errorf("persistent hardware vm quota exceeded (%d > %d): %w", n+1, limits.MaxPersistentHardwareVMs, domain.ErrForbidden)
		}
	}
	return nil
}

// countPersistentHardwareVMs counts owner's do-not-reap VMs, other than
// excludeID, holding any hardware. Each VM counts once, whatever its classes.
func (s *VMService) countPersistentHardwareVMs(ctx context.Context, owner, excludeID string) (int, error) {
	vms, err := s.store.List(ctx, domain.VMFilter{})
	if err != nil {
		return 0, fmt.Errorf("list VMs for persistent hardware quota: %w", err)
	}
	n := 0
	for _, vm := range vms {
		if vm.ID == excludeID || strings.TrimSpace(vm.Owner) != owner || !domain.HasTag(vm.Tags, domain.TagDoNotReap) {
			continue
		}
		if len(vm.DeviceClasses) > 0 {
			n++
			continue
		}
		if s.deviceStore == nil {
			continue
		}
		devs, err := s.deviceStore.GetDevicesByVM(ctx, vm.ID)
		if err != nil {
			return 0, fmt.Errorf("devices of VM %s: %w", vm.ID, err)
		}
		if len(devs) > 0 {
			n++
		}
	}
	return n, nil
}

// vmHardwareClasses returns the classes of the devices attached to vmID, plus
// the classes of extra host paths.
func (s *VMService) vmHardwareClasses(ctx context.Context, vmID string, extra ...string) ([]domain.DeviceClass, error) {
	paths := append([]string(nil), extra...)
	if s.deviceStore != nil && vmID != "" {
		devs, err := s.deviceStore.GetDevicesByVM(ctx, vmID)
		if err != nil {
			return nil, fmt.Errorf("devices of VM %s: %w", vmID, err)
		}
		for _, d := range devs {
			paths = append(paths, d.HostPath)
		}
	}
	return hardwareClassesOf(paths...), nil
}

// recheckVMHardware checks vm's attached hardware against the current policy
// before a new acquisition (start, restart, recreate), so a tightened policy
// applies from the next one. Running VMs are never stopped for it.
func (s *VMService) recheckVMHardware(ctx context.Context, vm *domain.VM) error {
	pe := s.currentPolicy()
	if pe == nil || !pe.Bound() {
		return nil
	}
	classes, err := s.vmAllHardwareClasses(ctx, vm)
	if err != nil {
		return err
	}
	return s.checkHardwarePolicy(ctx, pe, hardwareCheck{
		owner: vm.Owner, vmID: vm.ID, persistent: domain.HasTag(vm.Tags, domain.TagDoNotReap), classes: classes,
	})
}
