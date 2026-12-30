// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Policy capabilities that act on VMs.
const (
	capVMLaunch     = "vm:launch"
	capVMExec       = "vm:exec"
	capVMDelete     = "vm:delete"
	capDriveCreate  = "drive:create"
	capDeviceAttach = "device:attach"
)

type authorizedKey struct{}

// authorized marks ctx as carrying out an action that was already authorized,
// so the steps it consists of are not checked again one by one.
func authorized(ctx context.Context) context.Context {
	return context.WithValue(ctx, authorizedKey{}, true)
}

// CallerPolicy returns the request's principal and the policy that binds it,
// which is domain.OpenPolicy when none does.
func (s *VMService) CallerPolicy(ctx context.Context) (domain.Principal, domain.AppPolicy) {
	p, _, pe := s.policyCaller(ctx)
	if ctx.Value(authorizedKey{}) != nil {
		pe = domain.OpenPolicy{}
	}
	return p, pe
}

// SecretAccess returns the VMs whose environment and logs the caller may read.
func (s *VMService) SecretAccess(ctx context.Context) domain.VMAccess {
	p, pe := s.CallerPolicy(ctx)
	return pe.VMSecretAccess(p)
}

func (s *VMService) actionAccess(ctx context.Context, caps ...string) domain.VMAccess {
	p, pe := s.CallerPolicy(ctx)
	return pe.VMActionAccess(p, caps...)
}

func errOutOfScope(caps []string) error {
	return fmt.Errorf("VM is outside the vm_scope of your %s permission: %w", strings.Join(caps, " or "), domain.ErrForbidden)
}

// resolveFor looks up a VM that the caller wants to act on, and checks that a
// rule granting any of caps covers it.
func (s *VMService) resolveFor(ctx context.Context, ref string, caps ...string) (*domain.VM, error) {
	if err := checkExecGrant(ctx, ref, caps); err != nil {
		return nil, err
	}
	vm, err := s.store.Resolve(ctx, ref)
	if err != nil {
		return nil, err
	}
	if !s.actionAccess(ctx, caps...).Allows(vm.Owner, vm.Tags) {
		return nil, errOutOfScope(caps)
	}
	return vm, nil
}

// resolveToChange is resolveFor for an action that stops, changes or deletes
// the VM, which the identity that runs in it may not do.
func (s *VMService) resolveToChange(ctx context.Context, ref string, caps ...string) (*domain.VM, error) {
	vm, err := s.resolveFor(ctx, ref, caps...)
	if err != nil {
		return nil, err
	}
	if err := s.checkNotRunsAs(ctx, vm); err != nil {
		return nil, err
	}
	// Every change but a delete moves the revision of a VM a keyed create
	// made, and is refused once conditional cleanup fenced it.
	if !slices.Contains(caps, capVMDelete) {
		if err := s.noteKeyed(ctx, domain.KeyedKindVM, vm.ID, false); err != nil {
			return nil, err
		}
	}
	return vm, nil
}

// checkNotRunsAs refuses when the caller is the identity that runs in vm, so a
// mistake can't leave it without the VM it runs in. It applies to every remote
// identity, whatever the policy grants, but not to the steps of an action that
// was already checked, the daemon's own actions, the local host or cluster
// peers.
func (s *VMService) checkNotRunsAs(ctx context.Context, vm *domain.VM) error {
	if vm == nil || vm.RunsAs == "" || ctx.Value(authorizedKey{}) != nil {
		return nil
	}
	if p, ok := domain.PrincipalFromContext(ctx); ok && domain.RunsIn(p, vm.RunsAs) {
		return errRunsIn(vm)
	}
	return nil
}

func errRunsIn(vm *domain.VM) error {
	return fmt.Errorf("%q runs in VM %s, so it may not stop, change or delete it; another identity has to do that: %w", vm.RunsAs, vm.Name, domain.ErrForbidden)
}

// authorizeAttached checks that the caller may act on the VM a drive or device
// is attached to. A VM that can't be read is out of scope.
func (s *VMService) authorizeAttached(ctx context.Context, vmID string, caps ...string) error {
	access := s.actionAccess(ctx, caps...)
	if access.All() {
		return nil
	}
	if vm, err := s.store.Get(ctx, vmID); err != nil || !access.Allows(vm.Owner, vm.Tags) {
		return errOutOfScope(caps)
	}
	return nil
}

// authorizeShared checks that the caller may change something that VMs outside
// any vm_scope use too.
func (s *VMService) authorizeShared(ctx context.Context, what string) error {
	if !s.actionAccess(ctx, capVMLaunch).All() {
		return fmt.Errorf("changing a %s affects VMs outside your vm_scope: %w", what, domain.ErrForbidden)
	}
	return nil
}

// authorizeNewVM checks that the caller may create a VM with this owner and
// these tags.
func (s *VMService) authorizeNewVM(ctx context.Context, owner string, tags []string) error {
	p, pe := s.CallerPolicy(ctx)
	if err := pe.CheckNewVM(p, owner, tags); err != nil {
		return fmt.Errorf("%w: %w", err, domain.ErrForbidden)
	}
	return nil
}

// authorizePrivileged checks that the caller may hand out the rights of a VM
// with this owner, these tags and these settings. runtime is the resolved one.
func (s *VMService) authorizePrivileged(ctx context.Context, owner string, tags []string, runtime string, init, nestedContainers bool) error {
	caps := domain.PrivilegedCaps(runtime, init, nestedContainers)
	if len(caps) == 0 {
		return nil
	}
	p, pe := s.CallerPolicy(ctx)
	if pe.VMGrantedAccess(p, caps...).Allows(owner, tags) {
		return nil
	}
	what := "init mode (which a template turns on) without a Kata runtime"
	if nestedContainers {
		what = "nested_containers"
	}
	return fmt.Errorf("%s needs the %s permission for this VM: %w", what, strings.Join(caps, " or "), domain.ErrForbidden)
}

// authorizeHealthCommand checks that the caller may give a new VM a health
// check that runs a command in it, which needs vm:exec on that VM as
// UpdateHealthCheck does. An HTTP check needs nothing beyond creating the VM.
// A cluster peer migrating a VM keeps the check the VM already had.
func (s *VMService) authorizeHealthCommand(ctx context.Context, ref, owner string, tags []string, check *domain.HealthCheck) error {
	if check == nil || len(check.Command) == 0 {
		return nil
	}
	p, pe := s.CallerPolicy(ctx)
	if p.IsClusterPeer() || pe.VMExecAccess(p, ref).Allows(owner, tags) {
		return nil
	}
	return fmt.Errorf("a health check that runs a command needs %s for that VM: %w", capVMExec, domain.ErrForbidden)
}

// CheckExec reports whether the caller may run commands in a VM.
func (s *VMService) CheckExec(ctx context.Context, ref string) error {
	_, err := s.resolveFor(ctx, ref, capVMExec)
	return err
}

// CheckSecrets reports whether the caller may read vm's environment and logs.
func (s *VMService) CheckSecrets(ctx context.Context, vm *domain.VM) error {
	if !s.SecretAccess(ctx).Allows(vm.Owner, vm.Tags) {
		return fmt.Errorf("reading a VM's environment or logs needs %s or %s for that VM: %w", capVMLaunch, capVMExec, domain.ErrForbidden)
	}
	return nil
}

// CheckLogs reports whether the caller may read vm's logs: with vm:logs, or
// with what lets it read the VM's environment.
func (s *VMService) CheckLogs(ctx context.Context, vm *domain.VM) error {
	p, pe := s.CallerPolicy(ctx)
	if !pe.VMLogAccess(p).Allows(vm.Owner, vm.Tags) {
		return fmt.Errorf("reading a VM's logs needs %s, %s or %s for that VM: %w", domain.CapVMLogs, capVMLaunch, capVMExec, domain.ErrForbidden)
	}
	return nil
}

// VMEnv returns a VM's environment variables.
func (s *VMService) VMEnv(ctx context.Context, ref string) (map[string]string, error) {
	vm, err := s.store.Resolve(ctx, ref)
	if err != nil {
		return nil, err
	}
	if err := s.CheckSecrets(ctx, vm); err != nil {
		return nil, err
	}
	return vm.Env, nil
}

// visible returns vm as the caller may see it: without its environment when
// that is not theirs to read.
func (s *VMService) visible(ctx context.Context, vm *domain.VM) *domain.VM {
	if vm == nil {
		return nil
	}
	vm = s.withSecrets(vm)
	if len(vm.Endpoints) > 0 {
		vm.Endpoints = s.withEndpointAddresses(vm.ID, vm.Endpoints)
	}
	if vm.Env != nil && !s.SecretAccess(ctx).Allows(vm.Owner, vm.Tags) {
		vm.Env = nil
	}
	return vm
}

// visibleVM is visible for the results of a store read.
func (s *VMService) visibleVM(ctx context.Context, vm *domain.VM, err error) (*domain.VM, error) {
	if err != nil {
		return nil, err
	}
	return s.visible(ctx, vm), nil
}

// ReadableVMs returns the VMs matching filter that the caller may see by name: those inside
// its vm_scope for a capability that uses VMs, as a forwarded VM read is checked. Slash-command
// completions list only these.
func (s *VMService) ReadableVMs(ctx context.Context, filter domain.VMFilter) ([]*domain.VM, error) {
	vms, err := s.ListVMs(ctx, filter)
	if err != nil {
		return nil, err
	}
	access := s.actionAccess(ctx, capVMLaunch, capVMExec, "vm:read", "device:use", capDeviceAttach, "node:admin")
	out := vms[:0]
	for _, vm := range vms {
		if vm != nil && access.Allows(vm.Owner, vm.Tags) {
			out = append(out, vm)
		}
	}
	return out, nil
}
