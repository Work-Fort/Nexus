// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"fmt"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// errHeld is returned when something would start or resume a held VM.
func errHeld(vm *domain.VM) error {
	return fmt.Errorf("vm %s is held; release the hold first: %w", vm.Name, domain.ErrInvalidState)
}

func (s *VMService) pauser() (domain.Pauser, error) {
	p, ok := s.runtime.(domain.Pauser)
	if !ok {
		return nil, fmt.Errorf("the runtime cannot pause VMs: %w", domain.ErrValidation)
	}
	return p, nil
}

// PauseVM freezes a running VM's processes in place. The VM keeps its memory
// and state and is reported as paused. Pausing a paused VM does nothing; a
// VM that is not running, or is draining, can't be paused.
func (s *VMService) PauseVM(ctx context.Context, ref string) (*domain.VM, error) {
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.pauseVMLocked(ctx, vm.ID); err != nil {
		return nil, err
	}
	return s.getVisible(ctx, vm.ID)
}

func (s *VMService) pauseVMLocked(ctx context.Context, id string) error {
	vm, err := s.store.Get(ctx, id)
	if err != nil {
		return err
	}
	if vm.State != domain.VMStateRunning {
		return fmt.Errorf("vm is %s, only a running VM can be paused: %w", vm.State, domain.ErrInvalidState)
	}
	if vm.Paused {
		return nil
	}
	if vm.Draining() || s.isStopping(id) {
		return fmt.Errorf("vm is stopping and can't be paused: %w", domain.ErrInvalidState)
	}
	p, err := s.pauser()
	if err != nil {
		return err
	}
	if err := p.Pause(ctx, id); err != nil {
		return fmt.Errorf("%w: pause: %w", domain.ErrRuntimeFailed, err)
	}
	if err := s.store.SetPaused(ctx, id, true); err != nil {
		return fmt.Errorf("store paused: %w", err)
	}
	vm.Paused = true
	s.syncVM(ctx, vm)
	log.Info("vm paused", "id", id, "name", vm.Name)
	return nil
}

// ResumeVM thaws a paused VM. A held VM is not resumed: its hold has to be
// released first. Resuming a VM that is not paused does nothing.
func (s *VMService) ResumeVM(ctx context.Context, ref string) (*domain.VM, error) {
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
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
	if !vm.Paused || vm.State != domain.VMStateRunning {
		return s.visible(ctx, vm), nil
	}
	if vm.Held {
		return nil, errHeld(vm)
	}
	p, err := s.pauser()
	if err != nil {
		return nil, err
	}
	if err := p.Resume(ctx, vm.ID); err != nil {
		return nil, fmt.Errorf("%w: resume: %w", domain.ErrRuntimeFailed, err)
	}
	if err := s.store.SetPaused(ctx, vm.ID, false); err != nil {
		return nil, fmt.Errorf("store paused: %w", err)
	}
	vm.Paused = false
	s.touchActivity(vm.ID)
	s.syncVM(ctx, vm)
	log.Info("vm resumed", "id", vm.ID, "name", vm.Name)
	return s.visible(ctx, vm), nil
}

// HoldVM keeps a VM as it is: until ReleaseVM, nothing starts or resumes it,
// neither its restart policy, a health restart, the reaper nor an API start or
// resume. Stopping and deleting it still work. The hold survives daemon
// restarts.
func (s *VMService) HoldVM(ctx context.Context, ref string) (*domain.VM, error) {
	return s.setHeld(ctx, ref, true)
}

// ReleaseVM ends a VM's hold. It does not start or resume the VM.
func (s *VMService) ReleaseVM(ctx context.Context, ref string) (*domain.VM, error) {
	return s.setHeld(ctx, ref, false)
}

func (s *VMService) setHeld(ctx context.Context, ref string, held bool) (*domain.VM, error) {
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.setHeldLocked(ctx, vm.ID, held); err != nil {
		return nil, err
	}
	return s.getVisible(ctx, vm.ID)
}

func (s *VMService) setHeldLocked(ctx context.Context, id string, held bool) error {
	vm, err := s.store.Get(ctx, id)
	if err != nil {
		return err
	}
	if vm.Held == held {
		return nil
	}
	if err := s.store.SetHeld(ctx, id, held); err != nil {
		return fmt.Errorf("store hold: %w", err)
	}
	vm.Held = held
	if held {
		s.cancelRestart(id)
	}
	s.syncVM(ctx, vm)
	log.Info("vm hold changed", "id", id, "name", vm.Name, "held", held)
	return nil
}

// InterruptVM holds a VM and, if it is running, pauses it, in one call: the
// VM is frozen in place and nothing brings it back until its hold is
// released. A draining VM is held but not paused; it is stopping anyway.
func (s *VMService) InterruptVM(ctx context.Context, ref string) (*domain.VM, error) {
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// Hold first, so nothing restarts the VM while it is paused or stopped.
	if err := s.setHeldLocked(ctx, vm.ID, true); err != nil {
		return nil, err
	}
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return nil, err
	}
	if vm.State == domain.VMStateRunning && !vm.Draining() && !s.isStopping(vm.ID) {
		if err := s.pauseVMLocked(ctx, vm.ID); err != nil {
			return nil, err
		}
	}
	log.Warn("vm interrupted", "id", vm.ID, "name", vm.Name, "runs_as", vm.RunsAs)
	return s.getVisible(ctx, vm.ID)
}

func (s *VMService) getVisible(ctx context.Context, id string) (*domain.VM, error) {
	vm, err := s.store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	return s.visible(ctx, vm), nil
}
