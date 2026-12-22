// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"fmt"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// VMEventSecretsMissing is published when a VM that was given secret files is
// started automatically without them: the daemon restarted, or a restart
// dropped them (secret_files_on_restart: drop). Its labels carry
// nexus.secrets=missing.
const VMEventSecretsMissing = "secrets_missing"

// secretsTeardownTimeout bounds removing a VM's secret files from the host.
const secretsTeardownTimeout = 10 * time.Second

// secretSet is a VM's secret files, held in the daemon's memory only.
type secretSet struct {
	files     []domain.SecretFile
	onRestart domain.SecretsOnRestart
	// adopted is set for the files of a VM that kept running across a daemon
	// restart: they are still mounted, but their content is not held, so infos
	// says what they are and no restart can use them.
	adopted bool
	infos   []domain.SecretInfo
}

func (set *secretSet) usable() bool {
	return set != nil && !set.adopted && len(set.files) > 0
}

func (set *secretSet) info() []domain.SecretInfo {
	if set == nil {
		return []domain.SecretInfo{}
	}
	if set.adopted {
		return append([]domain.SecretInfo{}, set.infos...)
	}
	out := make([]domain.SecretInfo, len(set.files))
	for i, f := range set.files {
		out[i] = f.Info()
	}
	return out
}

// WithSecretFS sets how secret files reach VMs. Without it, requests with
// secret files are refused.
func WithSecretFS(fs domain.SecretFS) func(*VMService) {
	return func(s *VMService) {
		s.secretFS = fs
	}
}

// StartVMOptions are the options of an explicit start.
type StartVMOptions struct {
	// ReplaceSecrets replaces the VM's secret files with SecretFiles (none if
	// empty). Without it, the start uses the files held for the VM, which are
	// there only after a create or after an automatic restart with
	// secret_files_on_restart keep.
	ReplaceSecrets bool
	SecretFiles    []domain.SecretFile
	// SecretFilesOnRestart, if set, says what automatic restarts do with the
	// secret files from now on.
	SecretFilesOnRestart domain.SecretsOnRestart
}

// normalizeSecrets validates secret files and their restart setting.
func (s *VMService) normalizeSecrets(files []domain.SecretFile, onRestart domain.SecretsOnRestart) ([]domain.SecretFile, domain.SecretsOnRestart, error) {
	onRestart, err := domain.NormalizeSecretsOnRestart(onRestart)
	if err != nil {
		return nil, "", err
	}
	files, err = domain.NormalizeSecretFiles(files)
	if err != nil {
		return nil, "", err
	}
	if len(files) > 0 && s.secretFS == nil {
		return nil, "", fmt.Errorf("secret_files: secret files are not enabled on this node (the nexus-secrets helper is not available): %w", domain.ErrValidation)
	}
	return files, onRestart, nil
}

// holdSecrets replaces VM id's secret files; no files means none.
func (s *VMService) holdSecrets(id string, files []domain.SecretFile, onRestart domain.SecretsOnRestart) {
	s.secretsMu.Lock()
	defer s.secretsMu.Unlock()
	if old := s.secretSets[id]; old != nil {
		domain.WipeSecretFiles(old.files)
	}
	if len(files) == 0 {
		delete(s.secretSets, id)
		return
	}
	s.secretSets[id] = &secretSet{files: files, onRestart: onRestart}
}

// setSecretsOnRestart changes what automatic restarts do with VM id's files.
func (s *VMService) setSecretsOnRestart(id string, onRestart domain.SecretsOnRestart) {
	s.secretsMu.Lock()
	defer s.secretsMu.Unlock()
	if set := s.secretSets[id]; set != nil && !set.adopted {
		set.onRestart = onRestart
	}
}

// heldSecrets returns a copy of VM id's usable secret files, nil for none.
// The copy is made under secretsMu, so a concurrent drop or replace, which
// wipes the held files, can't zero what the caller uses; the caller wipes the
// copy when done with it.
func (s *VMService) heldSecrets(id string) []domain.SecretFile {
	s.secretsMu.Lock()
	defer s.secretsMu.Unlock()
	set := s.secretSets[id]
	if !set.usable() {
		return nil
	}
	out := make([]domain.SecretFile, len(set.files))
	for i, f := range set.files {
		f.Content = append(domain.SecretContent(nil), f.Content...)
		out[i] = f
	}
	return out
}

// hasHeldSecrets reports whether VM id has usable secret files.
func (s *VMService) hasHeldSecrets(id string) bool {
	s.secretsMu.Lock()
	defer s.secretsMu.Unlock()
	return s.secretSets[id].usable()
}

// dropSecrets forgets VM id's secret files and wipes them from memory.
func (s *VMService) dropSecrets(id string) {
	s.secretsMu.Lock()
	defer s.secretsMu.Unlock()
	if set := s.secretSets[id]; set != nil {
		domain.WipeSecretFiles(set.files)
		delete(s.secretSets, id)
	}
}

// releaseSecretMount removes VM id's secret files from the host. The VM's
// task has ended, or is about to start without them.
func (s *VMService) releaseSecretMount(ctx context.Context, id string) {
	if s.secretFS == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), secretsTeardownTimeout)
	defer cancel()
	if err := s.secretFS.Teardown(ctx, id); err != nil {
		log.Warn("secret files: remove from host", "vm", id, "err", err)
	}
}

// secretsAfterExit handles VM vm's secret files after its task ended. An
// explicit stop wipes them and forgets that the VM had any. Otherwise the VM
// keeps them in memory for its next start if it was given them with
// secret_files_on_restart keep.
func (s *VMService) secretsAfterExit(ctx context.Context, vm *domain.VM, explicit bool) {
	id := vm.ID
	s.releaseSecretMount(ctx, id)
	if explicit {
		s.dropSecrets(id)
		if vm.SecretsExpected {
			s.setSecretsExpected(ctx, id, false)
			vm.SecretsExpected = false
		}
		return
	}
	s.secretsMu.Lock()
	set := s.secretSets[id]
	keep := set != nil && !set.adopted && set.onRestart == domain.SecretsKeep
	s.secretsMu.Unlock()
	if !keep {
		s.dropSecrets(id)
	}
}

// setSecretsExpected stores whether VM id was last given secret files.
func (s *VMService) setSecretsExpected(ctx context.Context, id string, expected bool) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopRecordTimeout)
	defer cancel()
	if err := s.store.SetSecretsExpected(ctx, id, expected); err != nil {
		log.Warn("secret files: store whether expected", "vm", id, "err", err)
	}
}

// secretStartOpts puts VM vm's secret files on the host for a start and
// returns the options that mount them; without any, the options drop the mount
// a reused container spec may still have.
func (s *VMService) secretStartOpts(ctx context.Context, vm *domain.VM) ([]domain.CreateOpt, error) {
	files := s.heldSecrets(vm.ID)
	if len(files) == 0 {
		// Files adopted from an earlier daemon can't be used again.
		s.secretsMu.Lock()
		if set := s.secretSets[vm.ID]; set != nil && set.adopted {
			delete(s.secretSets, vm.ID)
		}
		s.secretsMu.Unlock()
		s.releaseSecretMount(ctx, vm.ID)
		return []domain.CreateOpt{domain.WithoutMounts(domain.SecretsMountPath)}, nil
	}
	defer domain.WipeSecretFiles(files)
	dir, err := s.secretFS.Setup(ctx, vm.ID, files)
	if err != nil {
		return nil, fmt.Errorf("%w: secret files: %w", domain.ErrRuntimeFailed, err)
	}
	return []domain.CreateOpt{domain.WithMounts([]domain.Mount{{
		HostPath:      dir,
		ContainerPath: domain.SecretsMountPath,
		ReadOnly:      true,
		NoSuid:        true,
		NoDev:         true,
		NoExec:        true,
	}})}, nil
}

// noteAutoStartSecrets reports a VM that was given secret files and was just
// started automatically without them.
func (s *VMService) noteAutoStartSecrets(vm *domain.VM) {
	if !vm.SecretsExpected || s.hasHeldSecrets(vm.ID) {
		return
	}
	log.Warn("vm started without the secret files it was given", "id", vm.ID, "name", vm.Name)
	ev := s.vmEvent(VMEventSecretsMissing, vm, nil, "", time.Now())
	if ev.Labels == nil {
		ev.Labels = map[string]string{}
	}
	ev.Labels[domain.SecretsLabel] = domain.SecretsLabelMissing
	s.publishEvent(ev)
}

// withSecrets returns a copy of vm with what callers may see of its secret
// files filled in.
func (s *VMService) withSecrets(vm *domain.VM) *domain.VM {
	cp := *vm
	s.secretsMu.Lock()
	set := s.secretSets[vm.ID]
	cp.Secrets = set.info()
	s.secretsMu.Unlock()
	cp.SecretsMissing = cp.SecretsExpected && len(cp.Secrets) == 0
	return &cp
}

// restoreSecrets is run as the daemon starts: secret files left on the host by
// an earlier daemon are removed, except those of VMs still running, which are
// adopted without their content.
func (s *VMService) restoreSecrets(ctx context.Context, live map[string]bool) {
	if s.secretFS == nil {
		return
	}
	ids, err := s.secretFS.List()
	if err != nil {
		log.Warn("restore: list secret files", "err", err)
		return
	}
	for _, id := range ids {
		if live[id] {
			if infos, ok := s.secretFS.Inspect(id); ok {
				s.secretsMu.Lock()
				s.secretSets[id] = &secretSet{adopted: true, infos: infos, onRestart: domain.SecretsDrop}
				s.secretsMu.Unlock()
				continue
			}
		}
		s.releaseSecretMount(ctx, id)
	}
}
