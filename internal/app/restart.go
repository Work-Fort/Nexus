// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// RestoreVMs handles boot recovery:
//   - restores host forwarding rules and nftables firewall state for existing networks
//   - reconnects VMs whose containerd tasks survived a daemon restart
//   - resumes draining VMs: a live task gets the rest of its grace period, a
//     gone one is recorded as stopped
//   - finishes a health restart that was cut short: the VM is started again
//   - VMs held stopped by an explicit stop, or given up on after too many exits, are not started, whatever their policy
//   - policy=none + stale state=running (no live task) → mark as stopped
//   - policy=on-boot + state=stopped by an exit of its own → not started
//   - policy=on-boot or always otherwise (no live task) → restart cleanly
func (s *VMService) RestoreVMs(ctx context.Context) {
	if s.netStore != nil {
		nets, netErr := s.netStore.ListNetworks(ctx)
		if netErr != nil {
			log.Warn("restore: list networks", "err", netErr)
		} else {
			for _, n := range nets {
				if n.BridgeName == "" {
					continue
				}
				if err := s.network.EnsureForwarding(ctx, n.BridgeName); err != nil {
					log.Warn("restore: ensure network forwarding", "network", n.ID, "bridge", n.BridgeName, "err", err)
				}
			}
		}
	}

	// VMs from before ownership (or created just before a crash) are claimed
	// before anything below can start one.
	claimed := true
	if _, err := s.ClaimLocalVMs(ctx); err != nil {
		claimed = false
		log.Error("restore: claim local vms; leaving running vms alone", "err", err)
	}

	vms, err := s.store.List(ctx, domain.VMFilter{})
	if err != nil {
		log.Error("restore: list vms", "err", err)
		return
	}

	liveTasks := make(map[string]bool)
	for _, vm := range vms {
		running, runErr := s.runtime.TaskRunning(ctx, vm.ID)
		if runErr != nil {
			log.Debug("restore: inspect task", "id", vm.ID, "err", runErr)
			if vm.Draining() {
				liveTasks[vm.ID] = true // may be alive; resuming the stop finds out
			}
			continue
		}
		if running {
			liveTasks[vm.ID] = true
		}
	}
	s.restoreSecrets(ctx, liveTasks)

	// Network migration: detect CNI config drift and rebuild stopped namespaces.
	migrated := false
	if s.network.ConfigChanged() {
		if s.config.NetworkAutoMigrate {
			s.migrateNetworks(ctx, vms, liveTasks)
			migrated = true
		} else {
			log.Warn("network config changed but auto-migrate is disabled")
			if err := s.network.SaveConfigHash(); err != nil {
				log.Error("save config hash", "err", err)
			}
		}
	} else {
		// Config unchanged — ensure hash file exists for next comparison.
		if err := s.network.SaveConfigHash(); err != nil {
			log.Error("save config hash", "err", err)
		}
	}

	var reconnected, restored, cleaned int
	for _, vm := range vms {
		if liveTasks[vm.ID] {
			// A VM this node no longer holds (fenced for a move when the daemon
			// died) must not keep running.
			// Only a refusal stops it: a failed claim or a hold read error must not stop
			// healthy VMs.
			if err := s.checkHeld(ctx, vm.ID); err != nil && claimed && isConflict(err) {
				log.Warn("restore: stopping vm this node does not hold", "id", vm.ID, "name", vm.Name, "err", err)
				if stopErr := s.runtime.Stop(ctx, vm.ID); stopErr != nil {
					log.Error("restore: stop fenced vm", "id", vm.ID, "err", stopErr)
				}
				if vm.State == domain.VMStateRunning {
					if s.store.UpdateState(ctx, vm.ID, domain.VMStateStopped, time.Now().UTC()) == nil {
						s.emitStoppedByID(ctx, vm.ID)
					}
				}
				continue
			}
			if s.dns != nil {
				if vm.Gateway != "" {
					if err := s.dns.EnsureGateway(ctx, vm.Gateway); err != nil {
						log.Warn("reconnect: ensure dns gateway", "id", vm.ID, "gateway", vm.Gateway, "err", err)
					}
				}
				if vm.IP != "" {
					if err := s.dns.AddRecord(ctx, vm.Name, vm.IP); err != nil {
						log.Warn("reconnect: add dns record", "id", vm.ID, "name", vm.Name, "err", err)
					}
				}
			}
			s.touchActivity(vm.ID)
			s.noteStarted(vm.ID) // up since now at the latest
			if vm.State != domain.VMStateRunning {
				now := newRunStart()
				if err := s.store.UpdateState(ctx, vm.ID, domain.VMStateRunning, now); err != nil {
					log.Error("reconnect: update state", "id", vm.ID, "err", err)
					continue
				}
				vm.State = domain.VMStateRunning
				vm.StartedAt = &now
				// Only an explicit start runs a held VM; the daemon died before
				// it could record one.
				if vm.StopHold {
					if err := s.store.SetDrain(ctx, vm.ID, nil, false); err != nil {
						log.Error("reconnect: clear stop hold", "id", vm.ID, "err", err)
					}
					vm.StopHold = false
				}
				s.syncVM(ctx, vm)
			}
			if vm.DrainDeadline != nil {
				st := s.runStop(vm, *vm.DrainDeadline, vm.StopHold, true, false)
				log.Info("resumed draining vm", "id", vm.ID, "name", vm.Name, "deadline", *vm.DrainDeadline)
				if vm.Health.Restarting && !vm.StopHold && !vm.Held && st != nil {
					s.resumeHealthRestart(ctx, vm, st)
				}
			} else if vm.Health.Restarting {
				s.endHealthRestart(vm.ID) // it never got as far as the stop
			}
			s.resumeRemoteDeviceRuntime(vm)
			s.notifyVMRunning()
			reconnected++
			log.Info("reconnected running vm", "id", vm.ID, "name", vm.Name)
			continue
		}

		if vm.Draining() {
			// The VM exited while no daemon was watching.
			now := time.Now().UTC()
			if err := s.store.RecordExit(ctx, vm.ID, nil, domain.ExitReasonStopped, "", now); err != nil {
				log.Error("restore: record drained vm", "id", vm.ID, "err", err)
				continue
			}
			vm.State, vm.StoppedAt, vm.DrainDeadline = domain.VMStateStopped, &now, nil
			s.releaseRemoteDevices(ctx, vm.ID)
			vm.LastExitCode, vm.ExitReason, vm.ExitDetail = nil, domain.ExitReasonStopped, ""
			if err := s.runtime.Stop(ctx, vm.ID); err != nil {
				log.Debug("restore: clean up drained task", "id", vm.ID, "err", err)
			}
			s.secretsAfterExit(ctx, vm, vm.StopHold)
			s.syncVM(ctx, vm)
			s.emitStopped(ctx, vm)
			cleaned++
			log.Info("vm finished draining", "id", vm.ID, "name", vm.Name)
		}

		if vm.Health.Restarting && observeOnly(vm) {
			// An observe-only check never restarts the VM: forget the stale
			// health restart and treat the VM like any other.
			s.endHealthRestart(vm.ID)
			vm.Health.Restarting = false
		}
		if vm.Health.Restarting && !vm.StopHold && !vm.Held {
			if vm.State == domain.VMStateRunning {
				now := time.Now().UTC()
				if err := s.store.UpdateState(ctx, vm.ID, domain.VMStateStopped, now); err != nil {
					log.Error("restore: mark stopped", "id", vm.ID, "err", err)
					continue
				}
				vm.State, vm.StoppedAt = domain.VMStateStopped, &now
				s.releaseRemoteDevices(ctx, vm.ID)
				s.emitStopped(ctx, vm)
			}
			s.resumeHealthRestart(ctx, vm, nil)
			continue
		}

		policy := vm.RestartPolicy
		if policy == domain.RestartPolicyAlways && vm.RestartGaveUp {
			log.Info("vm given up on, not starting it", "id", vm.ID, "name", vm.Name, "tries", vm.RestartTries)
			policy = domain.RestartPolicyNone
		}
		if vm.StopHold || vm.Held {
			if policy != domain.RestartPolicyNone {
				log.Info("vm held stopped, not starting it", "id", vm.ID, "name", vm.Name, "policy", policy, "held", vm.Held)
			}
			policy = domain.RestartPolicyNone
		}
		if policy == domain.RestartPolicyOnBoot && exitedBeforeBoot(vm) {
			log.Info("vm exited before boot, not starting it", "id", vm.ID, "name", vm.Name, "exit_reason", vm.ExitReason)
			policy = domain.RestartPolicyNone
		}
		// Every start checks the hold under the VM's lock, the boot start too.
		func() {
			unlock, err := s.lockVM(ctx, vm.ID)
			if err != nil {
				// Without the lock the hold check means nothing: don't start it.
				if policy != domain.RestartPolicyNone {
					log.Warn("restore: lock vm, not starting it", "id", vm.ID, "name", vm.Name, "err", err)
				}
				policy = domain.RestartPolicyNone
			} else {
				defer unlock()
			}
			if policy != domain.RestartPolicyNone {
				if err := s.checkHeld(ctx, vm.ID); err != nil {
					log.Info("vm not held by this node, not starting it", "id", vm.ID, "name", vm.Name, "err", err)
					policy = domain.RestartPolicyNone
				}
			}
			if policy != domain.RestartPolicyNone {
				// A boot start obeys credential custody like every start.
				if err := s.checkCustodyStart(ctx, vm.ID); err != nil {
					log.Warn("restore: credential custody, not starting it", "id", vm.ID, "name", vm.Name, "err", err)
					policy = domain.RestartPolicyNone
				}
			}
			switch policy {
			case domain.RestartPolicyOnBoot, domain.RestartPolicyAlways:
				// Best-effort stop stale task (may still be exited in containerd).
				if err := s.runtime.Stop(ctx, vm.ID); err != nil {
					log.Debug("restore: stop stale task", "id", vm.ID, "err", err)
				}
				if !migrated {
					if err := s.refreshNetworkForStart(ctx, vm); err != nil {
						log.Error("restore: refresh network", "id", vm.ID, "name", vm.Name, "err", err)
						s.markRestoreStopped(ctx, vm)
						return
					}
				}
				// Cold drives are staged back first, and stay hot while it starts.
				var startedAt time.Time
				releaseDrives, err := s.holdAttachedDrivesHot(ctx, vm.ID)
				if err == nil {
					defer releaseDrives()
					var startOpts []domain.CreateOpt
					startOpts, startedAt, err = s.buildStartOpts(ctx, vm)
					if err == nil {
						if err = s.runtime.Start(ctx, vm.ID, startOpts...); err != nil {
							s.releaseSecretMount(ctx, vm.ID)
							s.removeRemoteDeviceRuntime(vm.ID)
						}
					}
				}
				if err != nil {
					log.Error("restore: start vm", "id", vm.ID, "name", vm.Name, "err", err)
					// Mark as stopped so state is honest.
					s.markRestoreStopped(ctx, vm)
					return
				}
				if err := s.store.UpdateState(ctx, vm.ID, domain.VMStateRunning, startedAt); err != nil {
					log.Error("restore: update state", "id", vm.ID, "err", err)
					return
				}
				vm.State = domain.VMStateRunning
				s.noteStarted(vm.ID)
				s.noteAutoStartSecrets(vm)
				s.syncVM(ctx, vm)
				s.notifyVMRunning()
				s.emitLifecycleEvent(ctx, domain.EventVMStarted, vm)
				restored++
				log.Info("vm restored", "id", vm.ID, "name", vm.Name, "policy", vm.RestartPolicy)

			case domain.RestartPolicyNone:
				if vm.State == domain.VMStateRunning {
					// Daemon crashed — mark as stopped.
					if err := s.store.UpdateState(ctx, vm.ID, domain.VMStateStopped, time.Now().UTC()); err != nil {
						log.Error("restore: mark stopped", "id", vm.ID, "err", err)
						return
					}
					// Best-effort stop stale task.
					if err := s.runtime.Stop(ctx, vm.ID); err != nil {
						log.Debug("restore: stop stale task", "id", vm.ID, "err", err)
					}
					vm.State = domain.VMStateStopped
					s.releaseRemoteDevices(ctx, vm.ID)
					s.syncVM(ctx, vm)
					s.emitStopped(ctx, vm)
					cleaned++
					log.Info("vm marked stopped", "id", vm.ID, "name", vm.Name)
				}
			}
		}()
	}

	if s.netStore != nil {
		if err := s.reconcileNetworking(ctx); err != nil {
			log.Warn("restore: reconcile firewall", "err", err)
		}
	}
	s.reconcilePublishedLogged(ctx, "boot recovery")

	if reconnected > 0 || restored > 0 || cleaned > 0 {
		log.Info("boot recovery complete", "reconnected", reconnected, "restored", restored, "cleaned", cleaned)
	}
}

// exitedBeforeBoot reports whether vm is stopped because of a recorded exit,
// such as an agent that put itself to sleep, rather than because the daemon or
// the host went down. A VM whose runtime was lost did not choose to exit.
func exitedBeforeBoot(vm *domain.VM) bool {
	return vm.State == domain.VMStateStopped &&
		vm.ExitReason != domain.ExitReasonRuntimeLost &&
		(vm.ExitReason != "" || vm.LastExitCode != nil)
}

// clearStaleExit forgets the exit of an earlier run of vm, which an automatic
// restart leaves in place. Call it before recording that a running VM was
// stopped by the daemon or the host, so that the next boot does not take the
// old exit for the reason it is stopped.
func (s *VMService) clearStaleExit(ctx context.Context, vm *domain.VM) {
	if vm.LastExitCode == nil && vm.ExitReason == "" && vm.ExitDetail == "" {
		return
	}
	if err := s.store.ClearExit(ctx, vm.ID); err != nil {
		log.Warn("clear exit metadata", "id", vm.ID, "name", vm.Name, "err", err)
	}
}

// migrateNetworks tears down and rebuilds network namespaces for stopped VMs
// when the CNI config has changed, skipping any VM IDs currently running.
func (s *VMService) migrateNetworks(ctx context.Context, vms []*domain.VM, skipIDs map[string]bool) {
	// Phase 1: Tear down all existing network namespaces for non-running VMs.
	type migrationVM struct {
		vm     *domain.VM
		prevIP string
	}
	var toMigrate []migrationVM
	for _, vm := range vms {
		if vm.NetNSPath == "" || skipIDs[vm.ID] {
			continue
		}
		toMigrate = append(toMigrate, migrationVM{vm: vm, prevIP: vm.IP})

		if err := s.network.Teardown(ctx, vm.ID); err != nil {
			log.Warn("migrate: teardown", "id", vm.ID, "name", vm.Name, "err", err)
		}
	}

	// Phase 2: Reset the bridge and IPAM state only when no live VMs share them.
	if len(toMigrate) > 0 && len(skipIDs) == 0 {
		if err := s.network.ResetNetwork(ctx); err != nil {
			log.Warn("migrate: reset network", "err", err)
		}
	}

	// Phase 3: Set up new namespaces with the current config.
	var migrated, failed int
	var hasCustomNetwork bool
	for _, m := range toMigrate {
		opts, optErr := s.netSetupOptsForVM(ctx, m.vm, m.prevIP)
		if optErr != nil {
			log.Error("migrate: resolve network", "id", m.vm.ID, "name", m.vm.Name, "err", optErr)
			failed++
			continue
		}
		info, err := s.network.Setup(ctx, m.vm.ID, opts...)
		if err != nil {
			log.Error("migrate: setup", "id", m.vm.ID, "name", m.vm.Name, "err", err)
			// Clear network fields so state is honest.
			s.store.UpdateNetwork(ctx, m.vm.ID, "", "", "") //nolint:errcheck
			failed++
			continue
		}

		// Update DB with new network info.
		if err := s.store.UpdateNetwork(ctx, m.vm.ID, info.IP, info.Gateway, info.NetNSPath); err != nil {
			log.Error("migrate: update network", "id", m.vm.ID, "err", err)
			failed++
			continue
		}

		// Update in-memory VM for subsequent RestoreVMs logic.
		m.vm.IP = info.IP
		m.vm.Gateway = info.Gateway
		m.vm.NetNSPath = info.NetNSPath
		if m.vm.NetworkID != "" {
			hasCustomNetwork = true
		}
		s.syncVM(ctx, m.vm)

		// Update DNS record and regenerate resolv.conf (also on tmpfs).
		if m.vm.Gateway != "" && s.dns != nil {
			if err := s.dns.EnsureGateway(ctx, m.vm.Gateway); err != nil {
				log.Warn("migrate: ensure dns gateway", "id", m.vm.ID, "gateway", m.vm.Gateway, "err", err)
			}
		}
		if s.dns != nil {
			s.dns.AddRecord(ctx, m.vm.Name, info.IP) //nolint:errcheck
			if _, err := s.dns.GenerateResolvConf(m.vm.ID, m.vm.Gateway, m.vm.DNSConfig); err != nil {
				log.Warn("migrate: regenerate resolv.conf", "id", m.vm.ID, "err", err)
			}
		}

		migrated++
		if info.IP != m.prevIP {
			log.Info("vm network migrated", "id", m.vm.ID, "name", m.vm.Name, "old_ip", m.prevIP, "new_ip", info.IP)
		} else {
			log.Info("vm network migrated", "id", m.vm.ID, "name", m.vm.Name, "ip", info.IP)
		}
	}

	if hasCustomNetwork {
		if err := s.reconcileNetworking(ctx); err != nil {
			log.Warn("migrate: reconcile firewall", "err", err)
		}
	}
	s.reconcilePublishedLogged(ctx, "network migration")

	// Save the new config hash now that migration is complete.
	if err := s.network.SaveConfigHash(); err != nil {
		log.Error("migrate: save config hash", "err", err)
	}

	log.Info("network migration complete", "migrated", migrated, "failed", failed)
}

// Shutdown either leaves running VMs detached across daemon restarts (when
// DetachOnShutdown is set) or gracefully stops all running VMs, allowing each at
// most the default grace period. Stops already in progress are likewise left for
// the next daemon start to finish, or cut to that grace period. Pending
// restarts are cancelled, and running ones are waited for.
func (s *VMService) Shutdown(ctx context.Context) {
	restarts := s.closeRestarts()
	defer s.finishRestarts(ctx, restarts)
	stops := s.closeStops()
	defer s.abandonStops(stops)

	vms, err := s.store.List(ctx, domain.VMFilter{})
	if err != nil {
		log.Error("shutdown: list vms", "err", err)
		return
	}

	if s.config.DetachOnShutdown {
		var running int
		for _, vm := range vms {
			if vm.State == domain.VMStateRunning {
				running++
			}
		}
		if running > 0 {
			log.Info("shutdown: leaving running vms detached", "count", running)
		}
		return
	}

	var wg sync.WaitGroup
	var stopped, failed atomic.Int32
	for id, st := range stops {
		s.limitStop(st, s.clock.now().Add(domain.DefaultStopGrace))
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-st.done:
				if st.err == nil {
					stopped.Add(1)
					return
				}
			case <-ctx.Done():
			}
			failed.Add(1)
			log.Warn("shutdown: draining vm did not stop", "id", id)
		}()
	}
	stopRunning := func(vm *domain.VM) {
		// The crash monitor leaves this exit alone: recorded (and announced)
		// once, here.
		done := s.markStopping(vm.ID)
		defer done()
		if err := s.runtime.Stop(ctx, vm.ID, domain.WithStopGrace(min(vm.StopGrace(), domain.DefaultStopGrace))); err != nil {
			failed.Add(1)
			log.Warn("shutdown: stop vm", "id", vm.ID, "name", vm.Name, "err", err)
			return
		}
		stopped.Add(1)
		s.releaseRemoteDevices(ctx, vm.ID)
		s.releaseSecretMount(ctx, vm.ID)
		s.clearStaleExit(ctx, vm)
		if err := s.store.UpdateState(ctx, vm.ID, domain.VMStateStopped, time.Now().UTC()); err != nil {
			log.Warn("shutdown: update stopped state", "id", vm.ID, "name", vm.Name, "err", err)
		} else {
			s.emitStoppedByID(ctx, vm.ID)
		}
	}
	for id, done := range restarts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-done:
			case <-ctx.Done():
				failed.Add(1)
				log.Warn("shutdown: vm restart did not finish", "id", id)
				return
			}
			if vm, err := s.store.Get(ctx, id); err != nil {
				log.Warn("shutdown: load restarted vm", "id", id, "err", err)
			} else if vm.State == domain.VMStateRunning {
				stopRunning(vm)
			}
		}()
	}
	for _, vm := range vms {
		if vm.State != domain.VMStateRunning || stops[vm.ID] != nil || restarts[vm.ID] != nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			stopRunning(vm)
		}()
	}
	wg.Wait()
	if sCount, fCount := stopped.Load(), failed.Load(); sCount > 0 || fCount > 0 {
		log.Info("shutdown: finished stopping running vms", "stopped", sCount, "failed", fCount)
	}
}

// markRestoreStopped records vm, which restore could not start, as stopped,
// and sends vm.stopped when the store still had it running (it was running
// when the daemon went away).
func (s *VMService) markRestoreStopped(ctx context.Context, vm *domain.VM) {
	if vm.State == domain.VMStateRunning {
		s.clearStaleExit(ctx, vm)
	}
	if err := s.store.UpdateState(ctx, vm.ID, domain.VMStateStopped, time.Now().UTC()); err != nil {
		log.Warn("restore: mark stopped", "id", vm.ID, "err", err)
		return
	}
	if vm.State == domain.VMStateRunning {
		s.emitStoppedByID(ctx, vm.ID)
	}
}
