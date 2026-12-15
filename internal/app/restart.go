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
//   - VMs held stopped by a drain are not started, whatever their policy
//   - policy=none + stale state=running (no live task) → mark as stopped
//   - policy=on-boot or always (no live task) → restart cleanly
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
			if vm.State != domain.VMStateRunning {
				if err := s.store.UpdateState(ctx, vm.ID, domain.VMStateRunning, time.Now().UTC()); err != nil {
					log.Error("reconnect: update state", "id", vm.ID, "err", err)
					continue
				}
				vm.State = domain.VMStateRunning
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
				s.runStop(vm, *vm.DrainDeadline, vm.StopHold, true)
				log.Info("resumed draining vm", "id", vm.ID, "name", vm.Name, "deadline", *vm.DrainDeadline)
			}
			reconnected++
			log.Info("reconnected running vm", "id", vm.ID, "name", vm.Name)
			continue
		}

		if vm.Draining() {
			// The VM exited while no daemon was watching.
			now := time.Now().UTC()
			if err := s.store.RecordExit(ctx, vm.ID, nil, domain.ExitReasonStopped, now); err != nil {
				log.Error("restore: record drained vm", "id", vm.ID, "err", err)
				continue
			}
			vm.State, vm.StoppedAt, vm.DrainDeadline = domain.VMStateStopped, &now, nil
			vm.LastExitCode, vm.ExitReason = nil, domain.ExitReasonStopped
			if err := s.runtime.Stop(ctx, vm.ID); err != nil {
				log.Debug("restore: clean up drained task", "id", vm.ID, "err", err)
			}
			s.syncVM(ctx, vm)
			cleaned++
			log.Info("vm finished draining", "id", vm.ID, "name", vm.Name)
		}

		policy := vm.RestartPolicy
		if vm.StopHold {
			if policy != domain.RestartPolicyNone {
				log.Info("vm held stopped after a drain, not starting it", "id", vm.ID, "name", vm.Name, "policy", policy)
			}
			policy = domain.RestartPolicyNone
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
					s.store.UpdateState(ctx, vm.ID, domain.VMStateStopped, time.Now().UTC()) //nolint:errcheck
					continue
				}
			}
			startOpts := s.buildStartOpts(ctx, vm)
			if err := s.runtime.Start(ctx, vm.ID, startOpts...); err != nil {
				log.Error("restore: start vm", "id", vm.ID, "name", vm.Name, "err", err)
				// Mark as stopped so state is honest.
				s.store.UpdateState(ctx, vm.ID, domain.VMStateStopped, time.Now().UTC()) //nolint:errcheck
				continue
			}
			if err := s.store.UpdateState(ctx, vm.ID, domain.VMStateRunning, time.Now().UTC()); err != nil {
				log.Error("restore: update state", "id", vm.ID, "err", err)
				continue
			}
			vm.State = domain.VMStateRunning
			s.syncVM(ctx, vm)
			restored++
			log.Info("vm restored", "id", vm.ID, "name", vm.Name, "policy", vm.RestartPolicy)

		case domain.RestartPolicyNone:
			if vm.State == domain.VMStateRunning {
				// Daemon crashed — mark as stopped.
				if err := s.store.UpdateState(ctx, vm.ID, domain.VMStateStopped, time.Now().UTC()); err != nil {
					log.Error("restore: mark stopped", "id", vm.ID, "err", err)
					continue
				}
				// Best-effort stop stale task.
				if err := s.runtime.Stop(ctx, vm.ID); err != nil {
					log.Debug("restore: stop stale task", "id", vm.ID, "err", err)
				}
				vm.State = domain.VMStateStopped
				s.syncVM(ctx, vm)
				cleaned++
				log.Info("vm marked stopped", "id", vm.ID, "name", vm.Name)
			}
		}
	}

	if s.netStore != nil {
		if err := s.reconcileNetworking(ctx); err != nil {
			log.Warn("restore: reconcile firewall", "err", err)
		}
	}

	if reconnected > 0 || restored > 0 || cleaned > 0 {
		log.Info("boot recovery complete", "reconnected", reconnected, "restored", restored, "cleaned", cleaned)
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

	// Save the new config hash now that migration is complete.
	if err := s.network.SaveConfigHash(); err != nil {
		log.Error("migrate: save config hash", "err", err)
	}

	log.Info("network migration complete", "migrated", migrated, "failed", failed)
}

// Shutdown either leaves running VMs detached across daemon restarts (when
// DetachOnShutdown is set) or gracefully stops all running VMs, allowing each at
// most the default grace period. Stops already in progress are likewise left for
// the next daemon start to finish, or cut to that grace period.
func (s *VMService) Shutdown(ctx context.Context) {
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
	for _, vm := range vms {
		if vm.State != domain.VMStateRunning || stops[vm.ID] != nil {
			continue
		}
		wg.Add(1)
		go func(vm *domain.VM) {
			defer wg.Done()
			if err := s.runtime.Stop(ctx, vm.ID, domain.WithStopGrace(min(vm.StopGrace(), domain.DefaultStopGrace))); err != nil {
				failed.Add(1)
				log.Warn("shutdown: stop vm", "id", vm.ID, "name", vm.Name, "err", err)
				return
			}
			stopped.Add(1)
			if err := s.store.UpdateState(ctx, vm.ID, domain.VMStateStopped, time.Now().UTC()); err != nil {
				log.Warn("shutdown: update stopped state", "id", vm.ID, "name", vm.Name, "err", err)
			}
		}(vm)
	}
	wg.Wait()
	if sCount, fCount := stopped.Load(), failed.Load(); sCount > 0 || fCount > 0 {
		log.Info("shutdown: finished stopping running vms", "stopped", sCount, "failed", fCount)
	}
}

// backoffState tracks per-VM restart backoff.
type backoffState struct {
	lastFailure time.Time
	delay       time.Duration
}

const (
	backoffInitial    = 1 * time.Second
	backoffMax        = 60 * time.Second
	backoffReset      = 30 * time.Second
	fixedRestartDelay = 5 * time.Second
)

// StartCrashMonitor runs the crash monitoring loop in a goroutine. It
// subscribes to containerd task exit events and restarts VMs with
// restart_policy=always using their configured strategy. Cancel ctx to stop.
func (s *VMService) StartCrashMonitor(ctx context.Context) {
	backoffs := make(map[string]*backoffState)

	go func() {
		err := s.runtime.WatchExits(ctx, func(containerID string, exitCode uint32) {
			vm, err := s.store.Get(ctx, containerID)
			if err != nil {
				log.Debug("crash monitor: vm not found", "container_id", containerID)
				return
			}
			// A stop or delete through the API owns this exit; so does a VM
			// that is no longer running (the exit event arrived late).
			if s.isStopping(vm.ID) || vm.State != domain.VMStateRunning || vm.DrainDeadline != nil {
				log.Debug("crash monitor: ignoring exit of vm stopped through the api", "id", vm.ID, "state", vm.State)
				return
			}
			code := int(exitCode)
			reason := domain.ExitReasonForCode(code)
			now := time.Now().UTC()
			s.sweepVMLog(vm.ID)
			recorded := false
			if err := s.store.RecordExit(ctx, vm.ID, &code, reason, now); err != nil {
				log.Error("crash monitor: record exit", "id", vm.ID, "err", err)
			} else {
				recorded = true
				vm.State = domain.VMStateStopped
				vm.StoppedAt = &now
				vm.LastExitCode, vm.ExitReason = &code, reason
			}
			s.publishEvent(s.vmEvent(VMEventExited, vm, &code, reason, now))
			if vm.RestartPolicy != domain.RestartPolicyAlways || vm.StopHold {
				// Reap the exited containerd task so subsequent start/detach calls
				// don't hit lingering task state.
				if err := s.runtime.Stop(ctx, vm.ID); err != nil {
					log.Debug("crash monitor: cleanup exited task", "id", vm.ID, "err", err)
				}
				s.syncVM(ctx, vm)
				log.Info("vm exited", "id", vm.ID, "name", vm.Name, "exit_code", exitCode, "reason", reason)
				return
			}
			s.syncVM(ctx, vm)

			// Apply restart strategy.
			switch vm.RestartStrategy {
			case domain.RestartStrategyFixed:
				select {
				case <-time.After(fixedRestartDelay):
				case <-ctx.Done():
					return
				}

			case domain.RestartStrategyBackoff:
				bs, ok := backoffs[vm.ID]
				if !ok {
					bs = &backoffState{delay: backoffInitial}
					backoffs[vm.ID] = bs
				}
				if time.Since(bs.lastFailure) > backoffReset {
					bs.delay = backoffInitial // stable long enough, reset
				}
				bs.lastFailure = time.Now()

				select {
				case <-time.After(bs.delay):
				case <-ctx.Done():
					return
				}

				// Double delay for next time, capped.
				bs.delay *= 2
				if bs.delay > backoffMax {
					bs.delay = backoffMax
				}

			case domain.RestartStrategyImmediate:
				// No delay.
			}

			unlock, err := s.lockVM(ctx, vm.ID)
			if err != nil {
				return
			}
			defer unlock()
			// The VM may have been started, stopped, held or deleted meanwhile.
			if cur, err := s.store.Get(ctx, vm.ID); err != nil || cur.StopHold || (recorded && cur.State != domain.VMStateStopped) || s.isStopping(vm.ID) {
				return
			}
			if err := s.runtime.Stop(ctx, vm.ID); err != nil {
				log.Debug("crash monitor: cleanup exited task before restart", "id", vm.ID, "err", err)
			}
			if err := s.refreshNetworkForStart(ctx, vm); err != nil {
				log.Error("crash monitor: refresh network failed", "id", vm.ID, "name", vm.Name, "err", err)
				s.store.UpdateState(ctx, vm.ID, domain.VMStateStopped, time.Now().UTC()) //nolint:errcheck
				return
			}

			restartOpts := s.buildStartOpts(ctx, vm)
			if err := s.runtime.Start(ctx, vm.ID, restartOpts...); err != nil {
				log.Error("crash monitor: restart failed", "id", vm.ID, "name", vm.Name, "err", err)
				return
			}
			if err := s.store.UpdateState(ctx, vm.ID, domain.VMStateRunning, time.Now().UTC()); err != nil {
				log.Error("crash monitor: update state", "id", vm.ID, "err", err)
				return
			}
			vm.State = domain.VMStateRunning
			s.touchActivity(vm.ID)
			s.syncVM(ctx, vm)
			log.Info("vm restarted", "id", vm.ID, "name", vm.Name, "exit_code", exitCode, "strategy", vm.RestartStrategy)
		})
		if err != nil && ctx.Err() == nil {
			log.Error("crash monitor stopped", "err", err)
		}
	}()
}
