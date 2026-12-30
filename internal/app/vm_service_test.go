// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

// --- mock VMStore ---

type mockStore struct {
	mu  sync.RWMutex
	vms map[string]*domain.VM
	// shareUpdates counts UpdateShares calls.
	shareUpdates int
}

func newMockStore() *mockStore {
	return &mockStore{vms: make(map[string]*domain.VM)}
}

func cloneMockVM(vm *domain.VM) *domain.VM {
	if vm == nil {
		return nil
	}
	cp := *vm
	if vm.Tags != nil {
		cp.Tags = append([]string(nil), vm.Tags...)
	}
	if vm.Env != nil {
		cp.Env = make(map[string]string, len(vm.Env))
		for k, v := range vm.Env {
			cp.Env[k] = v
		}
	}
	return &cp
}

func (m *mockStore) Create(_ context.Context, vm *domain.VM) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.vms[vm.ID]; ok {
		return domain.ErrAlreadyExists
	}
	m.vms[vm.ID] = cloneMockVM(vm)
	return nil
}

func (m *mockStore) Get(_ context.Context, id string) (*domain.VM, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	vm, ok := m.vms[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return cloneMockVM(vm), nil
}

func (m *mockStore) GetByName(_ context.Context, name string) (*domain.VM, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, vm := range m.vms {
		if vm.Name == name {
			return cloneMockVM(vm), nil
		}
	}
	return nil, domain.ErrNotFound
}

func (m *mockStore) Resolve(_ context.Context, ref string) (*domain.VM, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	// Try by ID first
	if vm, ok := m.vms[ref]; ok {
		return cloneMockVM(vm), nil
	}
	// Fall back to name
	for _, vm := range m.vms {
		if vm.Name == ref {
			return cloneMockVM(vm), nil
		}
	}
	return nil, domain.ErrNotFound
}

func (m *mockStore) List(_ context.Context, filter domain.VMFilter) ([]*domain.VM, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var result []*domain.VM
	for _, vm := range m.vms {
		if len(filter.Tags) > 0 && !matchTags(vm.Tags, filter.Tags, filter.TagMatch) {
			continue
		}
		result = append(result, cloneMockVM(vm))
	}
	return result, nil
}

func matchTags(vmTags, filterTags []string, mode string) bool {
	if mode == "any" {
		for _, ft := range filterTags {
			for _, vt := range vmTags {
				if vt == ft {
					return true
				}
			}
		}
		return false
	}
	// Default: AND — all filter tags must be present
	for _, ft := range filterTags {
		found := false
		for _, vt := range vmTags {
			if vt == ft {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (m *mockStore) SetTags(_ context.Context, vmID string, tags []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[vmID]
	if !ok {
		return domain.ErrNotFound
	}
	vm.Tags = append([]string(nil), tags...)
	return nil
}

func (m *mockStore) UpdateState(_ context.Context, id string, state domain.VMState, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return domain.ErrNotFound
	}
	vm.State, vm.Paused = state, false
	switch state {
	case domain.VMStateRunning:
		vm.StartedAt = &now
	case domain.VMStateStopped:
		vm.StoppedAt = &now
	}
	return nil
}

func (m *mockStore) RecordExit(_ context.Context, id string, exitCode *int, reason, detail string, stoppedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return domain.ErrNotFound
	}
	vm.State, vm.Paused = domain.VMStateStopped, false
	vm.StoppedAt = &stoppedAt
	vm.DrainDeadline = nil
	vm.ExitReason, vm.ExitDetail = reason, detail
	vm.LastExitCode = nil
	if exitCode != nil {
		c := *exitCode
		vm.LastExitCode = &c
	}
	return nil
}

func (m *mockStore) update(id string, f func(*domain.VM)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return domain.ErrNotFound
	}
	f(vm)
	return nil
}

func (m *mockStore) UpdateRestartMaxTries(_ context.Context, id string, n int) error {
	return m.update(id, func(vm *domain.VM) { vm.RestartMaxTries, vm.RestartTries, vm.RestartGaveUp = n, 0, false })
}

func (m *mockStore) SetRestartTries(_ context.Context, id string, tries int, gaveUp bool) error {
	return m.update(id, func(vm *domain.VM) { vm.RestartTries, vm.RestartGaveUp = tries, gaveUp })
}

func (m *mockStore) UpdateHealthCheck(_ context.Context, id string, c *domain.HealthCheck) error {
	return m.update(id, func(vm *domain.VM) { vm.HealthCheck = c })
}

func (m *mockStore) SetHealthStatus(_ context.Context, id string, st domain.HealthStatus) error {
	return m.update(id, func(vm *domain.VM) { vm.Health = st })
}

func (m *mockStore) UpdateRunsAs(_ context.Context, id, runsAs string) error {
	return m.update(id, func(vm *domain.VM) { vm.RunsAs = runsAs })
}

func (m *mockStore) SetSecretsExpected(_ context.Context, id string, expected bool) error {
	return m.update(id, func(vm *domain.VM) { vm.SecretsExpected = expected })
}

func (m *mockStore) SetOwnerIf(_ context.Context, id, expected, owner string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return false, domain.ErrNotFound
	}
	if vm.Owner != expected || vm.State == domain.VMStateRunning {
		return false, nil
	}
	vm.Owner = owner
	return true, nil
}

func (m *mockStore) UpdateStopGrace(_ context.Context, id string, graceSec int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return domain.ErrNotFound
	}
	vm.StopGraceSec = graceSec
	return nil
}

func (m *mockStore) SetDrain(_ context.Context, id string, deadline *time.Time, hold bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return domain.ErrNotFound
	}
	vm.DrainDeadline, vm.StopHold = deadline, hold
	return nil
}

func (m *mockStore) SetHold(_ context.Context, id string, h domain.VMHold) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return domain.ErrNotFound
	}
	vm.Held, vm.HoldGeneration, vm.HoldID, vm.HoldReason, vm.HeldBy = h.Held, h.Generation, h.ID, h.Reason, h.By
	return nil
}

func (m *mockStore) SetPaused(_ context.Context, id string, paused bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return domain.ErrNotFound
	}
	vm.Paused = paused
	return nil
}

func (m *mockStore) ClearExit(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return domain.ErrNotFound
	}
	vm.LastExitCode = nil
	vm.ExitReason, vm.ExitDetail = "", ""
	return nil
}

func (m *mockStore) UpdateRootSize(_ context.Context, id string, rootSize int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return domain.ErrNotFound
	}
	vm.RootSize = rootSize
	return nil
}

func (m *mockStore) UpdateRestartPolicy(_ context.Context, id string, policy domain.RestartPolicy, strategy domain.RestartStrategy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return domain.ErrNotFound
	}
	vm.RestartPolicy = policy
	vm.RestartStrategy = strategy
	return nil
}

func (m *mockStore) UpdateShell(_ context.Context, id, shell string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return domain.ErrNotFound
	}
	vm.Shell = shell
	return nil
}

func (m *mockStore) UpdateNetwork(_ context.Context, id, ip, gateway, netnsPath string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return domain.ErrNotFound
	}
	vm.IP = ip
	vm.Gateway = gateway
	vm.NetNSPath = netnsPath
	return nil
}

func (m *mockStore) UpdateImage(_ context.Context, id, image, templateID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return domain.ErrNotFound
	}
	vm.Image = image
	vm.TemplateID = templateID
	return nil
}

func (m *mockStore) UpdateImageAndRoot(ctx context.Context, id, image, templateID string, allowRoot bool, allowRootReason string) error {
	if err := m.UpdateImage(ctx, id, image, templateID); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vms[id].AllowRoot, m.vms[id].AllowRootReason = allowRoot, allowRootReason
	return nil
}

func (m *mockStore) UpdateResources(_ context.Context, id string, cores, memoryMiB int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return domain.ErrNotFound
	}
	vm.Cores, vm.MemoryMiB = cores, memoryMiB
	return nil
}

func (m *mockStore) UpdateShares(_ context.Context, id string, shares []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return domain.ErrNotFound
	}
	m.shareUpdates++
	vm.Shares = slices.Clone(shares)
	return nil
}

func (m *mockStore) UpdateEnv(_ context.Context, id string, env map[string]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return domain.ErrNotFound
	}
	cp := make(map[string]string, len(env))
	for k, v := range env {
		cp[k] = v
	}
	vm.Env = cp
	return nil
}

func (m *mockStore) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.vms, id)
	return nil
}

// --- mock Runtime ---

type mockRuntime struct {
	// execStream, if set, answers ExecStreamWithOptions.
	execStream         func(ctx context.Context, opts domain.ExecStreamOptions, stdout, stderr io.Writer) (domain.ExecStreamResult, error)
	quotaCalls         []string
	quotaErr           error
	lastStartRootSize  int64
	onSnapshotRootfs   func()
	snapshotCalls      []string          // snapshot names passed to SnapshotRootfs
	rootfsSnaps        map[string]string // committed rootfs snapshot -> parent ("" = image)
	deleteSnapCalls    []string          // names passed to DeleteRootfsSnapshot
	deleteSnapErr      error             // optional error from DeleteRootfsSnapshot
	cleanupCalls       []string          // container IDs passed to CleanupRootfsSnapshots
	onRestoreRootfs    func()
	checkCloneErr      error           // optional error from CheckCloneRootfs
	containers         map[string]bool // id -> running
	execResult         *domain.ExecResult
	execErr            error
	detectDistro       string
	distros            map[string]string // by image, before detectDistro
	lastMounts         []domain.Mount
	lastStartMounts    []domain.Mount
	lastStartRemoved   []string // RemoveMounts of the last Start
	lastStartEnv       []string
	lastCreateEnv      []string
	lastStartLimits    []int64 // CPU quota, CPU period, memory bytes; nil = kept
	lastStartRefresh   *domain.DeviceRefresh
	lastStartDevs      []domain.DeviceInfo
	lastStartNetNS     string
	lastStartLogPath   string
	lastStartLogReport func(string)
	lastHostname       string
	initScript         string // last InitScriptPath passed to Create
	lastNested         bool   // NestedContainers passed to the last Create or Start
	lastMemoryBytes    int64
	lastCPUQuota       int64
	lastCPUPeriod      uint64
	mu                 sync.Mutex
	execCalled         bool
	lastExecCmd        []string
	allExecCmds        [][]string
	execSignal         chan struct{}                       // closed on each exec call
	stopCalls          []string                            // IDs passed to Stop
	opOrder            []string                            // ordered lifecycle ops ("stop", "recreate", "start")
	createErr          error                               // optional error from Create
	createImageErrs    map[string]error                    // optional error from Create per image
	checkCreateFn      func(image string) error            // optional hook of CheckCreate, invoked without lock held
	checkRootSizeErr   error                               // optional error from CheckCreate with a root size
	images             map[string]string                   // image of each container
	stopErrs           map[string]error                    // optional per-ID error from Stop
	stopFn             func(context.Context, string) error // optional hook invoked without lock held
	startErr           error                               // optional error from Start
	createCfgs         []domain.CreateConfig               // config of every Create and Recreate
	checkCfgs          []domain.CreateConfig               // config of every CheckCreate
	rootImages         map[string]bool                     // images whose USER is root
}

// rootRefused is the containerd runtime's root check, for images in
// m.rootImages.
func (m *mockRuntime) rootRefused(image string, cfg *domain.CreateConfig) error {
	if cfg.RootPolicy == nil || cfg.RootPolicy.Allow || !cfg.RootPolicy.Enforce {
		return nil
	}
	root := m.rootImages[image]
	if cfg.User != "" {
		root = strings.HasPrefix(cfg.User, "0:")
	}
	if root {
		return fmt.Errorf("image %s runs as root: %w", image, domain.ErrForbidden)
	}
	return nil
}

func newMockRuntime() *mockRuntime {
	return &mockRuntime{
		containers: make(map[string]bool),
		images:     make(map[string]string),
		execResult: &domain.ExecResult{ExitCode: 0, Stdout: "ok\n"},
		stopErrs:   make(map[string]error),
	}
}

func (m *mockRuntime) Create(_ context.Context, id, image, runtime string, opts ...domain.CreateOpt) error {
	cfg := &domain.CreateConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.opOrder = append(m.opOrder, "create")
	m.createCfgs = append(m.createCfgs, *cfg)
	if m.createErr != nil {
		return m.createErr
	}
	if err := m.rootRefused(image, cfg); err != nil {
		return err
	}
	if err := m.createImageErrs[image]; err != nil {
		return err
	}
	m.images[id] = image
	m.lastMounts = cfg.Mounts
	m.lastCreateEnv = cfg.Env
	m.lastHostname = cfg.Hostname
	m.initScript = cfg.InitScriptPath
	m.lastNested = cfg.NestedContainers
	m.lastMemoryBytes = cfg.MemoryBytes
	m.lastCPUQuota = cfg.CPUQuota
	m.lastCPUPeriod = cfg.CPUPeriod
	m.containers[id] = false
	return nil
}

func (m *mockRuntime) CheckCreate(_ context.Context, _, image, _ string, opts ...domain.CreateOpt) error {
	cfg := &domain.CreateConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	m.mu.Lock()
	m.checkCfgs = append(m.checkCfgs, *cfg)
	err := m.rootRefused(image, cfg)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if cfg.RootSize > 0 && m.checkRootSizeErr != nil {
		return m.checkRootSizeErr
	}
	if m.checkCreateFn != nil {
		return m.checkCreateFn(image)
	}
	return nil
}

func (m *mockRuntime) Recreate(ctx context.Context, id, image, runtime string, opts ...domain.CreateOpt) error {
	err := m.Create(ctx, id, image, runtime, opts...)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.opOrder[len(m.opOrder)-1] = "recreate"
	return err
}

func (m *mockRuntime) Start(_ context.Context, id string, opts ...domain.CreateOpt) error {
	cfg := &domain.CreateConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.opOrder = append(m.opOrder, "start")
	if m.startErr != nil {
		return m.startErr
	}
	m.lastStartRootSize = cfg.RootSize
	m.lastStartLimits = nil
	if cfg.ReplaceLimits {
		m.lastStartLimits = []int64{cfg.CPUQuota, int64(cfg.CPUPeriod), cfg.MemoryBytes}
	}
	m.lastNested = cfg.NestedContainers
	m.lastStartMounts = cfg.Mounts
	m.lastStartRemoved = cfg.RemoveMounts
	m.lastStartEnv = cfg.Env
	m.lastStartDevs = cfg.Devices
	m.lastStartRefresh = cfg.RefreshDevices
	m.lastStartNetNS = cfg.NetNSPath
	m.lastStartLogPath = cfg.LogPath
	m.lastStartLogReport = cfg.OnLogCapture
	m.containers[id] = true
	return nil
}

func (m *mockRuntime) Stop(ctx context.Context, id string, _ ...domain.StopOpt) error {
	m.mu.Lock()
	m.stopCalls = append(m.stopCalls, id)
	m.opOrder = append(m.opOrder, "stop")
	stopFn := m.stopFn
	err := m.stopErrs[id]
	m.mu.Unlock()

	if stopFn != nil {
		if fnErr := stopFn(ctx, id); fnErr != nil {
			return fnErr
		}
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.containers[id] = false
	m.mu.Unlock()
	return nil
}

func (m *mockRuntime) Delete(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	m.opOrder = append(m.opOrder, "delete")
	delete(m.images, id)
	delete(m.containers, id)
	delete(m.rootfsSnaps, id+"-snap") // the container's writable layer
	return nil
}

func (m *mockRuntime) Exec(_ context.Context, id string, cmd []string) (*domain.ExecResult, error) {
	m.mu.Lock()
	m.execCalled = true
	m.lastExecCmd = cmd
	m.allExecCmds = append(m.allExecCmds, cmd)
	sig := m.execSignal
	m.mu.Unlock()
	if sig != nil {
		sig <- struct{}{} // buffered channel, won't block
	}
	if m.execErr != nil {
		return nil, m.execErr
	}
	return m.execResult, nil
}

// waitForExecs blocks until n exec calls have been received, or returns false on timeout.
func (m *mockRuntime) waitForExecs(n int, timeout time.Duration) bool {
	deadline := time.After(timeout)
	for range n {
		select {
		case <-m.execSignal:
		case <-deadline:
			return false
		}
	}
	return true
}

// hasExecCmd returns true if any recorded exec call starts with the given binary.
func (m *mockRuntime) hasExecCmd(bin string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, cmd := range m.allExecCmds {
		if len(cmd) > 0 && cmd[0] == bin {
			return true
		}
	}
	return false
}

func (m *mockRuntime) hasMount(containerPath string) bool {
	for _, mount := range m.lastMounts {
		if mount.ContainerPath == containerPath {
			return true
		}
	}
	return false
}

func (m *mockRuntime) ExecStream(_ context.Context, id string, cmd []string, stdout, stderr io.Writer) (int, error) {
	stdout.Write([]byte("ok\n")) //nolint:errcheck
	return 0, nil
}

func (m *mockRuntime) ExecStreamWithOptions(ctx context.Context, id string, opts domain.ExecStreamOptions, stdout, stderr io.Writer) (domain.ExecStreamResult, error) {
	if m.execStream != nil {
		return m.execStream(ctx, opts, stdout, stderr)
	}
	code, err := m.ExecStream(ctx, id, opts.Cmd, stdout, stderr)
	return domain.ExecStreamResult{ExitCode: code}, err
}

func (m *mockRuntime) ExecConsole(_ context.Context, id string, cmd []string, cols, rows uint16) (*domain.ConsoleSession, error) {
	return nil, fmt.Errorf("not implemented in mock")
}

func (m *mockRuntime) SetSnapshotQuota(ctx context.Context, name string, size int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.quotaCalls = append(m.quotaCalls, fmt.Sprintf("%s=%d", name, size))
	if err := ctx.Err(); err != nil {
		return err
	}
	return m.quotaErr
}

func (m *mockRuntime) DetectDistro(_ context.Context, image string) (string, error) {
	if distro := m.distros[image]; distro != "" {
		return distro, nil
	}
	if m.detectDistro != "" {
		return m.detectDistro, nil
	}
	return "alpine", nil
}

func (m *mockRuntime) ExportImage(_ context.Context, _ string, w io.Writer) error {
	_, err := w.Write([]byte("mock-image-data"))
	return err
}

func (m *mockRuntime) ImportImage(_ context.Context, r io.Reader) (string, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	if len(data) == 0 {
		return "", fmt.Errorf("empty image data")
	}
	return "imported:latest", nil
}

func (m *mockRuntime) WatchExits(_ context.Context, _ func(domain.ExitEvent)) error {
	return nil
}

func (m *mockRuntime) SnapshotRootfs(_ context.Context, id, name string) error {
	m.mu.Lock()
	m.snapshotCalls = append(m.snapshotCalls, name)
	if m.rootfsSnaps != nil {
		// Commit the active layer as name, then prepare a new one on top.
		active := id + "-snap"
		m.rootfsSnaps[name] = m.rootfsSnaps[active]
		m.rootfsSnaps[active] = name
	}
	m.mu.Unlock()
	if m.onSnapshotRootfs != nil {
		m.onSnapshotRootfs()
	}
	return nil
}

func (m *mockRuntime) CheckCloneRootfs(context.Context, string) error { return m.checkCloneErr }

func (m *mockRuntime) RestoreRootfs(_ context.Context, _, _ string) error {
	if m.onRestoreRootfs != nil {
		m.onRestoreRootfs()
	}
	return nil
}

// DeleteRootfsSnapshot models containerd: a missing snapshot is fine, and a
// snapshot with children is in use.
func (m *mockRuntime) DeleteRootfsSnapshot(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleteSnapCalls = append(m.deleteSnapCalls, name)
	if m.deleteSnapErr != nil {
		return m.deleteSnapErr
	}
	return m.removeRootfsSnapLocked(name)
}

func (m *mockRuntime) removeRootfsSnapLocked(name string) error {
	if _, ok := m.rootfsSnaps[name]; !ok {
		return nil
	}
	for _, parent := range m.rootfsSnaps {
		if parent == name {
			return fmt.Errorf("snapshot %s has children: %w", name, domain.ErrSnapshotInUse)
		}
	}
	delete(m.rootfsSnaps, name)
	return nil
}

// CleanupRootfsSnapshots removes the container's "<id>@*" snapshots leaf-first.
func (m *mockRuntime) CleanupRootfsSnapshots(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupCalls = append(m.cleanupCalls, id)
	for progress := true; progress; {
		progress = false
		for name := range m.rootfsSnaps {
			if strings.HasPrefix(name, id+"@") && m.removeRootfsSnapLocked(name) == nil {
				if _, still := m.rootfsSnaps[name]; !still {
					progress = true
				}
			}
		}
	}
	return nil
}

func (m *mockRuntime) TaskRunning(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.containers[id], nil
}

// --- mock DriveStore ---

type mockDriveStore struct {
	drives map[string]*domain.Drive
}

func newMockDriveStore() *mockDriveStore {
	return &mockDriveStore{drives: make(map[string]*domain.Drive)}
}

func (m *mockDriveStore) CreateDrive(_ context.Context, d *domain.Drive) error {
	if _, ok := m.drives[d.ID]; ok {
		return domain.ErrAlreadyExists
	}
	for _, existing := range m.drives {
		if existing.Name == d.Name {
			return domain.ErrAlreadyExists
		}
	}
	m.drives[d.ID] = d
	return nil
}

func (m *mockDriveStore) GetDrive(_ context.Context, id string) (*domain.Drive, error) {
	d, ok := m.drives[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return d, nil
}

func (m *mockDriveStore) GetDriveByName(_ context.Context, name string) (*domain.Drive, error) {
	for _, d := range m.drives {
		if d.Name == name {
			return d, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (m *mockDriveStore) ResolveDrive(_ context.Context, ref string) (*domain.Drive, error) {
	if d, ok := m.drives[ref]; ok {
		return d, nil
	}
	for _, d := range m.drives {
		if d.Name == ref {
			return d, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (m *mockDriveStore) ListDrives(_ context.Context) ([]*domain.Drive, error) {
	var result []*domain.Drive
	for _, d := range m.drives {
		result = append(result, d)
	}
	return result, nil
}

func (m *mockDriveStore) AttachDrive(_ context.Context, driveID, vmID string, readOnly bool) error {
	d, ok := m.drives[driveID]
	if !ok {
		return domain.ErrNotFound
	}
	for _, a := range d.Attachments {
		if a.VMID == vmID || (!a.ReadOnly && !readOnly) {
			return errors.New("attachment conflict")
		}
	}
	d.Attachments = append(append([]domain.DriveAttachment(nil), d.Attachments...),
		domain.DriveAttachment{VMID: vmID, ReadOnly: readOnly})
	return nil
}

func (m *mockDriveStore) DetachDrive(_ context.Context, driveID, vmID string) error {
	d, ok := m.drives[driveID]
	if !ok {
		return domain.ErrNotFound
	}
	d.Attachments = withoutAttachment(d.Attachments, vmID)
	return nil
}

func (m *mockDriveStore) DetachAllDrives(_ context.Context, vmID string) error {
	for _, d := range m.drives {
		d.Attachments = withoutAttachment(d.Attachments, vmID)
	}
	return nil
}

func withoutAttachment(atts []domain.DriveAttachment, vmID string) []domain.DriveAttachment {
	var out []domain.DriveAttachment
	for _, a := range atts {
		if a.VMID != vmID {
			out = append(out, a)
		}
	}
	return out
}

func (m *mockDriveStore) GetDrivesByVM(_ context.Context, vmID string) ([]*domain.Drive, error) {
	var result []*domain.Drive
	for _, d := range m.drives {
		if _, ok := d.Attachment(vmID); ok {
			result = append(result, d)
		}
	}
	return result, nil
}

func (m *mockDriveStore) DeleteDrive(_ context.Context, id string) error {
	delete(m.drives, id)
	return nil
}

func (m *mockDriveStore) UpdateDriveTier(_ context.Context, id string, tier domain.DriveTier, at time.Time) error {
	d, ok := m.drives[id]
	if !ok {
		return domain.ErrNotFound
	}
	d.Tier, d.TierUpdatedAt = tier, &at
	return nil
}

func (m *mockDriveStore) UpdateDriveSize(_ context.Context, id string, size uint64) error {
	d, ok := m.drives[id]
	if !ok {
		return domain.ErrNotFound
	}
	d.SizeBytes = size
	return nil
}

func (m *mockDriveStore) UpdateDrivePinHot(_ context.Context, id string, pin bool) error {
	d, ok := m.drives[id]
	if !ok {
		return domain.ErrNotFound
	}
	d.PinHot = pin
	return nil
}

func (m *mockDriveStore) UpdateDriveCredentialCustody(_ context.Context, id string, protected bool, vmID string) error {
	d, ok := m.drives[id]
	if !ok {
		return domain.ErrNotFound
	}
	d.CredentialProtected, d.CredentialVMID = protected, vmID
	return nil
}

func (m *mockDriveStore) UpdateDriveOwner(_ context.Context, id, owner string, tags []string) error {
	d, ok := m.drives[id]
	if !ok {
		return domain.ErrNotFound
	}
	d.Owner, d.Tags = owner, append([]string(nil), tags...)
	return nil
}

// --- mock DeviceStore ---

type mockDeviceStore struct {
	devices map[string]*domain.Device
	// vms, when set, receives SetVMDeviceClasses.
	vms *mockStore
}

func newMockDeviceStore() *mockDeviceStore {
	return &mockDeviceStore{devices: make(map[string]*domain.Device)}
}

func (m *mockDeviceStore) CreateDevice(_ context.Context, d *domain.Device) error {
	if _, ok := m.devices[d.ID]; ok {
		return domain.ErrAlreadyExists
	}
	m.devices[d.ID] = d
	if d.VMID != "" && len(d.VMIDs) == 0 {
		d.VMIDs = []string{d.VMID}
	}
	return nil
}

func (m *mockDeviceStore) GetDevice(_ context.Context, id string) (*domain.Device, error) {
	d, ok := m.devices[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return d, nil
}

func (m *mockDeviceStore) GetDeviceByName(_ context.Context, name string) (*domain.Device, error) {
	for _, d := range m.devices {
		if d.Name == name {
			return d, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (m *mockDeviceStore) ResolveDevice(_ context.Context, ref string) (*domain.Device, error) {
	if d, ok := m.devices[ref]; ok {
		return d, nil
	}
	for _, d := range m.devices {
		if d.Name == ref {
			return d, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (m *mockDeviceStore) ListDevices(_ context.Context) ([]*domain.Device, error) {
	var result []*domain.Device
	for _, d := range m.devices {
		result = append(result, d)
	}
	return result, nil
}

func (m *mockDeviceStore) AttachDevice(_ context.Context, deviceID, vmID string) error {
	d, ok := m.devices[deviceID]
	if !ok {
		return domain.ErrNotFound
	}
	key := func(x *domain.Device) string {
		if x.PhysicalKey != "" {
			return x.PhysicalKey
		}
		return x.HostPath
	}
	for _, o := range m.devices {
		if key(o) != key(d) || (o.Shared && d.Shared) {
			continue
		}
		for _, v := range o.VMIDs {
			if v != vmID {
				return fmt.Errorf("physical device %s held by VM %s: %w", key(d), v, domain.ErrDeviceAttached)
			}
		}
	}
	if !slices.Contains(d.VMIDs, vmID) {
		d.VMIDs = append(d.VMIDs, vmID)
	}
	d.VMID = d.VMIDs[0]
	return nil
}

func (m *mockDeviceStore) detach(d *domain.Device, vmID string) {
	d.VMIDs = slices.DeleteFunc(d.VMIDs, func(v string) bool { return vmID == "" || v == vmID })
	d.VMID = ""
	if len(d.VMIDs) > 0 {
		d.VMID = d.VMIDs[0]
	}
}

func (m *mockDeviceStore) DetachDevice(_ context.Context, deviceID string) error {
	d, ok := m.devices[deviceID]
	if !ok {
		return domain.ErrNotFound
	}
	m.detach(d, "")
	return nil
}

func (m *mockDeviceStore) DetachDeviceFromVM(_ context.Context, deviceID, vmID string) error {
	d, ok := m.devices[deviceID]
	if !ok {
		return domain.ErrNotFound
	}
	m.detach(d, vmID)
	return nil
}

func (m *mockDeviceStore) DetachAllDevices(_ context.Context, vmID string) error {
	for _, d := range m.devices {
		m.detach(d, vmID)
	}
	return nil
}

func (m *mockDeviceStore) GetDevicesByVM(_ context.Context, vmID string) ([]*domain.Device, error) {
	var result []*domain.Device
	for _, d := range m.devices {
		if slices.Contains(d.VMIDs, vmID) || (len(d.VMIDs) == 0 && d.VMID == vmID && vmID != "") {
			result = append(result, d)
		}
	}
	return result, nil
}

func (m *mockDeviceStore) SetVMDeviceClasses(_ context.Context, vmID string, classes []domain.DeviceClass) error {
	if m.vms != nil {
		m.vms.mu.Lock()
		if vm, ok := m.vms.vms[vmID]; ok {
			vm.DeviceClasses = slices.Clone(classes)
		}
		m.vms.mu.Unlock()
	}
	return nil
}

func (m *mockDeviceStore) DeleteDevice(_ context.Context, id string) error {
	delete(m.devices, id)
	return nil
}

// --- mock DNSManager ---

type mockDNS struct {
	records         map[string]string // name → IP
	resolvConfs     map[string]string // vmID → path
	resolvGateways  map[string]string // vmID → gatewayIP
	ensuredGateways []string
	removedGateways []string
}

func newMockDNS() *mockDNS {
	return &mockDNS{
		records:        make(map[string]string),
		resolvConfs:    make(map[string]string),
		resolvGateways: make(map[string]string),
	}
}

func (m *mockDNS) Start(context.Context) error { return nil }
func (m *mockDNS) Stop() error                 { return nil }
func (m *mockDNS) EnsureGateway(_ context.Context, gatewayIP string) error {
	m.ensuredGateways = append(m.ensuredGateways, gatewayIP)
	return nil
}

func (m *mockDNS) RemoveGateway(_ context.Context, gatewayIP string) error {
	m.removedGateways = append(m.removedGateways, gatewayIP)
	return nil
}

func (m *mockDNS) AddRecord(_ context.Context, name, ip string) error {
	m.records[name] = ip
	return nil
}

func (m *mockDNS) RemoveRecord(_ context.Context, name string) error {
	delete(m.records, name)
	return nil
}

func (m *mockDNS) GenerateResolvConf(vmID string, gatewayIP string, _ *domain.DNSConfig) (string, error) {
	path := "/mock/dns/" + vmID + ".resolv.conf"
	m.resolvConfs[vmID] = path
	m.resolvGateways[vmID] = gatewayIP
	return path, nil
}

func (m *mockDNS) CleanupResolvConf(vmID string) error {
	delete(m.resolvConfs, vmID)
	return nil
}

// --- mock Storage ---

type mockStorage struct {
	volumes     map[string]bool
	deleteErr   error             // returned by DeleteVolume, if set
	receivedMax map[string]uint64 // ReceiveVolume's maxBytes per volume
}

func newMockStorage() *mockStorage {
	return &mockStorage{volumes: make(map[string]bool), receivedMax: make(map[string]uint64)}
}

func (m *mockStorage) CreateVolume(_ context.Context, name string, _ uint64) (string, error) {
	m.volumes[name] = true
	return "/mock/drives/" + name, nil
}

func (m *mockStorage) DeleteVolume(_ context.Context, name string) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	delete(m.volumes, name)
	return nil
}

func (m *mockStorage) SetVolumeQuota(context.Context, string, uint64) error {
	return nil
}

func (m *mockStorage) VolumePath(name string) string {
	return "/mock/drives/" + name
}

func (m *mockStorage) SendVolume(_ context.Context, name string, w io.Writer) error {
	_, err := w.Write([]byte("btrfs-stream-" + name))
	return err
}

func (m *mockStorage) ReceiveVolume(_ context.Context, name string, r io.Reader, maxBytes uint64) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return fmt.Errorf("empty btrfs stream")
	}
	m.volumes[name] = true
	m.receivedMax[name] = maxBytes
	return nil
}

func (m *mockStorage) SnapshotVolume(_ context.Context, _, _ string) error {
	return nil
}

func (m *mockStorage) RestoreVolume(_ context.Context, _, _ string) error {
	return nil
}

func (m *mockStorage) SnapshotDrive(context.Context, string, string, string) error { return nil }
func (m *mockStorage) DeleteDriveSnapshot(context.Context, string, string) error   { return nil }
func (m *mockStorage) CloneFromDriveSnapshot(_ context.Context, _, _, vol string) error {
	m.volumes[vol] = true
	return nil
}
func (m *mockStorage) RollbackFromDriveSnapshot(context.Context, string, string, string) error {
	return nil
}
func (m *mockStorage) CloneVolume(_ context.Context, _, _ string) error {
	return nil
}

func (m *mockStorage) DeleteVolumeSnapshot(_ context.Context, _ string) error {
	return nil
}

func (m *mockStorage) SendVolumeSnapshot(_ context.Context, _ string, w io.Writer) error {
	_, err := w.Write([]byte("btrfs-snapshot-stream"))
	return err
}

// --- helper ---

func newSvcWithDrives() (*app.VMService, *mockStore, *mockRuntime, *mockDriveStore, *mockStorage) {
	store := newMockStore()
	rt := newMockRuntime()
	ds := newMockDriveStore()
	st := newMockStorage()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{}, app.WithStorage(ds, st))
	return svc, store, rt, ds, st
}

func newSvcWithDevices() (*app.VMService, *mockStore, *mockRuntime, *mockDeviceStore) {
	store := newMockStore()
	rt := newMockRuntime()
	devStore := newMockDeviceStore()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{}, app.WithDeviceStore(devStore))
	return svc, store, rt, devStore
}

// --- mock TemplateStore ---

type mockTemplateStore struct {
	templates map[string]*domain.Template
}

func newMockTemplateStore() *mockTemplateStore {
	return &mockTemplateStore{templates: make(map[string]*domain.Template)}
}

func (m *mockTemplateStore) CreateTemplate(_ context.Context, t *domain.Template) error {
	m.templates[t.ID] = t
	return nil
}

func (m *mockTemplateStore) GetTemplate(_ context.Context, id string) (*domain.Template, error) {
	t, ok := m.templates[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return t, nil
}

func (m *mockTemplateStore) GetTemplateByName(_ context.Context, name string) (*domain.Template, error) {
	for _, t := range m.templates {
		if t.Name == name {
			return t, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (m *mockTemplateStore) GetTemplateByDistro(_ context.Context, distro string) (*domain.Template, error) {
	for _, t := range m.templates {
		if t.Distro == distro {
			return t, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (m *mockTemplateStore) ResolveTemplate(_ context.Context, ref string) (*domain.Template, error) {
	if t, ok := m.templates[ref]; ok {
		return t, nil
	}
	for _, t := range m.templates {
		if t.Name == ref {
			return t, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (m *mockTemplateStore) ListTemplates(_ context.Context) ([]*domain.Template, error) {
	var result []*domain.Template
	for _, t := range m.templates {
		result = append(result, t)
	}
	return result, nil
}

func (m *mockTemplateStore) UpdateTemplate(_ context.Context, id, name, distro, script string) error {
	t, ok := m.templates[id]
	if !ok {
		return domain.ErrNotFound
	}
	t.Name = name
	t.Distro = distro
	t.Script = script
	return nil
}

func (m *mockTemplateStore) DeleteTemplate(_ context.Context, id string) error {
	delete(m.templates, id)
	return nil
}

func (m *mockTemplateStore) CountTemplateRefs(_ context.Context, _ string) (int, error) {
	return 0, nil
}

// --- tests ---

func TestCreateVM(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

	vm, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name:    "test-agent",
		Tags:    []string{"agent"},
		Image:   "alpine:latest",
		Runtime: "io.containerd.runc.v2",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	if vm.Name != "test-agent" {
		t.Errorf("name = %q, want %q", vm.Name, "test-agent")
	}
	if vm.State != domain.VMStateCreated {
		t.Errorf("state = %q, want created", vm.State)
	}
	if vm.ID == "" {
		t.Error("id is empty")
	}
	if _, ok := rt.containers[vm.ID]; !ok {
		t.Error("container not created in runtime")
	}
	got, err := store.Get(context.Background(), vm.ID)
	if err != nil {
		t.Fatalf("store get: %v", err)
	}
	if got.Name != "test-agent" {
		t.Errorf("stored name = %q, want %q", got.Name, "test-agent")
	}
}

func TestCreateVMWithRootSize(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

	vm, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "sized-vm", Tags: []string{"agent"}, Image: "alpine:latest",
		Runtime: "runc", RootSize: 1_000_000_000, // 1G
	})
	if err != nil {
		t.Fatalf("CreateVM error: %v", err)
	}
	if vm.RootSize != 1_000_000_000 {
		t.Errorf("RootSize = %d, want 1000000000", vm.RootSize)
	}
}

func TestCreateVMRootSizeTooSmall(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

	_, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "tiny-vm", Tags: []string{"agent"}, Image: "alpine:latest",
		Runtime: "runc", RootSize: 1_000_000, // 1M — below 64M minimum
	})
	if err == nil {
		t.Fatal("expected error for root_size below minimum")
	}
	if !errors.Is(err, domain.ErrValidation) {
		t.Errorf("err = %v, want ErrValidation", err)
	}
}

func TestExpandRootSize(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "expand-vm", Tags: []string{"agent"}, Image: "alpine:latest",
		Runtime: "runc", RootSize: 1_000_000_000,
	})

	err := svc.ExpandRootSize(context.Background(), vm.ID, 2_000_000_000)
	if err != nil {
		t.Fatalf("ExpandRootSize error: %v", err)
	}

	got, _ := svc.GetVM(context.Background(), vm.ID)
	if got.RootSize != 2_000_000_000 {
		t.Errorf("RootSize = %d, want 2000000000", got.RootSize)
	}
}

func TestExpandRootSizeShrinkFails(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "shrink-vm", Tags: []string{"agent"}, Image: "alpine:latest",
		Runtime: "runc", RootSize: 2_000_000_000,
	})

	err := svc.ExpandRootSize(context.Background(), vm.ID, 1_000_000_000)
	if err == nil {
		t.Fatal("expected error when shrinking")
	}
}

func TestCreateVMInvalidTag(t *testing.T) {
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{})
	_, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "bad", Tags: []string{"INVALID"}, Image: "alpine:latest", Runtime: "runc",
	})
	if err == nil {
		t.Fatal("expected error for invalid tag")
	}
}

func TestStartVM(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "start-me", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})

	if err := svc.StartVM(context.Background(), vm.ID); err != nil {
		t.Fatalf("start: %v", err)
	}

	got, _ := store.Get(context.Background(), vm.ID)
	if got.State != domain.VMStateRunning {
		t.Errorf("state = %q, want running", got.State)
	}
}

func TestStartVMAlreadyRunning(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "running", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	svc.StartVM(context.Background(), vm.ID)

	err := svc.StartVM(context.Background(), vm.ID)
	if !errors.Is(err, domain.ErrInvalidState) {
		t.Errorf("err = %v, want ErrInvalidState", err)
	}
}

func TestStopVM(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "stop-me", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	svc.StartVM(context.Background(), vm.ID)

	if err := svc.StopVM(context.Background(), vm.ID); err != nil {
		t.Fatalf("stop: %v", err)
	}

	got, _ := store.Get(context.Background(), vm.ID)
	if got.State != domain.VMStateStopped {
		t.Errorf("state = %q, want stopped", got.State)
	}
}

func TestDeleteVM(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "delete-me", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})

	if err := svc.DeleteVM(context.Background(), vm.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}

	_, err := store.Get(context.Background(), vm.ID)
	if err != domain.ErrNotFound {
		t.Errorf("after delete: err = %v, want ErrNotFound", err)
	}
	if _, ok := rt.containers[vm.ID]; ok {
		t.Error("container still in runtime after delete")
	}
}

func TestListVMs(t *testing.T) {
	store := newMockStore()
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{})

	svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "a1", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc"})
	svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "s1", Tags: []string{"service"}, Image: "alpine:latest", Runtime: "runc"})

	vms, err := svc.ListVMs(context.Background(), domain.VMFilter{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(vms) != 2 {
		t.Errorf("count = %d, want 2", len(vms))
	}
}

func TestGetVM(t *testing.T) {
	store := newMockStore()
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{})

	created, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "get-me", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})

	got, err := svc.GetVM(context.Background(), created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Name != "get-me" {
		t.Errorf("name = %q, want %q", got.Name, "get-me")
	}
}

func TestExecVMEmptyCmd(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "exec-empty", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	svc.StartVM(context.Background(), vm.ID)

	_, err := svc.ExecVM(context.Background(), vm.ID, []string{})
	if err == nil {
		t.Fatal("expected error for empty cmd")
	}
}

func TestExecStreamVMRejectsStopped(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "stream-stopped", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})

	var stdout, stderr bytes.Buffer
	_, err := svc.ExecStreamVM(context.Background(), vm.ID, []string{"ls"}, &stdout, &stderr)
	if !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState, got %v", err)
	}
}

func TestExecStreamVMEmptyCmd(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "stream-empty", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	svc.StartVM(context.Background(), vm.ID)

	var stdout, stderr bytes.Buffer
	_, err := svc.ExecStreamVM(context.Background(), vm.ID, []string{}, &stdout, &stderr)
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation, got %v", err)
	}
}

func TestExecStreamVMSuccess(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "stream-ok", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	svc.StartVM(context.Background(), vm.ID)

	var stdout, stderr bytes.Buffer
	exitCode, err := svc.ExecStreamVM(context.Background(), vm.ID, []string{"echo", "hi"}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", exitCode)
	}
	if stdout.String() != "ok\n" {
		t.Fatalf("expected stdout %q, got %q", "ok\n", stdout.String())
	}
}

func TestResetNetworkNoVMs(t *testing.T) {
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{})

	if err := svc.ResetNetwork(context.Background()); err != nil {
		t.Fatalf("reset: %v", err)
	}
}

func TestResetNetworkWithVMs(t *testing.T) {
	store := newMockStore()
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{})

	svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "blocker", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})

	err := svc.ResetNetwork(context.Background())
	if err == nil {
		t.Fatal("expected error when VMs exist")
	}
	if !errors.Is(err, domain.ErrNetworkInUse) {
		t.Errorf("err = %v, want ErrNetworkInUse", err)
	}
}

// --- drive tests ---

func TestCreateDrive(t *testing.T) {
	svc, _, _, ds, st := newSvcWithDrives()

	d, err := svc.CreateDrive(context.Background(), domain.CreateDriveParams{
		Name: "test-data", Size: "1G", MountPath: "/data",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if d.Name != "test-data" {
		t.Errorf("name = %q, want %q", d.Name, "test-data")
	}
	if d.SizeBytes != 1_000_000_000 {
		t.Errorf("size = %d, want 1000000000", d.SizeBytes)
	}
	if d.MountPath != "/data" {
		t.Errorf("mount_path = %q, want /data", d.MountPath)
	}
	if _, ok := ds.drives[d.ID]; !ok {
		t.Error("drive not in store")
	}
	if !st.volumes[d.Name] {
		t.Error("volume not created in storage")
	}
}

func TestCreateDriveValidation(t *testing.T) {
	svc, _, _, _, _ := newSvcWithDrives()

	tests := []struct {
		name   string
		params domain.CreateDriveParams
	}{
		{"empty name", domain.CreateDriveParams{Size: "1G", MountPath: "/data"}},
		{"empty size", domain.CreateDriveParams{Name: "d", MountPath: "/data"}},
		{"empty mount_path", domain.CreateDriveParams{Name: "d", Size: "1G"}},
		{"invalid size", domain.CreateDriveParams{Name: "d", Size: "abc", MountPath: "/data"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := svc.CreateDrive(context.Background(), tt.params)
			if err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestDeleteDrive(t *testing.T) {
	svc, _, _, ds, st := newSvcWithDrives()

	d, _ := svc.CreateDrive(context.Background(), domain.CreateDriveParams{
		Name: "delete-me", Size: "500M", MountPath: "/data",
	})

	if err := svc.DeleteDrive(context.Background(), d.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, ok := ds.drives[d.ID]; ok {
		t.Error("drive still in store")
	}
	if st.volumes[d.Name] {
		t.Error("volume still in storage")
	}
}

// A volume that can't be removed fails the deletion with the cause, as a
// storage failure, and logs it at ERROR with the drive name.
func TestDeleteDriveVolumeFailure(t *testing.T) {
	svc, _, _, ds, st := newSvcWithDrives()
	d, _ := svc.CreateDrive(context.Background(), domain.CreateDriveParams{
		Name: "stuck", Size: "500M", MountPath: "/data",
	})
	st.deleteErr = errors.New("remove go/pkg/mod/x: disk quota exceeded")
	logs := captureLogs(t)

	err := svc.DeleteDrive(context.Background(), d.ID)
	if !errors.Is(err, domain.ErrStorageFailed) || !errors.Is(err, st.deleteErr) {
		t.Fatalf("err = %v, want a storage failure wrapping the cause", err)
	}
	if !strings.Contains(err.Error(), "disk quota exceeded") || !strings.Contains(err.Error(), "stuck") {
		t.Errorf("err = %q, want the cause and the drive name", err)
	}
	if _, ok := ds.drives[d.ID]; !ok {
		t.Error("drive record removed although its volume remains")
	}
	out := logs.String()
	if !strings.Contains(out, "ERRO") || !strings.Contains(out, "stuck") || !strings.Contains(out, "disk quota exceeded") {
		t.Errorf("log = %q, want an ERROR line with the drive and the cause", out)
	}
}

func TestDeleteDriveAttached(t *testing.T) {
	svc, _, _, _, _ := newSvcWithDrives()

	d, _ := svc.CreateDrive(context.Background(), domain.CreateDriveParams{
		Name: "attached", Size: "1G", MountPath: "/data",
	})
	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "vm1", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	svc.AttachDrive(context.Background(), d.ID, vm.ID)

	err := svc.DeleteDrive(context.Background(), d.ID)
	if !errors.Is(err, domain.ErrDriveAttached) {
		t.Errorf("err = %v, want ErrDriveAttached", err)
	}
}

func TestAttachDetachDrive(t *testing.T) {
	svc, store, rt, ds, _ := newSvcWithDrives()

	d, _ := svc.CreateDrive(context.Background(), domain.CreateDriveParams{
		Name: "workspace", Size: "2G", MountPath: "/workspace",
	})
	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "worker", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})

	// Attach
	if err := svc.AttachDrive(context.Background(), d.ID, vm.ID); err != nil {
		t.Fatalf("attach: %v", err)
	}
	got, _ := ds.GetDrive(context.Background(), d.ID)
	if got.PrimaryVMID() != vm.ID {
		t.Errorf("drive vm_id = %q, want %q", got.PrimaryVMID(), vm.ID)
	}
	// Container should be recreated
	if _, ok := rt.containers[vm.ID]; !ok {
		t.Error("container not recreated after attach")
	}

	// VM state should still be created (not started)
	vmGot, _ := store.Get(context.Background(), vm.ID)
	if vmGot.State != domain.VMStateCreated {
		t.Errorf("vm state = %q, want created", vmGot.State)
	}

	// Detach
	if err := svc.DetachDrive(context.Background(), d.ID); err != nil {
		t.Fatalf("detach: %v", err)
	}
	got, _ = ds.GetDrive(context.Background(), d.ID)
	if got.PrimaryVMID() != "" {
		t.Errorf("drive vm_id = %q, want empty", got.PrimaryVMID())
	}
}

func TestAttachDriveRunningVMFails(t *testing.T) {
	svc, _, _, _, _ := newSvcWithDrives()

	d, _ := svc.CreateDrive(context.Background(), domain.CreateDriveParams{
		Name: "data", Size: "1G", MountPath: "/data",
	})
	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "running-vm", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	svc.StartVM(context.Background(), vm.ID)

	err := svc.AttachDrive(context.Background(), d.ID, vm.ID)
	if !errors.Is(err, domain.ErrInvalidState) {
		t.Errorf("err = %v, want ErrInvalidState", err)
	}
}

func TestDeleteVMAutoDetachesDrives(t *testing.T) {
	svc, _, _, ds, _ := newSvcWithDrives()

	d, _ := svc.CreateDrive(context.Background(), domain.CreateDriveParams{
		Name: "persistent", Size: "1G", MountPath: "/data",
	})
	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "ephemeral-vm", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	svc.AttachDrive(context.Background(), d.ID, vm.ID)

	// Delete the VM
	if err := svc.DeleteVM(context.Background(), vm.ID); err != nil {
		t.Fatalf("delete vm: %v", err)
	}

	// Drive should still exist but be detached
	got, err := ds.GetDrive(context.Background(), d.ID)
	if err != nil {
		t.Fatalf("get drive after vm delete: %v", err)
	}
	if got.PrimaryVMID() != "" {
		t.Errorf("drive vm_id = %q, want empty after VM delete", got.PrimaryVMID())
	}
}

func TestListDrives(t *testing.T) {
	svc, _, _, _, _ := newSvcWithDrives()

	svc.CreateDrive(context.Background(), domain.CreateDriveParams{Name: "d1", Size: "1G", MountPath: "/a"})
	svc.CreateDrive(context.Background(), domain.CreateDriveParams{Name: "d2", Size: "2G", MountPath: "/b"})

	drives, err := svc.ListDrives(context.Background())
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(drives) != 2 {
		t.Errorf("count = %d, want 2", len(drives))
	}
}

func TestGetDrive(t *testing.T) {
	svc, _, _, _, _ := newSvcWithDrives()

	created, _ := svc.CreateDrive(context.Background(), domain.CreateDriveParams{
		Name: "get-me", Size: "500Mi", MountPath: "/data",
	})

	got, err := svc.GetDrive(context.Background(), created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Name != "get-me" {
		t.Errorf("name = %q, want %q", got.Name, "get-me")
	}
}

// --- device tests ---

func TestCreateDevice(t *testing.T) {
	svc, _, _, devStore := newSvcWithDevices()

	d, err := svc.CreateDevice(context.Background(), domain.CreateDeviceParams{
		Name:          "my-null",
		HostPath:      "/dev/null",
		ContainerPath: "/dev/null",
		Permissions:   "rw",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if d.HostPath != "/dev/null" {
		t.Errorf("host_path = %q, want /dev/null", d.HostPath)
	}
	if d.ContainerPath != "/dev/null" {
		t.Errorf("container_path = %q, want /dev/null", d.ContainerPath)
	}
	if d.Permissions != "rw" {
		t.Errorf("permissions = %q, want rw", d.Permissions)
	}
	if d.ID == "" {
		t.Error("id is empty")
	}
	if _, ok := devStore.devices[d.ID]; !ok {
		t.Error("device not in store")
	}
}

func TestCreateDevice_CDI(t *testing.T) {
	svc, _, _, _ := newSvcWithDevices()

	d, err := svc.CreateDevice(context.Background(), domain.CreateDeviceParams{
		Name:     "nvidia-all",
		HostPath: "nvidia.com/gpu=all",
	})
	if err != nil {
		t.Fatalf("CreateDevice CDI: %v", err)
	}
	if d.HostPath != "nvidia.com/gpu=all" || d.ContainerPath != "nvidia.com/gpu=all" || d.Permissions != "rwm" {
		t.Errorf("unexpected CDI device defaults: %+v", d)
	}
}

func TestCreateDeviceValidation(t *testing.T) {
	svc, _, _, _ := newSvcWithDevices()

	tests := []struct {
		name   string
		params domain.CreateDeviceParams
	}{
		{"missing name", domain.CreateDeviceParams{HostPath: "/dev/null", ContainerPath: "/dev/null", Permissions: "rw"}},
		{"empty host_path", domain.CreateDeviceParams{Name: "dev1", ContainerPath: "/dev/x", Permissions: "rw"}},
		{"nonexistent host_path", domain.CreateDeviceParams{Name: "dev2", HostPath: "/dev/nonexistent-device-xyz", ContainerPath: "/dev/x", Permissions: "rw"}},
		{"host_path not a device", domain.CreateDeviceParams{Name: "dev3", HostPath: "/tmp", ContainerPath: "/dev/x", Permissions: "rw"}},
		{"empty container_path", domain.CreateDeviceParams{Name: "dev4", HostPath: "/dev/null", Permissions: "rw"}},
		{"non-absolute container_path", domain.CreateDeviceParams{Name: "dev5", HostPath: "/dev/null", ContainerPath: "dev/x", Permissions: "rw"}},
		{"empty permissions", domain.CreateDeviceParams{Name: "dev6", HostPath: "/dev/null", ContainerPath: "/dev/x"}},
		{"invalid permissions char", domain.CreateDeviceParams{Name: "dev7", HostPath: "/dev/null", ContainerPath: "/dev/x", Permissions: "rwx"}},
		{"duplicate permissions", domain.CreateDeviceParams{Name: "dev8", HostPath: "/dev/null", ContainerPath: "/dev/x", Permissions: "rrw"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := svc.CreateDevice(context.Background(), tt.params)
			if err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestDeleteDevice(t *testing.T) {
	svc, _, _, devStore := newSvcWithDevices()

	d, _ := svc.CreateDevice(context.Background(), domain.CreateDeviceParams{
		Name: "del-me", HostPath: "/dev/null", ContainerPath: "/dev/null", Permissions: "rw",
	})

	if err := svc.DeleteDevice(context.Background(), d.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, ok := devStore.devices[d.ID]; ok {
		t.Error("device still in store")
	}
}

func TestDeleteDeviceAttached(t *testing.T) {
	svc, _, _, _ := newSvcWithDevices()

	d, _ := svc.CreateDevice(context.Background(), domain.CreateDeviceParams{
		Name: "attached-dev", HostPath: "/dev/null", ContainerPath: "/dev/null", Permissions: "rw",
	})
	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{MemoryMiB: 512,
		Name: "vm1", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	svc.AttachDevice(context.Background(), d.ID, vm.ID)

	err := svc.DeleteDevice(context.Background(), d.ID)
	if !errors.Is(err, domain.ErrDeviceAttached) {
		t.Errorf("err = %v, want ErrDeviceAttached", err)
	}
}

func TestAttachDetachDevice(t *testing.T) {
	svc, store, rt, devStore := newSvcWithDevices()

	d, _ := svc.CreateDevice(context.Background(), domain.CreateDeviceParams{
		Name: "attach-dev", HostPath: "/dev/null", ContainerPath: "/dev/null", Permissions: "rw",
	})
	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{MemoryMiB: 512,
		Name: "worker", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})

	// Attach
	if err := svc.AttachDevice(context.Background(), d.ID, vm.ID); err != nil {
		t.Fatalf("attach: %v", err)
	}
	got, _ := devStore.GetDevice(context.Background(), d.ID)
	if got.VMID != vm.ID {
		t.Errorf("device vm_id = %q, want %q", got.VMID, vm.ID)
	}
	// Container should be recreated
	if _, ok := rt.containers[vm.ID]; !ok {
		t.Error("container not recreated after attach")
	}
	// VM state should still be created (not started)
	vmGot, _ := store.Get(context.Background(), vm.ID)
	if vmGot.State != domain.VMStateCreated {
		t.Errorf("vm state = %q, want created", vmGot.State)
	}

	// Detach
	if err := svc.DetachDevice(context.Background(), d.ID); err != nil {
		t.Fatalf("detach: %v", err)
	}
	got, _ = devStore.GetDevice(context.Background(), d.ID)
	if got.VMID != "" {
		t.Errorf("device vm_id = %q, want empty", got.VMID)
	}
}

func TestAttachDeviceRunningVMFails(t *testing.T) {
	svc, _, _, _ := newSvcWithDevices()

	d, _ := svc.CreateDevice(context.Background(), domain.CreateDeviceParams{
		Name: "run-dev", HostPath: "/dev/null", ContainerPath: "/dev/null", Permissions: "rw",
	})
	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "running-vm", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	svc.StartVM(context.Background(), vm.ID)

	err := svc.AttachDevice(context.Background(), d.ID, vm.ID)
	if !errors.Is(err, domain.ErrInvalidState) {
		t.Errorf("err = %v, want ErrInvalidState", err)
	}
}

func TestDeleteVMAutoDetachesDevices(t *testing.T) {
	svc, _, _, devStore := newSvcWithDevices()

	d, _ := svc.CreateDevice(context.Background(), domain.CreateDeviceParams{
		Name: "auto-detach", HostPath: "/dev/null", ContainerPath: "/dev/null", Permissions: "rw",
	})
	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "ephemeral-vm", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	svc.AttachDevice(context.Background(), d.ID, vm.ID)

	// Delete the VM
	if err := svc.DeleteVM(context.Background(), vm.ID); err != nil {
		t.Fatalf("delete vm: %v", err)
	}

	// Device should still exist but be detached
	got, err := devStore.GetDevice(context.Background(), d.ID)
	if err != nil {
		t.Fatalf("get device after vm delete: %v", err)
	}
	if got.VMID != "" {
		t.Errorf("device vm_id = %q, want empty after VM delete", got.VMID)
	}
}

func TestListDevices(t *testing.T) {
	svc, _, _, _ := newSvcWithDevices()

	svc.CreateDevice(context.Background(), domain.CreateDeviceParams{
		Name: "list-null", HostPath: "/dev/null", ContainerPath: "/dev/null", Permissions: "r",
	})
	svc.CreateDevice(context.Background(), domain.CreateDeviceParams{
		Name: "list-zero", HostPath: "/dev/zero", ContainerPath: "/dev/zero", Permissions: "rw",
	})

	devices, err := svc.ListDevices(context.Background())
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(devices) != 2 {
		t.Errorf("count = %d, want 2", len(devices))
	}
}

func TestGetDevice(t *testing.T) {
	svc, _, _, _ := newSvcWithDevices()

	created, _ := svc.CreateDevice(context.Background(), domain.CreateDeviceParams{
		Name: "get-dev", HostPath: "/dev/null", ContainerPath: "/dev/null", Permissions: "rw", GID: 10,
	})

	got, err := svc.GetDevice(context.Background(), created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.GID != 10 {
		t.Errorf("gid = %d, want 10", got.GID)
	}
}

// --- export/import integration tests ---

func TestExportImportRoundTrip(t *testing.T) {
	svc, store, _, ds, st, _, _ := newSvcFull()
	ctx := context.Background()

	// Create a VM with a drive attached.
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{
		Name: "export-me", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	if err != nil {
		t.Fatalf("create VM: %v", err)
	}
	d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{
		Name: "data", Size: "1G", MountPath: "/data",
	})
	if err != nil {
		t.Fatalf("create drive: %v", err)
	}
	if err := svc.AttachDrive(ctx, d.ID, vm.ID); err != nil {
		t.Fatalf("attach drive: %v", err)
	}

	// Export the VM.
	var archive bytes.Buffer
	if err := svc.ExportVM(ctx, vm.ID, false, &archive); err != nil {
		t.Fatalf("ExportVM: %v", err)
	}
	if archive.Len() == 0 {
		t.Fatal("archive is empty")
	}

	// Delete the original VM and drive so names don't conflict.
	if err := svc.DetachDrive(ctx, d.ID); err != nil {
		t.Fatalf("detach: %v", err)
	}
	if err := svc.DeleteVM(ctx, vm.ID); err != nil {
		t.Fatalf("delete VM: %v", err)
	}
	if err := svc.DeleteDrive(ctx, d.ID); err != nil {
		t.Fatalf("delete drive: %v", err)
	}

	// Import the archive.
	result, err := svc.ImportVM(ctx, &archive, false)
	if err != nil {
		t.Fatalf("ImportVM: %v", err)
	}

	// Verify imported VM.
	if result.VM.Name != "export-me" {
		t.Errorf("imported name = %q, want %q", result.VM.Name, "export-me")
	}
	if len(result.VM.Tags) != 1 || result.VM.Tags[0] != "agent" {
		t.Errorf("imported tags = %v, want [agent]", result.VM.Tags)
	}
	if result.VM.State != domain.VMStateCreated {
		t.Errorf("imported state = %q, want created", result.VM.State)
	}
	if result.VM.Image != "alpine:latest" {
		t.Errorf("imported image = %q, want alpine:latest", result.VM.Image)
	}

	// Verify VM is in the store.
	got, err := store.Get(ctx, result.VM.ID)
	if err != nil {
		t.Fatalf("get imported VM: %v", err)
	}
	if got.Name != "export-me" {
		t.Errorf("stored name = %q, want %q", got.Name, "export-me")
	}

	// Verify drive was imported and attached.
	drives, err := ds.GetDrivesByVM(ctx, result.VM.ID)
	if err != nil {
		t.Fatalf("get drives: %v", err)
	}
	if len(drives) != 1 {
		t.Fatalf("drive count = %d, want 1", len(drives))
	}
	if drives[0].Name != "data" {
		t.Errorf("drive name = %q, want %q", drives[0].Name, "data")
	}
	if drives[0].MountPath != "/data" {
		t.Errorf("drive mount_path = %q, want /data", drives[0].MountPath)
	}

	// Verify storage volume was received.
	if !st.volumes["data"] {
		t.Error("storage volume 'data' not received")
	}
	// The receive is bounded by the drive's declared size.
	if got := st.receivedMax["data"]; got != 1_000_000_000 && got != 1<<30 {
		t.Errorf("receive limit = %d, want the 1G drive size", got)
	}
}

func TestExportRunningVMFails(t *testing.T) {
	svc, _, _, _, _, _, _ := newSvcFull()
	ctx := context.Background()

	vm, _ := svc.CreateVM(ctx, domain.CreateVMParams{
		Name: "running-vm", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	svc.StartVM(ctx, vm.ID)

	var buf bytes.Buffer
	err := svc.ExportVM(ctx, vm.ID, false, &buf)
	if err == nil {
		t.Fatal("expected error exporting running VM")
	}
	if !errors.Is(err, domain.ErrInvalidState) {
		t.Errorf("err = %v, want ErrInvalidState", err)
	}
}

func TestImportNameConflict(t *testing.T) {
	svc, _, _, _, _, _, _ := newSvcFull()
	ctx := context.Background()

	// Create a VM and export it.
	vm, _ := svc.CreateVM(ctx, domain.CreateVMParams{
		Name: "conflict-vm", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	var archive bytes.Buffer
	if err := svc.ExportVM(ctx, vm.ID, false, &archive); err != nil {
		t.Fatalf("ExportVM: %v", err)
	}

	// Import without deleting the original — name conflict.
	_, err := svc.ImportVM(ctx, &archive, false)
	if err == nil {
		t.Fatal("expected error for name conflict")
	}
	if !errors.Is(err, domain.ErrAlreadyExists) {
		t.Errorf("err = %v, want ErrAlreadyExists", err)
	}
}

func TestExportWithDNS(t *testing.T) {
	svc, _, _, _, _, _, _ := newSvcFull()
	ctx := context.Background()

	vm, _ := svc.CreateVM(ctx, domain.CreateVMParams{
		Name: "dns-vm", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
		DNSConfig: &domain.DNSConfig{
			Servers: []string{"8.8.8.8"},
			Search:  []string{"test.local"},
		},
	})

	var archive bytes.Buffer
	if err := svc.ExportVM(ctx, vm.ID, false, &archive); err != nil {
		t.Fatalf("ExportVM: %v", err)
	}

	// Delete original, import, and verify DNS config is restored.
	svc.DeleteVM(ctx, vm.ID)

	result, err := svc.ImportVM(ctx, &archive, false)
	if err != nil {
		t.Fatalf("ImportVM: %v", err)
	}
	if result.VM.DNSConfig == nil {
		t.Fatal("DNS config not restored")
	}
	if result.VM.DNSConfig.Servers[0] != "8.8.8.8" {
		t.Errorf("dns server = %q, want 8.8.8.8", result.VM.DNSConfig.Servers[0])
	}
}

func TestDetachDeviceAlreadyDetached(t *testing.T) {
	svc, _, _, _ := newSvcWithDevices()

	d, _ := svc.CreateDevice(context.Background(), domain.CreateDeviceParams{
		Name: "unattached", HostPath: "/dev/null", ContainerPath: "/dev/null", Permissions: "rw",
	})

	// Detach an unattached device — should be idempotent (no error)
	if err := svc.DetachDevice(context.Background(), d.ID); err != nil {
		t.Fatalf("detach unattached: %v", err)
	}
}

func TestAttachDeviceAlreadyAttached(t *testing.T) {
	svc, _, _, _ := newSvcWithDevices()

	d, _ := svc.CreateDevice(context.Background(), domain.CreateDeviceParams{
		Name: "double-attach", HostPath: "/dev/null", ContainerPath: "/dev/null", Permissions: "rw",
	})
	vmA, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{MemoryMiB: 512,
		Name: "vm-a", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	vmB, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{MemoryMiB: 512,
		Name: "vm-b", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	svc.AttachDevice(context.Background(), d.ID, vmA.ID)

	err := svc.AttachDevice(context.Background(), d.ID, vmB.ID)
	if !errors.Is(err, domain.ErrDeviceAttached) {
		t.Errorf("err = %v, want ErrDeviceAttached", err)
	}
}

func newSvcFull() (*app.VMService, *mockStore, *mockRuntime, *mockDriveStore, *mockStorage, *mockDeviceStore, *mockDNS) {
	store := newMockStore()
	rt := newMockRuntime()
	ds := newMockDriveStore()
	st := newMockStorage()
	devStore := newMockDeviceStore()
	dns := newMockDNS()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{},
		app.WithStorage(ds, st),
		app.WithDeviceStore(devStore),
		app.WithDNS(dns),
	)
	return svc, store, rt, ds, st, devStore, dns
}

func TestDetachDeviceRunningVMFails(t *testing.T) {
	svc, _, _, _ := newSvcWithDevices()

	d, _ := svc.CreateDevice(context.Background(), domain.CreateDeviceParams{
		Name: "detach-run", HostPath: "/dev/null", ContainerPath: "/dev/null", Permissions: "rw",
	})
	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{MemoryMiB: 512,
		Name: "running-vm", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	svc.AttachDevice(context.Background(), d.ID, vm.ID)
	svc.StartVM(context.Background(), vm.ID)

	err := svc.DetachDevice(context.Background(), d.ID)
	if !errors.Is(err, domain.ErrInvalidState) {
		t.Errorf("err = %v, want ErrInvalidState", err)
	}
}

func TestCreateDeviceWithGID(t *testing.T) {
	svc, _, _, _ := newSvcWithDevices()

	d, err := svc.CreateDevice(context.Background(), domain.CreateDeviceParams{
		Name:          "gid-dev",
		HostPath:      "/dev/null",
		ContainerPath: "/dev/null",
		Permissions:   "rw",
		GID:           44,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if d.GID != 44 {
		t.Errorf("gid = %d, want 44", d.GID)
	}
}

func TestCreateVMInvalidName(t *testing.T) {
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{})
	tests := []struct {
		name   string
		vmName string
	}{
		{"starts with dash", "-bad"},
		{"ends with dash", "bad-"},
		{"uppercase", "Bad"},
		{"too long", "abcdefghijklmnopqrstuvwxy"}, // 25 chars
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
				Name: tt.vmName, Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
			})
			if !errors.Is(err, domain.ErrValidation) {
				t.Errorf("err = %v, want ErrValidation", err)
			}
		})
	}
}

func TestCreateDriveInvalidName(t *testing.T) {
	svc, _, _, _, _ := newSvcWithDrives()
	tests := []struct {
		name      string
		driveName string
	}{
		{"starts with dash", "-bad"},
		{"ends with dash", "bad-"},
		{"uppercase", "Bad"},
		{"too long", "abcdefghijklmnopqrstuvwxy"}, // 25 chars
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := svc.CreateDrive(context.Background(), domain.CreateDriveParams{
				Name: tt.driveName, Size: "1G", MountPath: "/data",
			})
			if !errors.Is(err, domain.ErrValidation) {
				t.Errorf("err = %v, want ErrValidation", err)
			}
		})
	}
}

func TestCreateDeviceInvalidName(t *testing.T) {
	svc, _, _, _ := newSvcWithDevices()
	tests := []struct {
		name       string
		deviceName string
	}{
		{"starts with dash", "-bad"},
		{"ends with dash", "bad-"},
		{"uppercase", "Bad"},
		{"too long", "abcdefghijklmnopqrstuvwxy"}, // 25 chars
		{"missing name", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := svc.CreateDevice(context.Background(), domain.CreateDeviceParams{
				Name: tt.deviceName, HostPath: "/dev/null", ContainerPath: "/dev/null", Permissions: "rw",
			})
			if !errors.Is(err, domain.ErrValidation) {
				t.Errorf("err = %v, want ErrValidation", err)
			}
		})
	}
}

func TestGetVMByName(t *testing.T) {
	store := newMockStore()
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{})

	created, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "find-me", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})

	got, err := svc.GetVM(context.Background(), "find-me")
	if err != nil {
		t.Fatalf("get by name: %v", err)
	}
	if got.ID != created.ID {
		t.Errorf("id = %q, want %q", got.ID, created.ID)
	}
}

func TestDeleteVMByName(t *testing.T) {
	store := newMockStore()
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{})

	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "delete-by-name", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})

	if err := svc.DeleteVM(context.Background(), "delete-by-name"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	_, err := store.Get(context.Background(), vm.ID)
	if err != domain.ErrNotFound {
		t.Errorf("after delete: err = %v, want ErrNotFound", err)
	}
}

// --- DNS lifecycle tests ---

func newSvcWithDNS() (*app.VMService, *mockStore, *mockRuntime, *mockDNS) {
	store := newMockStore()
	rt := newMockRuntime()
	d := newMockDNS()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{}, app.WithDNS(d))
	return svc, store, rt, d
}

func TestCreateVMAddsDNSRecord(t *testing.T) {
	svc, _, _, dns := newSvcWithDNS()

	vm, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "web-server", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	// DNS record should be added (IP may be empty with NoopNetwork, that's ok)
	if _, ok := dns.records["web-server"]; !ok {
		t.Error("DNS record not added for web-server")
	}

	// resolv.conf should be generated
	if _, ok := dns.resolvConfs[vm.ID]; !ok {
		t.Error("resolv.conf not generated")
	}
}

func TestDeleteVMRemovesDNSRecord(t *testing.T) {
	svc, _, _, dns := newSvcWithDNS()

	vm, _ := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "cleanup-vm", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
	})

	if err := svc.DeleteVM(context.Background(), vm.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}

	if _, ok := dns.records["cleanup-vm"]; ok {
		t.Error("DNS record not removed after delete")
	}
	if _, ok := dns.resolvConfs[vm.ID]; ok {
		t.Error("resolv.conf not cleaned up after delete")
	}
}

func TestCreateVMWithDNSConfig(t *testing.T) {
	svc, _, _, _ := newSvcWithDNS()

	vm, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "custom-dns", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc",
		DNSConfig: &domain.DNSConfig{
			Servers: []string{"8.8.8.8"},
			Search:  []string{"example.com"},
		},
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if vm.DNSConfig == nil {
		t.Fatal("DNSConfig should be set on returned VM")
	}
	if vm.DNSConfig.Servers[0] != "8.8.8.8" {
		t.Errorf("dns server = %q, want 8.8.8.8", vm.DNSConfig.Servers[0])
	}
}

func TestSyncShell(t *testing.T) {
	t.Run("happy path", func(t *testing.T) {
		store := newMockStore()
		rt := newMockRuntime()
		rt.execResult = &domain.ExecResult{
			ExitCode: 0,
			Stdout:   "root:x:0:0:root:/root:/bin/bash\n",
		}
		svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

		vm := &domain.VM{
			ID: "vm-1", Name: "test", State: domain.VMStateRunning,
		}
		store.vms[vm.ID] = vm

		got, err := svc.SyncShell(context.Background(), "vm-1")
		if err != nil {
			t.Fatalf("SyncShell: %v", err)
		}
		if got.Shell != "/bin/bash" {
			t.Errorf("Shell = %q, want /bin/bash", got.Shell)
		}
	})

	t.Run("no-op when shell unchanged", func(t *testing.T) {
		store := newMockStore()
		rt := newMockRuntime()
		rt.execResult = &domain.ExecResult{
			ExitCode: 0,
			Stdout:   "root:x:0:0:root:/root:/bin/bash\n",
		}
		svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

		vm := &domain.VM{
			ID: "vm-1", Name: "test", State: domain.VMStateRunning,
			Shell: "/bin/bash",
		}
		store.vms[vm.ID] = vm

		got, err := svc.SyncShell(context.Background(), "vm-1")
		if err != nil {
			t.Fatalf("SyncShell: %v", err)
		}
		if got.Shell != "/bin/bash" {
			t.Errorf("Shell = %q, want /bin/bash", got.Shell)
		}
	})

	t.Run("not running", func(t *testing.T) {
		store := newMockStore()
		rt := newMockRuntime()
		svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

		vm := &domain.VM{
			ID: "vm-1", Name: "test", State: domain.VMStateStopped,
		}
		store.vms[vm.ID] = vm

		_, err := svc.SyncShell(context.Background(), "vm-1")
		if !errors.Is(err, domain.ErrInvalidState) {
			t.Errorf("err = %v, want ErrInvalidState", err)
		}
	})

	t.Run("exec failure", func(t *testing.T) {
		store := newMockStore()
		rt := newMockRuntime()
		rt.execErr = fmt.Errorf("exec failed")
		svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

		vm := &domain.VM{
			ID: "vm-1", Name: "test", State: domain.VMStateRunning,
		}
		store.vms[vm.ID] = vm

		_, err := svc.SyncShell(context.Background(), "vm-1")
		if err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("malformed output", func(t *testing.T) {
		cases := []struct {
			name     string
			stdout   string
			exitCode int
		}{
			{"too few fields", "root:x:0:0\n", 0},
			{"empty shell", "root:x:0:0:root:/root:\n", 0},
			{"relative path", "root:x:0:0:root:/root:bash\n", 0},
			{"empty output", "", 0},
			{"non-zero exit", "", 1},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				store := newMockStore()
				rt := newMockRuntime()
				rt.execResult = &domain.ExecResult{
					ExitCode: tc.exitCode,
					Stdout:   tc.stdout,
				}
				svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

				vm := &domain.VM{
					ID: "vm-1", Name: "test", State: domain.VMStateRunning,
				}
				store.vms[vm.ID] = vm

				_, err := svc.SyncShell(context.Background(), "vm-1")
				if err == nil {
					t.Fatal("expected error for malformed output")
				}
			})
		}
	})
}

func TestStartVM_AutoSyncShell(t *testing.T) {
	t.Run("syncs shell when empty", func(t *testing.T) {
		store := newMockStore()
		rt := newMockRuntime()
		rt.execResult = &domain.ExecResult{
			ExitCode: 0,
			Stdout:   "root:x:0:0:root:/root:/bin/bash\n",
		}
		svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

		vm := &domain.VM{
			ID: "vm-1", Name: "test", State: domain.VMStateStopped,
		}
		_ = store.Create(context.Background(), vm)
		rt.mu.Lock()
		rt.containers[vm.ID] = false
		rt.mu.Unlock()

		if err := svc.StartVM(context.Background(), "vm-1"); err != nil {
			t.Fatalf("StartVM: %v", err)
		}

		// Auto-sync runs in a goroutine; give it a moment.
		time.Sleep(100 * time.Millisecond)

		got, err := store.Get(context.Background(), "vm-1")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.Shell != "/bin/bash" {
			t.Errorf("Shell = %q, want /bin/bash", got.Shell)
		}
	})

	t.Run("skips sync when shell already set", func(t *testing.T) {
		store := newMockStore()
		rt := newMockRuntime()
		rt.execResult = &domain.ExecResult{
			ExitCode: 0,
			Stdout:   "root:x:0:0:root:/root:/bin/zsh\n",
		}
		svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

		vm := &domain.VM{
			ID: "vm-1", Name: "test", State: domain.VMStateStopped,
			Shell: "/bin/bash",
		}
		_ = store.Create(context.Background(), vm)
		rt.mu.Lock()
		rt.containers[vm.ID] = false
		rt.mu.Unlock()

		if err := svc.StartVM(context.Background(), "vm-1"); err != nil {
			t.Fatalf("StartVM: %v", err)
		}

		time.Sleep(100 * time.Millisecond)

		got, err := store.Get(context.Background(), "vm-1")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.Shell != "/bin/bash" {
			t.Errorf("Shell = %q, want /bin/bash (unchanged)", got.Shell)
		}
	})
}

func TestTemplateCRUD(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	ts := newMockTemplateStore()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{}, app.WithTemplateStore(ts))

	ctx := context.Background()

	// Create
	tmpl, err := svc.CreateTemplate(ctx, domain.CreateTemplateParams{
		Name:   "test-openrc",
		Distro: "test",
		Script: "#!/bin/sh\nexec /sbin/init",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if tmpl.Name != "test-openrc" {
		t.Errorf("name = %q", tmpl.Name)
	}

	// Get
	got, err := svc.GetTemplate(ctx, tmpl.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Distro != "test" {
		t.Errorf("distro = %q", got.Distro)
	}

	// List
	all, err := svc.ListTemplates(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(all) != 1 {
		t.Errorf("list count = %d", len(all))
	}

	// Update
	updated, err := svc.UpdateTemplate(ctx, tmpl.ID, domain.CreateTemplateParams{
		Name:   "test-openrc-v2",
		Script: "#!/bin/sh\nexec /sbin/init --new",
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if updated.Name != "test-openrc-v2" {
		t.Errorf("updated name = %q", updated.Name)
	}

	// Delete
	if err := svc.DeleteTemplate(ctx, tmpl.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
}

func TestCreateTemplateValidation(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	ts := newMockTemplateStore()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{}, app.WithTemplateStore(ts))

	ctx := context.Background()

	tests := []struct {
		name   string
		params domain.CreateTemplateParams
	}{
		{"missing name", domain.CreateTemplateParams{Distro: "x", Script: "x"}},
		{"missing distro", domain.CreateTemplateParams{Name: "x", Script: "x"}},
		{"missing script", domain.CreateTemplateParams{Name: "x", Distro: "x"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := svc.CreateTemplate(ctx, tc.params)
			if !errors.Is(err, domain.ErrValidation) {
				t.Errorf("err = %v, want ErrValidation", err)
			}
		})
	}
}

func TestCreateVMWithInit(t *testing.T) {
	t.Run("auto-detect distro", func(t *testing.T) {
		store := newMockStore()
		rt := newMockRuntime()
		rt.detectDistro = "alpine"
		ts := newMockTemplateStore()
		ts.templates["tpl-1"] = &domain.Template{
			ID: "tpl-1", Name: "alpine-openrc", Distro: "alpine",
			Script: "#!/bin/sh\nexec /sbin/init",
		}
		svc := app.NewVMService(store, rt, &cni.NoopNetwork{}, app.WithTemplateStore(ts))

		vm, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
			Name: "init-test",
			Init: true,
		})
		if err != nil {
			t.Fatalf("CreateVM: %v", err)
		}
		if !vm.Init {
			t.Error("Init = false")
		}
		if vm.TemplateID != "tpl-1" {
			t.Errorf("TemplateID = %q, want tpl-1", vm.TemplateID)
		}
		if rt.initScript == "" {
			t.Error("expected init script path to be set")
		}
	})

	t.Run("explicit template name", func(t *testing.T) {
		store := newMockStore()
		rt := newMockRuntime()
		ts := newMockTemplateStore()
		ts.templates["tpl-1"] = &domain.Template{
			ID: "tpl-1", Name: "my-template", Distro: "custom",
			Script: "#!/bin/sh\necho custom",
		}
		svc := app.NewVMService(store, rt, &cni.NoopNetwork{}, app.WithTemplateStore(ts))

		vm, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
			Name:         "init-test2",
			Init:         true,
			TemplateName: "my-template",
		})
		if err != nil {
			t.Fatalf("CreateVM: %v", err)
		}
		if vm.TemplateID != "tpl-1" {
			t.Errorf("TemplateID = %q, want tpl-1", vm.TemplateID)
		}
	})

	t.Run("no matching template fails", func(t *testing.T) {
		store := newMockStore()
		rt := newMockRuntime()
		rt.detectDistro = "unknown"
		ts := newMockTemplateStore()
		svc := app.NewVMService(store, rt, &cni.NoopNetwork{}, app.WithTemplateStore(ts))

		_, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
			Name: "init-fail",
			Init: true,
		})
		if err == nil {
			t.Fatal("expected error for missing template")
		}
	})

	t.Run("no template store fails", func(t *testing.T) {
		store := newMockStore()
		rt := newMockRuntime()
		svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

		_, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
			Name: "init-fail",
			Init: true,
		})
		if !errors.Is(err, domain.ErrValidation) {
			t.Errorf("err = %v, want ErrValidation", err)
		}
	})
}

func TestCreateVM_MetricsBindMount(t *testing.T) {
	t.Run("adds bind mount when node_exporter path set", func(t *testing.T) {
		store := newMockStore()
		rt := newMockRuntime()
		svc := app.NewVMService(store, rt, &cni.NoopNetwork{},
			app.WithConfig(app.VMServiceConfig{
				DefaultImage:   "alpine:latest",
				DefaultRuntime: "io.containerd.runc.v2",
				Metrics: app.MetricsConfig{
					NodeExporterPath: "/opt/nexus/bin/node_exporter",
					ListenPort:       9100,
					Collectors:       []string{"cpu", "meminfo"},
				},
			}),
		)

		_, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
			Name: "metrics-test",
		})
		if err != nil {
			t.Fatalf("CreateVM: %v", err)
		}

		if !rt.hasMount("/usr/local/bin/node_exporter") {
			t.Error("expected node_exporter bind mount in create opts")
		}
	})

	t.Run("skips bind mount when node_exporter path empty", func(t *testing.T) {
		store := newMockStore()
		rt := newMockRuntime()
		svc := app.NewVMService(store, rt, &cni.NoopNetwork{},
			app.WithConfig(app.VMServiceConfig{
				DefaultImage:   "alpine:latest",
				DefaultRuntime: "io.containerd.runc.v2",
			}),
		)

		_, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
			Name: "no-metrics",
		})
		if err != nil {
			t.Fatalf("CreateVM: %v", err)
		}
		if rt.hasMount("/usr/local/bin/node_exporter") {
			t.Error("unexpected node_exporter bind mount")
		}
	})
}

func TestStartVM_MetricsExec(t *testing.T) {
	t.Run("execs node_exporter for non-init VMs when metrics enabled", func(t *testing.T) {
		store := newMockStore()
		rt := newMockRuntime()
		rt.execResult = &domain.ExecResult{ExitCode: 0, Stdout: "root:x:0:0:root:/root:/bin/sh\n"}
		rt.execSignal = make(chan struct{}, 10)

		svc := app.NewVMService(store, rt, &cni.NoopNetwork{},
			app.WithConfig(app.VMServiceConfig{
				DefaultImage:   "alpine:latest",
				DefaultRuntime: "io.containerd.runc.v2",
				Metrics: app.MetricsConfig{
					NodeExporterPath: "/opt/nexus/bin/node_exporter",
					ListenPort:       9100,
					Collectors:       []string{"cpu", "meminfo"},
				},
			}),
		)

		vm := &domain.VM{
			ID: "vm-1", Name: "test", State: domain.VMStateStopped,
		}
		store.vms[vm.ID] = vm
		rt.containers[vm.ID] = false

		if err := svc.StartVM(context.Background(), "vm-1"); err != nil {
			t.Fatalf("StartVM: %v", err)
		}

		// Wait for both background execs: node_exporter + SyncShell.
		if !rt.waitForExecs(2, 5*time.Second) {
			t.Fatal("timed out waiting for background exec calls")
		}

		if !rt.hasExecCmd("/usr/local/bin/node_exporter") {
			rt.mu.Lock()
			t.Errorf("expected node_exporter exec, got: %v", rt.allExecCmds)
			rt.mu.Unlock()
		}
	})

	t.Run("skips exec for init VMs (supervised by init system)", func(t *testing.T) {
		store := newMockStore()
		rt := newMockRuntime()
		rt.execResult = &domain.ExecResult{ExitCode: 0, Stdout: "root:x:0:0:root:/root:/bin/sh\n"}
		rt.execSignal = make(chan struct{}, 10)

		svc := app.NewVMService(store, rt, &cni.NoopNetwork{},
			app.WithConfig(app.VMServiceConfig{
				DefaultImage:   "alpine:latest",
				DefaultRuntime: "io.containerd.runc.v2",
				Metrics: app.MetricsConfig{
					NodeExporterPath: "/opt/nexus/bin/node_exporter",
					ListenPort:       9100,
					Collectors:       []string{"cpu"},
				},
			}),
		)

		vm := &domain.VM{
			ID: "vm-2", Name: "init-vm", State: domain.VMStateStopped,
			Init: true, TemplateID: "tpl-1",
		}
		store.vms[vm.ID] = vm
		rt.containers[vm.ID] = false

		if err := svc.StartVM(context.Background(), "vm-2"); err != nil {
			t.Fatalf("StartVM: %v", err)
		}

		// Only SyncShell runs (metrics skipped for init VMs).
		if !rt.waitForExecs(1, 5*time.Second) {
			t.Fatal("timed out waiting for SyncShell exec")
		}

		if rt.hasExecCmd("/usr/local/bin/node_exporter") {
			t.Error("init VM should not exec-start node_exporter (supervised by init)")
		}
	})

	t.Run("skips exec when metrics disabled", func(t *testing.T) {
		store := newMockStore()
		rt := newMockRuntime()
		rt.execResult = &domain.ExecResult{ExitCode: 0, Stdout: "root:x:0:0:root:/root:/bin/sh\n"}
		rt.execSignal = make(chan struct{}, 10)

		svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

		vm := &domain.VM{
			ID: "vm-3", Name: "no-metrics", State: domain.VMStateStopped,
		}
		store.vms[vm.ID] = vm
		rt.containers[vm.ID] = false

		if err := svc.StartVM(context.Background(), "vm-3"); err != nil {
			t.Fatalf("StartVM: %v", err)
		}

		// Only SyncShell runs (no metrics config).
		if !rt.waitForExecs(1, 5*time.Second) {
			t.Fatal("timed out waiting for SyncShell exec")
		}

		if rt.hasExecCmd("/usr/local/bin/node_exporter") {
			t.Error("exec should not start node_exporter when metrics disabled")
		}
	})
}

func TestInjectMetricsService(t *testing.T) {
	// This is an internal function test using the exported CreateVM path.
	// We verify the init script written contains the node_exporter service.
	store := newMockStore()
	rt := newMockRuntime()
	ts := newMockTemplateStore()
	ts.templates["tpl-alpine"] = &domain.Template{
		ID:     "tpl-alpine",
		Name:   "alpine-openrc",
		Distro: "alpine",
		Script: "#!/bin/sh\napk add --no-cache openrc\nexec /sbin/init",
	}

	svc := app.NewVMService(store, rt, &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{
			DefaultImage:   "alpine:latest",
			DefaultRuntime: "io.containerd.runc.v2",
			Metrics: app.MetricsConfig{
				NodeExporterPath: "/opt/nexus/bin/node_exporter",
				ListenPort:       9100,
				Collectors:       []string{"cpu", "meminfo"},
			},
		}),
		app.WithTemplateStore(ts),
	)

	_, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name:         "inject-test",
		Init:         true,
		TemplateName: "alpine-openrc",
	})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}

	// The init script path was captured by mockRuntime.
	if rt.initScript == "" {
		t.Fatal("expected init script to be set")
	}

	// Read the written script and verify it contains the service snippet.
	data, err := os.ReadFile(rt.initScript)
	if err != nil {
		t.Fatalf("read init script: %v", err)
	}
	script := string(data)
	if !strings.Contains(script, "/etc/init.d/node_exporter") {
		t.Error("expected OpenRC service file in init script")
	}
	if !strings.Contains(script, "rc-update add node_exporter") {
		t.Error("expected rc-update in init script")
	}
	if !strings.Contains(script, "--collector.cpu") {
		t.Error("expected collector flags in init script")
	}
}

func TestShutdown_StopsRunningVMs(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})
	ctx := context.Background()

	// Create two VMs: one running, one stopped.
	vm1, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "running-vm", Tags: []string{"agent"}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := svc.StartVM(ctx, vm1.ID); err != nil {
		t.Fatalf("start: %v", err)
	}

	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "stopped-vm", Tags: []string{"agent"}}); err != nil {
		t.Fatalf("create: %v", err)
	}

	rt.mu.Lock()
	rt.stopCalls = nil // reset after StartVM's implicit stop
	rt.mu.Unlock()

	svc.Shutdown(ctx)

	// Should have stopped the running VM only and updated its persisted state.
	rt.mu.Lock()
	stopCalls := append([]string(nil), rt.stopCalls...)
	rt.mu.Unlock()
	if len(stopCalls) != 1 {
		t.Fatalf("expected 1 stop call, got %d: %v", len(stopCalls), stopCalls)
	}
	if stopCalls[0] != vm1.ID {
		t.Errorf("stopped wrong VM: got %s, want %s", stopCalls[0], vm1.ID)
	}
	got, err := store.Get(ctx, vm1.ID)
	if err != nil {
		t.Fatalf("get vm1: %v", err)
	}
	if got.State != domain.VMStateStopped {
		t.Errorf("vm1 state = %s, want %s", got.State, domain.VMStateStopped)
	}
}

func TestShutdown_ContinuesAfterStopError(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})
	ctx := context.Background()

	vm1, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "fail-stop-vm", Tags: []string{"agent"}})
	if err != nil {
		t.Fatalf("create vm1: %v", err)
	}
	if err := svc.StartVM(ctx, vm1.ID); err != nil {
		t.Fatalf("start vm1: %v", err)
	}
	vm2, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "ok-stop-vm", Tags: []string{"agent"}})
	if err != nil {
		t.Fatalf("create vm2: %v", err)
	}
	if err := svc.StartVM(ctx, vm2.ID); err != nil {
		t.Fatalf("start vm2: %v", err)
	}

	rt.mu.Lock()
	rt.stopCalls = nil
	rt.stopErrs[vm1.ID] = errors.New("containerd stop failed")
	rt.mu.Unlock()

	svc.Shutdown(ctx)

	rt.mu.Lock()
	stopCalls := append([]string(nil), rt.stopCalls...)
	rt.mu.Unlock()
	if len(stopCalls) != 2 {
		t.Fatalf("expected 2 stop attempts, got %d: %v", len(stopCalls), stopCalls)
	}
	got1, _ := store.Get(ctx, vm1.ID)
	got2, _ := store.Get(ctx, vm2.ID)
	if got1.State != domain.VMStateRunning {
		t.Errorf("failed stop vm1 state = %s, want running", got1.State)
	}
	if got2.State != domain.VMStateStopped {
		t.Errorf("succeeded stop vm2 state = %s, want stopped", got2.State)
	}
}

func TestCreateVM_SetsHostname(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})

	vm, err := svc.CreateVM(context.Background(), domain.CreateVMParams{
		Name: "worker-alpha",
		Tags: []string{"agent"},
	})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	if rt.lastHostname != vm.Name {
		t.Errorf("hostname passed to runtime = %q, want %q", rt.lastHostname, vm.Name)
	}
}

func TestShutdown_StopsVMsInParallel(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})
	ctx := context.Background()

	const count = 3
	for i := range count {
		vm, err := svc.CreateVM(ctx, domain.CreateVMParams{
			Name: fmt.Sprintf("parallel-vm-%d", i),
			Tags: []string{"agent"},
		})
		if err != nil {
			t.Fatalf("create vm %d: %v", i, err)
		}
		if err := svc.StartVM(ctx, vm.ID); err != nil {
			t.Fatalf("start vm %d: %v", i, err)
		}
	}

	entered := make(chan struct{}, count)
	release := make(chan struct{})
	rt.mu.Lock()
	rt.stopCalls = nil
	rt.stopFn = func(ctx context.Context, _ string) error {
		entered <- struct{}{}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	rt.mu.Unlock()

	done := make(chan struct{})
	go func() {
		svc.Shutdown(ctx)
		close(done)
	}()

	// All 3 Stop calls must be in flight concurrently before any can return.
	deadline := time.After(2 * time.Second)
	for range count {
		select {
		case <-entered:
		case <-deadline:
			close(release)
			<-done
			t.Fatal("Shutdown did not execute VM stops in parallel")
		}
	}
	close(release)
	<-done
}

type fakeClusterSyncer struct {
	syncedVMs    []string
	deletedVMs   []string
	syncedDrives []string
}

func (f *fakeClusterSyncer) SyncVM(_ context.Context, vm *domain.VM) error {
	f.syncedVMs = append(f.syncedVMs, vm.NodeID+":"+vm.ID+":"+string(vm.State))
	return nil
}

func (f *fakeClusterSyncer) DeleteVM(_ context.Context, id string) error {
	f.deletedVMs = append(f.deletedVMs, id)
	return nil
}

func (f *fakeClusterSyncer) SyncDrive(_ context.Context, d *domain.Drive) error {
	f.syncedDrives = append(f.syncedDrives, d.NodeID+":"+d.ID)
	return nil
}

func (f *fakeClusterSyncer) DeleteDrive(_ context.Context, _ string) error { return nil }
func (f *fakeClusterSyncer) SyncNetwork(_ context.Context, _ *domain.VirtualNetwork) error {
	return nil
}
func (f *fakeClusterSyncer) DeleteNetwork(_ context.Context, _ string) error { return nil }

func TestVMService_ClusterSyncHooks(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	syncer := &fakeClusterSyncer{}

	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})
	svc.SetClusterSync(syncer, "node-a")

	ctx := context.Background()
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "synced-vm"})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	if vm.NodeID != "node-a" {
		t.Fatalf("vm.NodeID = %q, want node-a", vm.NodeID)
	}
	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatalf("StartVM: %v", err)
	}
	if err := svc.StopVM(ctx, vm.ID); err != nil {
		t.Fatalf("StopVM: %v", err)
	}
	if err := svc.DeleteVM(ctx, vm.ID); err != nil {
		t.Fatalf("DeleteVM: %v", err)
	}

	if len(syncer.syncedVMs) != 3 ||
		syncer.syncedVMs[0] != "node-a:"+vm.ID+":created" ||
		syncer.syncedVMs[1] != "node-a:"+vm.ID+":running" ||
		syncer.syncedVMs[2] != "node-a:"+vm.ID+":stopped" {
		t.Fatalf("syncedVMs = %v", syncer.syncedVMs)
	}
	if len(syncer.deletedVMs) != 1 || syncer.deletedVMs[0] != vm.ID {
		t.Fatalf("deletedVMs = %v", syncer.deletedVMs)
	}
}

func TestVMService_PolicyQuotasAndGPU(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{
		"nexus": [
			{"principals": ["agent-build"], "capabilities": ["vm:launch", "device:attach"], "limits": {"max_vms": 2, "max_cores": 6, "max_memory_gib": 16, "max_storage_gib": 10, "vm_device_classes": ["device"]}},
			{"principals": ["agent-gpu"], "capabilities": ["vm:launch", "device:attach"], "limits": {"max_vms": 2, "max_cores": 0, "max_memory_gib": 0, "max_storage_gib": 0, "job_device_classes": ["gpu"], "vm_device_classes": ["gpu", "device"]}}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}

	svc, _, rt, devStore := newSvcWithDevices()
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))

	ctx := auth.WithPrincipal(context.Background(), auth.Principal{
		Subject:    "agent-build",
		AuthMethod: "apikey",
	})

	// 1. Within quota: 4 cores, 8 GiB, 4 GiB root size -> succeeds and passes OCI resource limits.
	vm1, err := svc.CreateVM(ctx, domain.CreateVMParams{
		Name:      "build-1",
		Cores:     4,
		MemoryMiB: 8 << 10,
		RootSize:  4 << 30,
	})
	if err != nil {
		t.Fatalf("CreateVM build-1: %v", err)
	}
	if vm1.Owner != "agent-build" || vm1.Cores != 4 || vm1.MemoryMiB != 8<<10 {
		t.Fatalf("unexpected vm1 fields: %+v", vm1)
	}
	if rt.lastMemoryBytes != 8<<30 || rt.lastCPUQuota != 400000 || rt.lastCPUPeriod != 100000 {
		t.Fatalf("runtime resource limits = mem:%d quota:%d period:%d", rt.lastMemoryBytes, rt.lastCPUQuota, rt.lastCPUPeriod)
	}

	// 2. Exceeds max_cores (4 + 4 > 6) -> ErrForbidden.
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "build-over-cpu", Cores: 4, MemoryMiB: 4 << 10}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden on cores overflow, got %v", err)
	}

	// 3. Exceeds max_memory_gib (8 + 10 > 16) -> ErrForbidden.
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "build-over-mem", Cores: 1, MemoryMiB: 10 << 10}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden on memory overflow, got %v", err)
	}

	// 4. Exceeds max_storage_gib (4 + 8 > 10 GiB) -> ErrForbidden.
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{MemoryMiB: 512, Name: "build-over-disk", RootSize: 8 << 30}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden on storage overflow, got %v", err)
	}

	// 5. Second VM within all resource limits -> succeeds, then 3rd VM blocked by max_vms=2.
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "build-2", Cores: 2, MemoryMiB: 4 << 10, RootSize: 2 << 30}); err != nil {
		t.Fatalf("CreateVM build-2: %v", err)
	}
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{MemoryMiB: 512, Name: "build-3"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden on max_vms overflow, got %v", err)
	}

	// 6. GPU attachment denied for agent-build (gpu=false) and allowed for non-GPU device.
	devStore.devices["kfd-dev"] = &domain.Device{ID: "kfd-dev", Name: "kfd-dev", HostPath: "/dev/kfd"}
	devStore.devices["dri-dev"] = &domain.Device{ID: "dri-dev", Name: "dri-dev", HostPath: "/dev/dri/renderD128"}
	if err := svc.AttachDevice(ctx, "kfd-dev", vm1.ID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden attaching /dev/kfd, got %v", err)
	}
	if err := svc.AttachDevice(ctx, "dri-dev", vm1.ID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden attaching /dev/dri/renderD128, got %v", err)
	}

	// 7. agent-gpu can attach GPU devices.
	gpuCtx := auth.WithPrincipal(context.Background(), auth.Principal{
		Subject:    "agent-gpu",
		AuthMethod: "apikey",
	})
	gpuVM, err := svc.CreateVM(gpuCtx, domain.CreateVMParams{MemoryMiB: 512, Name: "gpu-vm"})
	if err != nil {
		t.Fatalf("CreateVM gpu-vm: %v", err)
	}
	if err := svc.AttachDevice(gpuCtx, "kfd-dev", gpuVM.ID); err != nil {
		t.Fatalf("expected gpu agent to attach /dev/kfd, got %v", err)
	}
}

func TestVMService_AggregateDriveStorageQuota(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{
		"nexus": [
			{"principals": ["agent-disk"], "capabilities": ["vm:launch", "drive:create"], "limits": {"max_storage_gib": 10}}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}

	svc, _, _, _, _, _, _ := newSvcFull()
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))

	ctx := auth.WithPrincipal(context.Background(), auth.Principal{
		Subject:    "agent-disk",
		AuthMethod: "apikey",
	})

	// Create 6 GiB drive -> succeeds and stamps owner.
	d1, err := svc.CreateDrive(ctx, domain.CreateDriveParams{
		Name:      "cache-1",
		Size:      "6G",
		MountPath: "/cache",
	})
	if err != nil {
		t.Fatalf("CreateDrive cache-1: %v", err)
	}
	if d1.Owner != "agent-disk" {
		t.Fatalf("drive owner = %q, want agent-disk", d1.Owner)
	}

	// 6G drive + 5G VM root = 11G > 10G -> ErrForbidden.
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm-too-big", RootSize: 5 << 30}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden when drive+VM > 10G, got %v", err)
	}

	// 6G drive + 3G VM root = 9G <= 10G -> succeeds.
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm-fits", RootSize: 3 << 30}); err != nil {
		t.Fatalf("CreateVM vm-fits: %v", err)
	}

	// 9G used + 2G drive = 11G > 10G -> ErrForbidden.
	if _, err := svc.CreateDrive(ctx, domain.CreateDriveParams{
		Name:      "cache-too-big",
		Size:      "2G",
		MountPath: "/cache2",
	}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden when aggregate drive exceeds quota, got %v", err)
	}
}

func TestVMService_PolicyTimeoutsAndReaper(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{
		"nexus": [
			{"principals": ["agent-reap"], "capabilities": ["vm:launch", "vm:exec", "drive:create"], "limits": {"max_idle_minutes": 1, "max_duration_minutes": 5}}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}

	svc, store, _, ds, _, _, _ := newSvcFull()
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))

	ctx := auth.WithPrincipal(context.Background(), auth.Principal{
		Subject:    "agent-reap",
		AuthMethod: "apikey",
	})

	// 1. Omitted or overly large timeouts are clamped to policy caps (60s / 300s).
	vmDefault, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm-default"})
	if err != nil {
		t.Fatalf("CreateVM vm-default: %v", err)
	}
	if vmDefault.IdleTimeoutSec != 60 || vmDefault.MaxDurationSec != 300 {
		t.Fatalf("clamped default timeouts = (%d, %d), want (60, 300)", vmDefault.IdleTimeoutSec, vmDefault.MaxDurationSec)
	}
	vmOver, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm-over", IdleTimeoutSec: 999, MaxDurationSec: 999})
	if err != nil {
		t.Fatalf("CreateVM vm-over: %v", err)
	}
	if vmOver.IdleTimeoutSec != 60 || vmOver.MaxDurationSec != 300 {
		t.Fatalf("clamped large timeouts = (%d, %d), want (60, 300)", vmOver.IdleTimeoutSec, vmOver.MaxDurationSec)
	}

	// 2. Idle reaper vs active ExecVM + drive detachment (drive preserved, not deleted).
	vmIdle, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm-idle", IdleTimeoutSec: 2, MaxDurationSec: 300})
	if err != nil {
		t.Fatalf("CreateVM vm-idle: %v", err)
	}
	vmActive, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm-active", IdleTimeoutSec: 2, MaxDurationSec: 5})
	if err != nil {
		t.Fatalf("CreateVM vm-active: %v", err)
	}
	drv, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "persist-cache", Size: "1G", MountPath: "/cache"})
	if err != nil {
		t.Fatalf("CreateDrive persist-cache: %v", err)
	}
	if err := svc.AttachDrive(ctx, drv.ID, vmIdle.ID); err != nil {
		t.Fatalf("AttachDrive: %v", err)
	}
	if err := svc.StartVM(ctx, vmIdle.ID); err != nil {
		t.Fatalf("StartVM vmIdle: %v", err)
	}
	if err := svc.StartVM(ctx, vmActive.ID); err != nil {
		t.Fatalf("StartVM vmActive: %v", err)
	}

	idleStartedAt := time.Now().UTC()
	time.Sleep(25 * time.Millisecond)
	if _, err := svc.ExecVM(ctx, vmActive.ID, []string{"true"}); err != nil {
		t.Fatalf("ExecVM vmActive: %v", err)
	}

	// At idleStartedAt + 2005ms: vmIdle is >= 2s idle (reaped), vmActive had ExecVM 25ms later (1980ms idle < 2s, kept alive).
	if reaped := svc.ReapExpiredVMs(context.Background(), idleStartedAt.Add(2005*time.Millisecond)); reaped != 1 {
		t.Fatalf("reaped idle count = %d, want 1", reaped)
	}
	if _, err := store.Get(context.Background(), vmIdle.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected vmIdle deleted, err=%v", err)
	}
	if _, err := store.Get(context.Background(), vmActive.ID); err != nil {
		t.Fatalf("expected vmActive preserved after ExecVM, err=%v", err)
	}
	// Attached persistent drive must still exist and be detached.
	gotDrive, err := ds.GetDrive(context.Background(), drv.ID)
	if err != nil {
		t.Fatalf("expected persistent drive preserved after reap, err=%v", err)
	}
	if gotDrive.PrimaryVMID() != "" {
		t.Fatalf("expected persistent drive detached, still attached to %q", gotDrive.PrimaryVMID())
	}

	// 3. MaxDurationSec reaps vmActive even with recent activity.
	if reaped := svc.ReapExpiredVMs(context.Background(), idleStartedAt.Add(6*time.Second)); reaped != 1 {
		t.Fatalf("reaped max_duration count = %d, want 1", reaped)
	}
	if _, err := store.Get(context.Background(), vmActive.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected vmActive reaped after max_duration, err=%v", err)
	}
}

func TestVMService_HostSharesAllowlistAndAutoAttach(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	store := newMockStore()
	rt := newMockRuntime()
	dns := newMockDNS()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{},
		app.WithDNS(dns),
		app.WithHostPathStat(statOK),
		app.WithConfig(app.VMServiceConfig{
			Metrics: app.MetricsConfig{
				NodeExporterPath: "/usr/bin/node_exporter",
			},
			HostShares: []domain.HostShare{
				{
					Name:          "ca-bundle",
					HostPath:      "/etc/ssl/certs/ca-certificates.crt",
					ContainerPath: "/etc/ssl/certs/ca-certificates.crt",
					AutoAttach:    true,
				},
				{
					Name:          "workfort-tools",
					HostPath:      "/srv/workfort-tools",
					ContainerPath: "/srv/workfort-tools",
					AutoAttach:    false,
				},
				{
					Name:          "dup-dest",
					HostPath:      "/srv/other-tools",
					ContainerPath: "/srv/workfort-tools",
					AutoAttach:    false,
				},
			},
		}),
	)

	// 1. Default CreateVM auto-attaches ca-bundle without clobbering node_exporter.
	vmAuto, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm-auto"})
	if err != nil {
		t.Fatalf("CreateVM vm-auto: %v", err)
	}
	if len(vmAuto.Shares) != 1 || vmAuto.Shares[0] != "ca-bundle" {
		t.Fatalf("vmAuto.Shares = %v, want [ca-bundle]", vmAuto.Shares)
	}
	var gotExporter, gotCA bool
	for _, m := range rt.lastMounts {
		switch m.ContainerPath {
		case "/usr/local/bin/node_exporter":
			gotExporter = true
		case "/etc/ssl/certs/ca-certificates.crt":
			gotCA = m.ReadOnly && m.NoSuid && m.NoDev && m.HostPath == "/etc/ssl/certs/ca-certificates.crt"
		}
	}
	if !gotExporter || !gotCA {
		t.Fatalf("expected node_exporter (%v) + ro/nosuid/nodev ca-bundle (%v), got mounts: %+v", gotExporter, gotCA, rt.lastMounts)
	}

	// 2. Explicit share attaches alongside auto_attach and re-attaches on StartVM.
	vmBoth, err := svc.CreateVM(ctx, domain.CreateVMParams{
		Name:   "vm-both",
		Shares: []string{"workfort-tools", "workfort-tools"},
	})
	if err != nil {
		t.Fatalf("CreateVM vm-both: %v", err)
	}
	if len(vmBoth.Shares) != 2 || vmBoth.Shares[0] != "ca-bundle" || vmBoth.Shares[1] != "workfort-tools" {
		t.Fatalf("vmBoth.Shares = %v, want [ca-bundle workfort-tools]", vmBoth.Shares)
	}
	if err := svc.StartVM(ctx, vmBoth.ID); err != nil {
		t.Fatalf("StartVM vmBoth: %v", err)
	}
	var startedTools bool
	for _, m := range rt.lastStartMounts {
		if m.ContainerPath == "/srv/workfort-tools" && m.HostPath == "/srv/workfort-tools" && m.ReadOnly && m.NoSuid && m.NoDev {
			startedTools = true
		}
	}
	if !startedTools {
		t.Fatalf("StartVM missing ro/nosuid/nodev workfort-tools mount: %+v", rt.lastStartMounts)
	}

	// 3. Unknown share name or raw host path must fail validation.
	for _, bad := range []string{"unknown-share", "/etc/shadow"} {
		if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm-bad", Shares: []string{bad}}); !errors.Is(err, domain.ErrValidation) {
			t.Fatalf("CreateVM(share=%q) err = %v, want ErrValidation", bad, err)
		}
	}

	// 4. ContainerPath collision must fail validation.
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm-dup", Shares: []string{"workfort-tools", "dup-dest"}}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("CreateVM(colliding shares) err = %v, want ErrValidation", err)
	}
}

func TestCreateVM_NonDefaultNetworkPassesGatewayToDNS(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	store := newMockStore()
	netStore := newFakeNetStore(store)
	rt := newMockRuntime()
	dns := newMockDNS()
	netDrv := &fakeNetworkDriver{}

	svc := app.NewVMService(store, rt, netDrv,
		app.WithDNS(dns),
		app.WithNetworkStore(netStore),
	)

	netRec, err := svc.CreateNetwork(ctx, domain.CreateNetworkParams{
		Name:      "custom-sbx",
		CIDR:      "10.89.1.0/24",
		Isolation: domain.NetworkIsolationSandbox,
	})
	if err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{
		Name:      "vm-custom-net",
		NetworkID: netRec.ID,
	})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}

	if vm.Gateway != "10.89.1.1" {
		t.Fatalf("vm.Gateway = %q, want 10.89.1.1", vm.Gateway)
	}
	if len(dns.ensuredGateways) != 1 || dns.ensuredGateways[0] != "10.89.1.1" {
		t.Fatalf("ensuredGateways = %v, want [10.89.1.1]", dns.ensuredGateways)
	}
	if got := dns.resolvGateways[vm.ID]; got != "10.89.1.1" {
		t.Fatalf("resolvGateways[%q] = %q, want 10.89.1.1", vm.ID, got)
	}
}

type recordingNetwork struct {
	mu           sync.Mutex
	setupConfigs []domain.SetupConfig
	teardowns    []string
	setupFn      func(id string, seq int, cfg domain.SetupConfig) *domain.NetworkInfo
}

func (n *recordingNetwork) Setup(_ context.Context, id string, opts ...domain.SetupOpt) (*domain.NetworkInfo, error) {
	var cfg domain.SetupConfig
	for _, o := range opts {
		o(&cfg)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	seq := len(n.setupConfigs)
	n.setupConfigs = append(n.setupConfigs, cfg)
	if n.setupFn != nil {
		return n.setupFn(id, seq, cfg), nil
	}
	return &domain.NetworkInfo{
		IP:        "10.89.1.10",
		Gateway:   "10.89.1.1",
		NetNSPath: fmt.Sprintf("/tmp/netns/%s-%d", id, seq),
	}, nil
}

func (n *recordingNetwork) Teardown(_ context.Context, id string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.teardowns = append(n.teardowns, id)
	return nil
}

func (n *recordingNetwork) DeleteBridge(_ context.Context, _, _ string) error  { return nil }
func (n *recordingNetwork) ResetNetwork(_ context.Context) error               { return nil }
func (n *recordingNetwork) EnsureForwarding(_ context.Context, _ string) error { return nil }
func (n *recordingNetwork) ConfigChanged() bool                                { return false }
func (n *recordingNetwork) SaveConfigHash() error                              { return nil }

func TestStartVM_KataRebuildsNetNSOnRestart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	store := newMockStore()
	netStore := newFakeNetStore(store)
	rt := newMockRuntime()
	dns := newMockDNS()
	netDrv := &recordingNetwork{}

	svc := app.NewVMService(store, rt, netDrv,
		app.WithDNS(dns),
		app.WithNetworkStore(netStore),
	)

	customNet, err := svc.CreateNetwork(ctx, domain.CreateNetworkParams{
		Name:      "kata-vpc",
		CIDR:      "10.89.5.0/24",
		Isolation: domain.NetworkIsolationSandbox,
	})
	if err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	kataVM, err := svc.CreateVM(ctx, domain.CreateVMParams{
		Name:      "kata-worker",
		Runtime:   "io.containerd.kata.v2",
		NetworkID: customNet.ID,
	})
	if err != nil {
		t.Fatalf("CreateVM kata: %v", err)
	}

	if err := svc.StartVM(ctx, kataVM.ID); err != nil {
		t.Fatalf("first StartVM kata: %v", err)
	}
	if err := svc.StopVM(ctx, kataVM.ID); err != nil {
		t.Fatalf("StopVM kata: %v", err)
	}
	if err := svc.StartVM(ctx, kataVM.ID); err != nil {
		t.Fatalf("second StartVM kata: %v", err)
	}

	netDrv.mu.Lock()
	if len(netDrv.teardowns) != 2 || netDrv.teardowns[0] != kataVM.ID || netDrv.teardowns[1] != kataVM.ID {
		netDrv.mu.Unlock()
		t.Fatalf("kata teardowns = %v, want [%s %s]", netDrv.teardowns, kataVM.ID, kataVM.ID)
	}
	if len(netDrv.setupConfigs) != 3 {
		netDrv.mu.Unlock()
		t.Fatalf("kata setups = %d, want 3 (create + 2 starts)", len(netDrv.setupConfigs))
	}
	restartCfg := netDrv.setupConfigs[2]
	netDrv.mu.Unlock()

	if restartCfg.NetworkID != customNet.ID || restartCfg.BridgeName != customNet.BridgeName || restartCfg.Subnet != customNet.CIDR {
		t.Fatalf("restart setup cfg = %+v, want network (%s, %s, %s)", restartCfg, customNet.ID, customNet.BridgeName, customNet.CIDR)
	}
	if restartCfg.PreferredIP != "10.89.1.10" {
		t.Fatalf("restart PreferredIP = %q, want 10.89.1.10", restartCfg.PreferredIP)
	}
	if wantNetNS := fmt.Sprintf("/tmp/netns/%s-2", kataVM.ID); rt.lastStartNetNS != wantNetNS {
		t.Fatalf("runtime.Start NetNS = %q, want %q", rt.lastStartNetNS, wantNetNS)
	}

	// Non-Kata (runc) VMs must not tear down or rebuild netns on StartVM.
	runcVM, err := svc.CreateVM(ctx, domain.CreateVMParams{
		Name:    "runc-worker",
		Runtime: "io.containerd.runc.v2",
	})
	if err != nil {
		t.Fatalf("CreateVM runc: %v", err)
	}
	if err := svc.StartVM(ctx, runcVM.ID); err != nil {
		t.Fatalf("StartVM runc: %v", err)
	}
	netDrv.mu.Lock()
	teardownsAfterRunc := len(netDrv.teardowns)
	netDrv.mu.Unlock()
	if teardownsAfterRunc != 2 {
		t.Fatalf("runc StartVM triggered netns teardown (%d != 2)", teardownsAfterRunc)
	}
}

func TestStartVM_KataNetNSRebuildUpdatesIPAndDNS(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	store := newMockStore()
	rt := newMockRuntime()
	dns := newMockDNS()
	netDrv := &recordingNetwork{
		setupFn: func(id string, seq int, _ domain.SetupConfig) *domain.NetworkInfo {
			return &domain.NetworkInfo{
				IP:        fmt.Sprintf("10.88.0.%d", 10+seq),
				Gateway:   "10.88.0.1",
				NetNSPath: fmt.Sprintf("/tmp/netns/%s-%d", id, seq),
			}
		},
	}

	svc := app.NewVMService(store, rt, netDrv, app.WithDNS(dns))
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{
		Name:    "kata-ip-change",
		Runtime: "io.containerd.kata.v2",
	})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	if vm.IP != "10.88.0.10" {
		t.Fatalf("initial IP = %q, want 10.88.0.10", vm.IP)
	}

	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatalf("StartVM: %v", err)
	}

	got, err := store.Get(ctx, vm.ID)
	if err != nil {
		t.Fatalf("store.Get: %v", err)
	}
	if got.IP != "10.88.0.11" {
		t.Fatalf("updated store IP = %q, want 10.88.0.11", got.IP)
	}
	if wantNetNS := fmt.Sprintf("/tmp/netns/%s-1", vm.ID); got.NetNSPath != wantNetNS {
		t.Fatalf("updated store NetNSPath = %q, want %q", got.NetNSPath, wantNetNS)
	}
	if dns.records[vm.Name] != "10.88.0.11" {
		t.Fatalf("dns record = %q, want 10.88.0.11", dns.records[vm.Name])
	}
}

func TestDetachDrive_StopsLingeringTaskAndRollsBackOnError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	store := newMockStore()
	driveStore := newMockDriveStore()
	storage := newMockStorage()
	rt := newMockRuntime()

	svc := app.NewVMService(store, rt, &cni.NoopNetwork{},
		app.WithStorage(driveStore, storage),
	)

	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "detach-vm"})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{
		Name:      "data-vol",
		Size:      "1G",
		MountPath: "/data",
	})
	if err != nil {
		t.Fatalf("CreateDrive: %v", err)
	}
	if err := svc.AttachDrive(ctx, d.ID, vm.ID); err != nil {
		t.Fatalf("AttachDrive: %v", err)
	}

	rt.mu.Lock()
	rt.opOrder = nil
	rt.mu.Unlock()

	if err := svc.DetachDrive(ctx, d.ID); err != nil {
		t.Fatalf("DetachDrive: %v", err)
	}
	rt.mu.Lock()
	ops := append([]string(nil), rt.opOrder...)
	rt.mu.Unlock()
	if len(ops) != 2 || ops[0] != "stop" || ops[1] != "recreate" {
		t.Fatalf("DetachDrive lifecycle order = %v, want [stop recreate]", ops)
	}

	// Re-attach and verify DetachDrive rolls back AttachDrive if recreateContainer fails.
	if err := svc.AttachDrive(ctx, d.ID, vm.ID); err != nil {
		t.Fatalf("re-AttachDrive: %v", err)
	}
	rt.mu.Lock()
	rt.createErr = errors.New("boom create")
	rt.mu.Unlock()

	if err := svc.DetachDrive(ctx, d.ID); err == nil {
		t.Fatal("expected DetachDrive error when recreate fails")
	}
	gotDrive, err := driveStore.GetDrive(ctx, d.ID)
	if err != nil {
		t.Fatalf("GetDrive: %v", err)
	}
	if gotDrive.PrimaryVMID() != vm.ID {
		t.Fatalf("drive VMID after rollback = %q, want %q", gotDrive.PrimaryVMID(), vm.ID)
	}
}

func TestShutdown_DetachOnShutdownLeavesVMsRunning(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{}, app.WithConfig(app.VMServiceConfig{
		DetachOnShutdown: true,
	}))
	ctx := context.Background()

	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "detached-vm"})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatalf("StartVM: %v", err)
	}

	rt.mu.Lock()
	rt.stopCalls = nil
	rt.mu.Unlock()

	svc.Shutdown(ctx)

	rt.mu.Lock()
	stops := append([]string(nil), rt.stopCalls...)
	stillRunning := rt.containers[vm.ID]
	rt.mu.Unlock()
	if len(stops) != 0 {
		t.Fatalf("expected 0 stop calls with DetachOnShutdown=true, got %v", stops)
	}
	if !stillRunning {
		t.Fatal("expected mock container task to remain running")
	}
	got, err := store.Get(ctx, vm.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != domain.VMStateRunning {
		t.Fatalf("vm state = %q, want running", got.State)
	}
}

func TestVMService_HostSharesWritableOptIn(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{},
		app.WithHostPathStat(statOK),
		app.WithConfig(app.VMServiceConfig{
			HostShares: []domain.HostShare{
				{
					Name:          "ro-takes",
					HostPath:      "/srv/media/takes",
					ContainerPath: "/media/takes",
				},
				{
					Name:          "rw-tts",
					HostPath:      "/srv/media/audio/tts",
					ContainerPath: "/media/tts",
					Writable:      true,
				},
			},
		}),
	)

	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{
		Name:   "media-vm",
		Shares: []string{"ro-takes", "rw-tts"},
	})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}

	checkMounts := func(stage string, mounts []domain.Mount) {
		t.Helper()
		var gotRO, gotRW bool
		for _, m := range mounts {
			switch m.ContainerPath {
			case "/media/takes":
				gotRO = m.ReadOnly && m.NoSuid && m.NoDev
			case "/media/tts":
				gotRW = !m.ReadOnly && m.NoSuid && m.NoDev
			}
		}
		if !gotRO || !gotRW {
			t.Fatalf("%s mounts = %+v, want ro-takes(ro,nosuid,nodev) and rw-tts(rw,nosuid,nodev)", stage, mounts)
		}
	}
	checkMounts("CreateVM", rt.lastMounts)

	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatalf("StartVM: %v", err)
	}
	checkMounts("StartVM", rt.lastStartMounts)
}

func TestVMService_DoNotReapPersistentSubCeiling(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{
		"nexus": [
			{"principals": ["agent-lead"], "capabilities": ["vm:launch", "vm:exec"], "limits": {
				"max_cores": 8, "max_memory_gib": 8, "max_idle_minutes": 30, "max_duration_minutes": 1440,
				"allow_do_not_reap": true, "max_persistent_vms": 1, "max_persistent_cores": 2, "max_persistent_memory_gib": 2
			}},
			{"principals": ["agent-worker"], "capabilities": ["vm:launch", "vm:exec"], "limits": {"max_idle_minutes": 30, "max_duration_minutes": 1440}}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	svc, store, _, _, _, _, _ := newSvcFull()
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
	lead := auth.WithPrincipal(context.Background(), auth.Principal{Subject: "agent-lead", AuthMethod: "apikey"})
	worker := auth.WithPrincipal(context.Background(), auth.Principal{Subject: "agent-worker", AuthMethod: "apikey"})
	tag := []string{domain.TagDoNotReap}

	// Over the persistent per-aggregate size: refused on create.
	if _, err := svc.CreateVM(lead, domain.CreateVMParams{Name: "big-persist", Tags: tag, Cores: 4, MemoryMiB: 4 << 10}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("4c/4GiB do-not-reap create: want ErrForbidden, got %v", err)
	}
	// Within the sub-ceiling: allowed, timeouts still clamped to policy caps.
	persist, err := svc.CreateVM(lead, domain.CreateVMParams{Name: "persist", Tags: tag, Cores: 2, MemoryMiB: 2 << 10})
	if err != nil {
		t.Fatalf("2c/2GiB do-not-reap create: %v", err)
	}
	if persist.IdleTimeoutSec != 1800 || persist.MaxDurationSec != 86400 {
		t.Fatalf("persistent timeouts = (%d, %d), want (1800, 86400)", persist.IdleTimeoutSec, persist.MaxDurationSec)
	}
	// Second persistent VM exceeds max_persistent_vms.
	if _, err := svc.CreateVM(lead, domain.CreateVMParams{Name: "persist2", Tags: tag, Cores: 1, MemoryMiB: 1 << 10}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("second do-not-reap create: want ErrForbidden, got %v", err)
	}

	// An ephemeral 4c/4GiB worker can't opt out of reaping after creation.
	eph, err := svc.CreateVM(lead, domain.CreateVMParams{Name: "eph", Cores: 4, MemoryMiB: 4 << 10})
	if err != nil {
		t.Fatalf("ephemeral create: %v", err)
	}
	if _, err := svc.SetTags(lead, eph.ID, []string{"x", domain.TagDoNotReap}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("SetTags do-not-reap on 4c/4GiB: want ErrForbidden, got %v", err)
	}
	// Re-setting tags on the already-persistent VM is fine.
	if _, err := svc.SetTags(lead, persist.ID, []string{domain.TagDoNotReap, "lead"}); err != nil {
		t.Fatalf("SetTags on existing persistent VM: %v", err)
	}
	// A principal whose policy doesn't allow do-not-reap is refused on both paths.
	if _, err := svc.CreateVM(worker, domain.CreateVMParams{Name: "w-persist", Tags: tag}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("worker do-not-reap create: want ErrForbidden, got %v", err)
	}
	wvm, err := svc.CreateVM(worker, domain.CreateVMParams{Name: "w-eph"})
	if err != nil {
		t.Fatalf("worker ephemeral create: %v", err)
	}
	if _, err := svc.SetTags(worker, wvm.ID, tag); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("worker SetTags do-not-reap: want ErrForbidden, got %v", err)
	}
	// Loopback (trusted local admin) bypasses the policy.
	loop := auth.WithPrincipal(context.Background(), auth.Principal{Subject: "loopback", AuthMethod: "loopback"})
	if _, err := svc.SetTags(loop, wvm.ID, tag); err != nil {
		t.Fatalf("loopback SetTags do-not-reap: %v", err)
	}
	if _, err := svc.SetTags(loop, wvm.ID, nil); err != nil {
		t.Fatalf("loopback clear tags: %v", err)
	}

	// Reaper: persistent VM survives past idle and max-duration; ephemeral does not.
	for _, id := range []string{persist.ID, eph.ID} {
		if err := svc.StartVM(lead, id); err != nil {
			t.Fatalf("StartVM %s: %v", id, err)
		}
	}
	if reaped := svc.ReapExpiredVMs(context.Background(), time.Now().UTC().Add(25*time.Hour)); reaped != 1 {
		t.Fatalf("reaped = %d, want 1 (ephemeral only)", reaped)
	}
	if _, err := store.Get(context.Background(), persist.ID); err != nil {
		t.Fatalf("persistent VM reaped: %v", err)
	}
	if _, err := store.Get(context.Background(), eph.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("ephemeral VM not reaped, err=%v", err)
	}
}

func statOK(string) (os.FileInfo, error) { return nil, nil }

func newShareSvc(stat func(string) (os.FileInfo, error), shares ...domain.HostShare) (*app.VMService, *mockStore, *mockRuntime) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{},
		app.WithHostPathStat(stat),
		app.WithConfig(app.VMServiceConfig{HostShares: shares}))
	return svc, store, rt
}

func TestVMService_HostShareNesting(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	shares := []domain.HostShare{
		{Name: "ro-outer", HostPath: "/srv/a", ContainerPath: "/run/x"},
		{Name: "inner", HostPath: "/srv/b", ContainerPath: "/run/x/sub"},
		{Name: "rw-outer", HostPath: "/srv/c", ContainerPath: "/run/y", Writable: true},
		{Name: "rw-inner", HostPath: "/srv/d", ContainerPath: "/run/y/sub"},
		{Name: "lookalike", HostPath: "/srv/e", ContainerPath: "/run/xy"},
		{Name: "sibling", HostPath: "/srv/f", ContainerPath: "/run/z"},
	}
	svc, _, _ := newShareSvc(statOK, shares...)

	_, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "nested-ro", Shares: []string{"ro-outer", "inner"}})
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("nested under read-only: err = %v, want ErrValidation", err)
	}
	for _, want := range []string{"ro-outer", "inner", "/run/x", "/run/x/sub"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err %q does not name %q", err, want)
		}
	}

	for i, ok := range [][]string{
		{"rw-outer", "rw-inner"},
		{"ro-outer", "lookalike"},
		{"ro-outer", "sibling"},
	} {
		if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: fmt.Sprintf("ok-%d", i), Shares: ok}); err != nil {
			t.Errorf("CreateVM(%v): %v", ok, err)
		}
	}
}

func TestVMService_HostShareNestingAutoAttach(t *testing.T) {
	t.Parallel()
	svc, _, _ := newShareSvc(statOK,
		domain.HostShare{Name: "auto", HostPath: "/srv/a", ContainerPath: "/run/x", AutoAttach: true},
		domain.HostShare{Name: "inner", HostPath: "/srv/b", ContainerPath: "/run/x/sub"},
	)
	if _, err := svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "vm", Shares: []string{"inner"}}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("nested under auto_attach read-only share: err = %v, want ErrValidation", err)
	}
}

func TestVMService_StartRejectsNestedSharesFromOlderVM(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	svc, store, rt := newShareSvc(statOK,
		domain.HostShare{Name: "outer", HostPath: "/srv/a", ContainerPath: "/run/x"},
		domain.HostShare{Name: "inner", HostPath: "/srv/b", ContainerPath: "/run/x/sub"},
	)
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "old"})
	if err != nil {
		t.Fatal(err)
	}
	// A VM stored before the nesting check existed.
	store.mu.Lock()
	store.vms[vm.ID].Shares = []string{"outer", "inner"}
	store.mu.Unlock()

	if err := svc.StartVM(ctx, vm.ID); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("StartVM: err = %v, want ErrValidation", err)
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if slices.Contains(rt.opOrder, "start") {
		t.Fatalf("runtime started despite nested read-only shares: %v", rt.opOrder)
	}
}

func TestVMService_StartRejectsMissingHostPath(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var statted []string
	svc, _, _ := newShareSvc(func(p string) (os.FileInfo, error) {
		statted = append(statted, p)
		return nil, fs.ErrNotExist
	}, domain.HostShare{Name: "data", HostPath: "/srv/data", ContainerPath: "/data"})
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm", Shares: []string{"data"}})
	if err != nil {
		t.Fatal(err)
	}
	err = svc.StartVM(ctx, vm.ID)
	if !errors.Is(err, domain.ErrValidation) || !strings.Contains(err.Error(), `host share "data" host_path "/srv/data" does not exist`) {
		t.Fatalf("StartVM: err = %v, want ErrValidation naming the missing host_path", err)
	}
	if !slices.Equal(statted, []string{"/srv/data"}) {
		t.Fatalf("statted %v, want [/srv/data]", statted)
	}
}

func TestVMService_StartIgnoresUnstattableHostPath(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	svc, _, rt := newShareSvc(func(string) (os.FileInfo, error) {
		return nil, os.ErrPermission
	}, domain.HostShare{Name: "data", HostPath: "/srv/data", ContainerPath: "/data"})
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm", Shares: []string{"data"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatalf("StartVM: err = %v, want nil when host_path stat is denied", err)
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if !slices.Contains(rt.opOrder, "start") {
		t.Fatalf("runtime not started: %v", rt.opOrder)
	}
}

func TestVMService_StartRuntimeFailureIsMarked(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := newMockStore()
	rt := &failingStartRuntime{newMockRuntime()}
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm"})
	if err != nil {
		t.Fatal(err)
	}
	err = svc.StartVM(ctx, vm.ID)
	if !errors.Is(err, domain.ErrRuntimeFailed) || !strings.Contains(err.Error(), "Read-only file system") {
		t.Fatalf("StartVM: err = %v, want ErrRuntimeFailed with the runtime's message", err)
	}
}

type failingStartRuntime struct{ *mockRuntime }

func (*failingStartRuntime) Start(context.Context, string, ...domain.CreateOpt) error {
	return errors.New("agent create container: Read-only file system (os error 30)")
}

func TestVMService_AttachPredefinedDevice(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{
		"nexus": [
			{"principals": ["agent-attach"], "capabilities": ["vm:launch", "device:attach"], "limits": {"vm_device_classes": ["device"]}}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	svc, _, _, devStore := newSvcWithDevices()
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
	ctx := auth.WithPrincipal(context.Background(), auth.Principal{Subject: "agent-attach", AuthMethod: "apikey"})
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{MemoryMiB: 512, Name: "attach-vm"})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	// device:attach attaches a device a node admin defined.
	devStore.devices["null-dev"] = &domain.Device{ID: "null-dev", Name: "null-dev", HostPath: "/dev/null"}
	if err := svc.AttachDevice(ctx, "null-dev", vm.ID); err != nil {
		t.Fatalf("attach predefined device: %v", err)
	}
	// A dangerous mapping defined before the guard is not attached.
	devStore.devices["mem-dev"] = &domain.Device{ID: "mem-dev", Name: "mem-dev", HostPath: "/dev/mem"}
	if err := svc.AttachDevice(ctx, "mem-dev", vm.ID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("attach /dev/mem: err = %v, want ErrForbidden", err)
	}
	// device:attach alone does not define devices.
	if _, err := svc.CreateDevice(ctx, domain.CreateDeviceParams{Name: "n", HostPath: "/dev/null", ContainerPath: "/dev/x", Permissions: "rw"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("CreateDevice with device:attach: err = %v, want ErrForbidden", err)
	}
}
