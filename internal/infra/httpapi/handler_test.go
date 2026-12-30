// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/containerd"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/internal/protosample"
)

// --- mock VMStore ---

type mockStore struct {
	mu     sync.RWMutex
	vms    map[string]*domain.VM
	drives map[string]*domain.Drive
}

func newMockStore() *mockStore {
	return &mockStore{
		vms:    make(map[string]*domain.VM),
		drives: make(map[string]*domain.Drive),
	}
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

func (m *mockStore) List(_ context.Context, filter domain.VMFilter) ([]*domain.VM, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var result []*domain.VM
	for _, vm := range m.vms {
		if len(filter.Tags) > 0 && !matchTags(vm.Tags, filter.Tags) {
			continue
		}
		result = append(result, cloneMockVM(vm))
	}
	return result, nil
}

func matchTags(vmTags, filterTags []string) bool {
	tagSet := make(map[string]bool, len(vmTags))
	for _, t := range vmTags {
		tagSet[t] = true
	}
	for _, t := range filterTags {
		if tagSet[t] {
			return true
		}
	}
	return false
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

func (m *mockStore) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.vms, id)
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

func (m *mockStore) UpdateImage(_ context.Context, _, _, _ string) error { return nil }

func (m *mockStore) UpdateImageAndRoot(_ context.Context, id, image, templateID string, allowRoot bool, allowRootReason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return domain.ErrNotFound
	}
	vm.Image, vm.TemplateID, vm.AllowRoot, vm.AllowRootReason = image, templateID, allowRoot, allowRootReason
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

func (m *mockStore) Resolve(_ context.Context, ref string) (*domain.VM, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if vm, ok := m.vms[ref]; ok {
		return cloneMockVM(vm), nil
	}
	for _, vm := range m.vms {
		if vm.Name == ref {
			return cloneMockVM(vm), nil
		}
	}
	return nil, domain.ErrNotFound
}

// --- domain.DriveStore methods ---

func (m *mockStore) CreateDrive(_ context.Context, d *domain.Drive) error {
	if _, ok := m.drives[d.ID]; ok {
		return domain.ErrAlreadyExists
	}
	for _, existing := range m.drives {
		if existing.Name == d.Name {
			return domain.ErrAlreadyExists
		}
	}
	cp := *d
	m.drives[d.ID] = &cp
	return nil
}

func (m *mockStore) GetDrive(_ context.Context, id string) (*domain.Drive, error) {
	d, ok := m.drives[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *d
	return &cp, nil
}

func (m *mockStore) GetDriveByName(_ context.Context, name string) (*domain.Drive, error) {
	for _, d := range m.drives {
		if d.Name == name {
			cp := *d
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (m *mockStore) ResolveDrive(ctx context.Context, ref string) (*domain.Drive, error) {
	if d, err := m.GetDrive(ctx, ref); err == nil {
		return d, nil
	}
	return m.GetDriveByName(ctx, ref)
}

func (m *mockStore) ListDrives(_ context.Context) ([]*domain.Drive, error) {
	out := make([]*domain.Drive, 0, len(m.drives))
	for _, d := range m.drives {
		cp := *d
		out = append(out, &cp)
	}
	return out, nil
}

func (m *mockStore) AttachDrive(_ context.Context, driveID, vmID string, readOnly bool) error {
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

func (m *mockStore) DetachDrive(_ context.Context, driveID, vmID string) error {
	d, ok := m.drives[driveID]
	if !ok {
		return domain.ErrNotFound
	}
	d.Attachments = withoutAttachment(d.Attachments, vmID)
	return nil
}

func (m *mockStore) DetachAllDrives(_ context.Context, vmID string) error {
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

func (m *mockStore) GetDrivesByVM(_ context.Context, vmID string) ([]*domain.Drive, error) {
	var out []*domain.Drive
	for _, d := range m.drives {
		if _, ok := d.Attachment(vmID); ok {
			cp := *d
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (m *mockStore) DeleteDrive(_ context.Context, id string) error {
	if _, ok := m.drives[id]; !ok {
		return domain.ErrNotFound
	}
	delete(m.drives, id)
	return nil
}

func (m *mockStore) UpdateDriveTier(_ context.Context, id string, tier domain.DriveTier, updatedAt time.Time) error {
	d, ok := m.drives[id]
	if !ok {
		return domain.ErrNotFound
	}
	d.Tier, d.TierUpdatedAt = tier, &updatedAt
	return nil
}

func (m *mockStore) UpdateDriveSize(_ context.Context, id string, size uint64) error {
	d, ok := m.drives[id]
	if !ok {
		return domain.ErrNotFound
	}
	d.SizeBytes = size
	return nil
}

func (m *mockStore) UpdateDrivePinHot(_ context.Context, id string, pinHot bool) error {
	d, ok := m.drives[id]
	if !ok {
		return domain.ErrNotFound
	}
	d.PinHot = pinHot
	return nil
}

func (m *mockStore) UpdateDriveCredentialCustody(_ context.Context, id string, protected bool, vmID string) error {
	d, ok := m.drives[id]
	if !ok {
		return domain.ErrNotFound
	}
	d.CredentialProtected, d.CredentialVMID = protected, vmID
	return nil
}

func (m *mockStore) UpdateDriveOwner(_ context.Context, id, owner string, tags []string) error {
	d, ok := m.drives[id]
	if !ok {
		return domain.ErrNotFound
	}
	d.Owner, d.Tags = owner, append([]string(nil), tags...)
	return nil
}

// --- mock Runtime ---

type mockRuntime struct {
	containers map[string]bool
}

func newMockRuntime() *mockRuntime {
	return &mockRuntime{containers: make(map[string]bool)}
}

func (m *mockRuntime) Create(_ context.Context, id, image, runtime string, opts ...domain.CreateOpt) error {
	var cfg domain.CreateConfig
	for _, o := range opts {
		o(&cfg)
	}
	// rootImage runs as root: refused like the containerd runtime does.
	if image == rootImage && cfg.User == "" && cfg.RootPolicy != nil && !cfg.RootPolicy.Allow && cfg.RootPolicy.Enforce {
		return fmt.Errorf("image %s runs as root: %w", image, domain.ErrForbidden)
	}
	m.containers[id] = false
	return nil
}

const rootImage = "example/root"

func (m *mockRuntime) Start(_ context.Context, id string, _ ...domain.CreateOpt) error {
	m.containers[id] = true
	return nil
}

func (m *mockRuntime) Stop(_ context.Context, id string, _ ...domain.StopOpt) error {
	m.containers[id] = false
	return nil
}

func (m *mockRuntime) CheckCreate(context.Context, string, string, string, ...domain.CreateOpt) error {
	return nil
}

func (m *mockRuntime) Recreate(ctx context.Context, id, image, runtime string, opts ...domain.CreateOpt) error {
	return m.Create(ctx, id, image, runtime, opts...)
}

func (m *mockRuntime) Delete(_ context.Context, id string) error {
	delete(m.containers, id)
	return nil
}

func (m *mockRuntime) Exec(_ context.Context, id string, cmd []string) (*domain.ExecResult, error) {
	return &domain.ExecResult{ExitCode: 0, Stdout: "ok\n"}, nil
}

func (m *mockRuntime) ExecStream(_ context.Context, id string, cmd []string, stdout, stderr io.Writer) (int, error) {
	stdout.Write([]byte("ok\n")) //nolint:errcheck
	return 0, nil
}

func (m *mockRuntime) SetSnapshotQuota(_ context.Context, _ string, _ int64) error {
	return nil
}

func (m *mockRuntime) DetectDistro(_ context.Context, _ string) (string, error) {
	return "alpine", nil
}

func (m *mockRuntime) ExportImage(_ context.Context, _ string, w io.Writer) error {
	_, err := w.Write([]byte("mock-image-data"))
	return err
}

func (m *mockRuntime) ImportImage(_ context.Context, r io.Reader) (string, error) {
	io.ReadAll(r) //nolint:errcheck
	return "imported:latest", nil
}

func (m *mockRuntime) ExecStreamWithOptions(ctx context.Context, id string, opts domain.ExecStreamOptions, stdout, stderr io.Writer) (domain.ExecStreamResult, error) {
	code, err := m.ExecStream(ctx, id, opts.Cmd, stdout, stderr)
	return domain.ExecStreamResult{ExitCode: code}, err
}

func (m *mockRuntime) ExecConsole(_ context.Context, _ string, _ []string, _, _ uint16) (*domain.ConsoleSession, error) {
	return nil, errors.New("not supported in mock")
}

func (m *mockRuntime) WatchExits(_ context.Context, _ func(domain.ExitEvent)) error {
	return nil
}

func (m *mockRuntime) SnapshotRootfs(_ context.Context, _, _ string) error {
	return nil
}

func (m *mockRuntime) CheckCloneRootfs(context.Context, string) error { return nil }

func (m *mockRuntime) RestoreRootfs(_ context.Context, _, _ string) error {
	return nil
}

func (m *mockRuntime) DeleteRootfsSnapshot(_ context.Context, _ string) error {
	return nil
}

func (m *mockRuntime) CleanupRootfsSnapshots(_ context.Context, _ string) error {
	return nil
}

func (m *mockRuntime) TaskRunning(_ context.Context, id string) (bool, error) {
	return m.containers[id], nil
}

// --- test helpers ---

func setupHandler(opts ...func(*app.VMService)) http.Handler {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{}, opts...)
	health := app.NewHealthService()
	health.Start(context.Background())
	return httpapi.NewHandler(svc, health)
}

// setupHandlerWithStorage returns a handler whose VMService has the
// drive-storage path wired (so /v1/drives/clone is routable). The
// storage backend is an in-test fake that mirrors the unit-test
// fakeStorage; the drive store is mockStore (extended above).
func setupHandlerWithStorage(t *testing.T) (http.Handler, *app.VMService, *mockStore) {
	t.Helper()
	store := newMockStore()
	rt := newMockRuntime()
	fs := newHandlerFakeStorage()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{},
		app.WithStorage(store, fs))
	health := app.NewHealthService()
	health.Start(context.Background())
	return httpapi.NewHandler(svc, health), svc, store
}

func newHandlerFakeStorage() *handlerFakeStorage {
	return &handlerFakeStorage{
		volumes:   map[string]bool{},
		snapshots: map[string]string{},
	}
}

// handlerFakeStorage is a minimal in-memory domain.Storage. It mirrors
// the unit-test fakeStorage in internal/app/drive_clone_test.go but
// lives here so the httpapi package has no dependency on the app-test
// package.
type handlerFakeStorage struct {
	volumes   map[string]bool
	snapshots map[string]string
}

func (s *handlerFakeStorage) CreateVolume(_ context.Context, name string, _ uint64) (string, error) {
	s.volumes[name] = true
	return "/fake/" + name, nil
}
func (s *handlerFakeStorage) DeleteVolume(_ context.Context, name string) error {
	delete(s.volumes, name)
	return nil
}
func (s *handlerFakeStorage) VolumePath(name string) string                        { return "/fake/" + name }
func (s *handlerFakeStorage) SetVolumeQuota(context.Context, string, uint64) error { return nil }
func (s *handlerFakeStorage) SendVolume(context.Context, string, io.Writer) error  { return nil }
func (s *handlerFakeStorage) ReceiveVolume(context.Context, string, io.Reader, uint64) error {
	return nil
}
func (s *handlerFakeStorage) SnapshotVolume(_ context.Context, vol, snap string) error {
	if !s.volumes[vol] {
		return errors.New("source volume not found")
	}
	s.snapshots[snap] = vol
	return nil
}
func (s *handlerFakeStorage) RestoreVolume(_ context.Context, _, _ string) error { return nil }
func (s *handlerFakeStorage) SnapshotDrive(_ context.Context, vol, driveID, snapID string) error {
	if !s.volumes[vol] {
		return fmt.Errorf("volume %s not found", vol)
	}
	s.snapshots[".drive-snapshots/"+driveID+"/"+snapID] = vol
	return nil
}
func (s *handlerFakeStorage) DeleteDriveSnapshot(_ context.Context, driveID, snapID string) error {
	delete(s.snapshots, ".drive-snapshots/"+driveID+"/"+snapID)
	return nil
}
func (s *handlerFakeStorage) CloneFromDriveSnapshot(_ context.Context, driveID, snapID, vol string) error {
	if _, ok := s.snapshots[".drive-snapshots/"+driveID+"/"+snapID]; !ok {
		return fmt.Errorf("drive snapshot not found")
	}
	s.volumes[vol] = true
	return nil
}
func (s *handlerFakeStorage) RollbackFromDriveSnapshot(_ context.Context, driveID, snapID, vol string) error {
	if _, ok := s.snapshots[".drive-snapshots/"+driveID+"/"+snapID]; !ok {
		return fmt.Errorf("drive snapshot not found")
	}
	if !s.volumes[vol] {
		return fmt.Errorf("volume %s not found", vol)
	}
	return nil
}
func (s *handlerFakeStorage) CloneVolume(_ context.Context, snap, vol string) error {
	if _, ok := s.snapshots[snap]; !ok {
		return errors.New("snapshot not found")
	}
	if s.volumes[vol] {
		return errors.New("clone target exists")
	}
	s.volumes[vol] = true
	return nil
}
func (s *handlerFakeStorage) DeleteVolumeSnapshot(_ context.Context, snap string) error {
	delete(s.snapshots, snap)
	return nil
}
func (s *handlerFakeStorage) SendVolumeSnapshot(context.Context, string, io.Writer) error {
	return nil
}

func doRequest(handler http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	var req *http.Request
	if body != nil {
		var buf bytes.Buffer
		json.NewEncoder(&buf).Encode(body)
		req = httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func decodeJSON(t *testing.T, rec *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.NewDecoder(rec.Body).Decode(v); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
}

// --- tests ---

func TestCreateVM(t *testing.T) {
	h := setupHandler()

	rec := doRequest(h, "POST", "/v1/vms", map[string]any{
		"name":    "test-agent",
		"tags":    []string{"agent"},
		"image":   "alpine:latest",
		"runtime": "io.containerd.runc.v2",
	})

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}

	var resp map[string]any
	decodeJSON(t, rec, &resp)

	if resp["id"] == nil || resp["id"] == "" {
		t.Error("response missing id")
	}
	if resp["name"] != "test-agent" {
		t.Errorf("name = %v, want test-agent", resp["name"])
	}
	tags, ok := resp["tags"].([]any)
	if !ok || len(tags) != 1 || tags[0] != "agent" {
		t.Errorf("tags = %v, want [agent]", resp["tags"])
	}
	if resp["state"] != "created" {
		t.Errorf("state = %v, want created", resp["state"])
	}
}

func TestCreateVMWithRootSize(t *testing.T) {
	h := setupHandler()

	rec := doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "sized", "tags": []string{"agent"}, "root_size": "1G",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	decodeJSON(t, rec, &resp)
	if resp["root_size"] != "1G" {
		t.Errorf("root_size = %v, want 1G", resp["root_size"])
	}
}

// The real runtime refuses before it contacts containerd, so none is needed.
func TestCreateVMRootSizeOnOverlayfs(t *testing.T) {
	rt, err := containerd.New(filepath.Join(t.TempDir(), "none.sock"), "test", "", "nexus-quota")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close() })
	store := newMockStore()
	health := app.NewHealthService()
	health.Start(context.Background())
	h := httpapi.NewHandler(app.NewVMService(store, rt, &cni.NoopNetwork{}), health)

	rec := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "sized", "root_size": "1G"})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "btrfs snapshotter") {
		t.Errorf("status = %d, want 400 naming the btrfs snapshotter: %s", rec.Code, rec.Body.String())
	}
	if vms, err := store.List(context.Background(), domain.VMFilter{}); err != nil || len(vms) != 0 {
		t.Errorf("vms = %v, %v; want none", vms, err)
	}
}

func TestCreateVMBadJSON(t *testing.T) {
	h := setupHandler()

	req := httptest.NewRequest("POST", "/v1/vms", bytes.NewBufferString("{invalid"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestCreateVMInvalidTag(t *testing.T) {
	h := setupHandler()

	rec := doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "bad", "tags": []string{"inv@lid!"}, "image": "alpine:latest", "runtime": "runc",
	})

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
}

func TestListVMsEmpty(t *testing.T) {
	h := setupHandler()

	rec := doRequest(h, "GET", "/v1/vms", nil)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}

	var resp []any
	decodeJSON(t, rec, &resp)

	if len(resp) != 0 {
		t.Errorf("count = %d, want 0", len(resp))
	}
}

func TestListVMsWithResults(t *testing.T) {
	h := setupHandler()

	doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "vm1", "tags": []string{"agent"}, "image": "alpine:latest", "runtime": "runc",
	})
	doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "vm2", "tags": []string{"service"}, "image": "alpine:latest", "runtime": "runc",
	})

	rec := doRequest(h, "GET", "/v1/vms", nil)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}

	var resp []any
	decodeJSON(t, rec, &resp)

	if len(resp) != 2 {
		t.Errorf("count = %d, want 2", len(resp))
	}
}

func TestListVMsWithTagFilter(t *testing.T) {
	h := setupHandler()

	doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "a1", "tags": []string{"agent"}, "image": "alpine:latest", "runtime": "runc",
	})
	doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "s1", "tags": []string{"service"}, "image": "alpine:latest", "runtime": "runc",
	})

	rec := doRequest(h, "GET", "/v1/vms?tag=agent", nil)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}

	var resp []map[string]any
	decodeJSON(t, rec, &resp)

	if len(resp) != 1 {
		t.Errorf("count = %d, want 1", len(resp))
	}
	if len(resp) > 0 {
		tags, ok := resp[0]["tags"].([]any)
		if !ok || len(tags) == 0 || tags[0] != "agent" {
			t.Errorf("tags = %v, want [agent]", resp[0]["tags"])
		}
	}
}

func TestGetVMNotFound(t *testing.T) {
	h := setupHandler()

	rec := doRequest(h, "GET", "/v1/vms/nonexistent", nil)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestGetVMFound(t *testing.T) {
	h := setupHandler()

	createRec := doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "get-me", "tags": []string{"agent"}, "image": "alpine:latest", "runtime": "runc",
	})
	var created map[string]any
	decodeJSON(t, createRec, &created)
	id := created["id"].(string)

	rec := doRequest(h, "GET", "/v1/vms/"+id, nil)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}

	var resp map[string]any
	decodeJSON(t, rec, &resp)
	if resp["name"] != "get-me" {
		t.Errorf("name = %v, want get-me", resp["name"])
	}
}

func TestStartStopLifecycle(t *testing.T) {
	h := setupHandler()

	// Create
	createRec := doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "lifecycle", "tags": []string{"agent"}, "image": "alpine:latest", "runtime": "runc",
	})
	var created map[string]any
	decodeJSON(t, createRec, &created)
	id := created["id"].(string)

	// Start
	startRec := doRequest(h, "POST", "/v1/vms/"+id+"/start", nil)
	if startRec.Code != http.StatusNoContent {
		t.Fatalf("start status = %d, want %d; body: %s", startRec.Code, http.StatusNoContent, startRec.Body.String())
	}

	// Verify running
	getRec := doRequest(h, "GET", "/v1/vms/"+id, nil)
	var running map[string]any
	decodeJSON(t, getRec, &running)
	if running["state"] != "running" {
		t.Errorf("state after start = %v, want running", running["state"])
	}

	// Stop
	stopRec := doRequest(h, "POST", "/v1/vms/"+id+"/stop", nil)
	if stopRec.Code != http.StatusNoContent {
		t.Fatalf("stop status = %d, want %d; body: %s", stopRec.Code, http.StatusNoContent, stopRec.Body.String())
	}

	// Verify stopped
	getRec2 := doRequest(h, "GET", "/v1/vms/"+id, nil)
	var stopped map[string]any
	decodeJSON(t, getRec2, &stopped)
	if stopped["state"] != "stopped" {
		t.Errorf("state after stop = %v, want stopped", stopped["state"])
	}
}

func TestStartNonexistentVM(t *testing.T) {
	h := setupHandler()

	rec := doRequest(h, "POST", "/v1/vms/nonexistent/start", nil)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestStopNotRunningVM(t *testing.T) {
	h := setupHandler()

	createRec := doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "created-only", "tags": []string{"agent"}, "image": "alpine:latest", "runtime": "runc",
	})
	var created map[string]any
	decodeJSON(t, createRec, &created)
	id := created["id"].(string)

	rec := doRequest(h, "POST", "/v1/vms/"+id+"/stop", nil)

	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusConflict)
	}
}

func TestDeleteVM(t *testing.T) {
	h := setupHandler()

	createRec := doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "delete-me", "tags": []string{"agent"}, "image": "alpine:latest", "runtime": "runc",
	})
	var created map[string]any
	decodeJSON(t, createRec, &created)
	id := created["id"].(string)

	// Delete
	deleteRec := doRequest(h, "DELETE", "/v1/vms/"+id, nil)
	if deleteRec.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d, want %d", deleteRec.Code, http.StatusNoContent)
	}

	// Verify gone
	getRec := doRequest(h, "GET", "/v1/vms/"+id, nil)
	if getRec.Code != http.StatusNotFound {
		t.Fatalf("get after delete: status = %d, want %d", getRec.Code, http.StatusNotFound)
	}
}

func TestExecVM(t *testing.T) {
	h := setupHandler()

	// Create and start
	createRec := doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "exec-me", "tags": []string{"agent"}, "image": "alpine:latest", "runtime": "runc",
	})
	var created map[string]any
	decodeJSON(t, createRec, &created)
	id := created["id"].(string)
	doRequest(h, "POST", "/v1/vms/"+id+"/start", nil)

	// Exec
	rec := doRequest(h, "POST", "/v1/vms/"+id+"/exec", map[string]any{
		"cmd": []string{"echo", "hello"},
	})

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}

	var resp map[string]any
	decodeJSON(t, rec, &resp)

	exitCode, ok := resp["exit_code"].(float64)
	if !ok || int(exitCode) != 0 {
		t.Errorf("exit_code = %v, want 0", resp["exit_code"])
	}
	if resp["stdout"] != "ok\n" {
		t.Errorf("stdout = %v, want ok\\n", resp["stdout"])
	}
}

func TestExecVMNotRunning(t *testing.T) {
	h := setupHandler()

	createRec := doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "exec-not-running", "tags": []string{"agent"}, "image": "alpine:latest", "runtime": "runc",
	})
	var created map[string]any
	decodeJSON(t, createRec, &created)
	id := created["id"].(string)

	rec := doRequest(h, "POST", "/v1/vms/"+id+"/exec", map[string]any{
		"cmd": []string{"echo", "hello"},
	})

	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusConflict)
	}
}

func TestExecVMEmptyCmd(t *testing.T) {
	h := setupHandler()

	createRec := doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "exec-empty", "tags": []string{"agent"}, "image": "alpine:latest", "runtime": "runc",
	})
	var created map[string]any
	decodeJSON(t, createRec, &created)
	id := created["id"].(string)
	doRequest(h, "POST", "/v1/vms/"+id+"/start", nil)

	rec := doRequest(h, "POST", "/v1/vms/"+id+"/exec", map[string]any{
		"cmd": []string{},
	})

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
}

func TestResetNetworkSuccess(t *testing.T) {
	h := setupHandler()

	rec := doRequest(h, "POST", "/v1/network/reset", nil)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}

	var resp map[string]string
	decodeJSON(t, rec, &resp)
	if resp["status"] != "ok" {
		t.Errorf("status = %q, want ok", resp["status"])
	}
}

func TestResetNetworkWithVMs(t *testing.T) {
	h := setupHandler()

	// Create a VM first
	doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "blocker", "tags": []string{"agent"}, "image": "alpine:latest", "runtime": "runc",
	})

	rec := doRequest(h, "POST", "/v1/network/reset", nil)

	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusConflict, rec.Body.String())
	}
}

func TestExecVMBadJSON(t *testing.T) {
	h := setupHandler()

	req := httptest.NewRequest("POST", "/v1/vms/some-id/exec", bytes.NewBufferString("{bad"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestCloneDriveEndpoint_Success(t *testing.T) {
	h, svc, _ := setupHandlerWithStorage(t)

	if _, err := svc.CreateDrive(context.Background(), domain.CreateDriveParams{
		Name: "master", Size: "10Mi", MountPath: "/m",
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	rec := doRequest(h, "POST", "/v1/drives/clone", map[string]any{
		"source_volume_ref": "master",
		"name":              "work-1",
		"mount_path":        "/work",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	decodeJSON(t, rec, &resp)
	if resp["name"] != "work-1" {
		t.Errorf("name = %v, want work-1", resp["name"])
	}
	if resp["source_volume_ref"] != "master" {
		t.Errorf("source_volume_ref = %v, want master", resp["source_volume_ref"])
	}
	if resp["mount_path"] != "/work" {
		t.Errorf("mount_path = %v, want /work", resp["mount_path"])
	}
}

func TestCloneDriveEndpoint_MountPathInherited(t *testing.T) {
	h, svc, _ := setupHandlerWithStorage(t)

	if _, err := svc.CreateDrive(context.Background(), domain.CreateDriveParams{
		Name: "master", Size: "10Mi", MountPath: "/inherited",
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	rec := doRequest(h, "POST", "/v1/drives/clone", map[string]any{
		"source_volume_ref": "master",
		"name":              "work-1",
		// mount_path omitted
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	decodeJSON(t, rec, &resp)
	if resp["mount_path"] != "/inherited" {
		t.Errorf("mount_path = %v, want /inherited (inherited from source)", resp["mount_path"])
	}
}

func TestCloneDriveEndpoint_SourceNotFound(t *testing.T) {
	h, _, _ := setupHandlerWithStorage(t)

	rec := doRequest(h, "POST", "/v1/drives/clone", map[string]any{
		"source_volume_ref": "ghost",
		"name":              "clone",
	})
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404; body=%s", rec.Code, rec.Body.String())
	}
}

func TestCloneDriveEndpoint_NameConflict(t *testing.T) {
	h, svc, _ := setupHandlerWithStorage(t)

	for _, n := range []string{"src", "taken"} {
		if _, err := svc.CreateDrive(context.Background(), domain.CreateDriveParams{
			Name: n, Size: "10Mi", MountPath: "/m",
		}); err != nil {
			t.Fatalf("seed %s: %v", n, err)
		}
	}

	rec := doRequest(h, "POST", "/v1/drives/clone", map[string]any{
		"source_volume_ref": "src",
		"name":              "taken",
	})
	if rec.Code != http.StatusConflict {
		t.Errorf("status = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}
}

func TestCloneDriveEndpoint_SourceAttached(t *testing.T) {
	h, svc, store := setupHandlerWithStorage(t)

	src, err := svc.CreateDrive(context.Background(), domain.CreateDriveParams{
		Name: "busy", Size: "10Mi", MountPath: "/m",
	})
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := store.AttachDrive(context.Background(), src.ID, "vm-fake", false); err != nil {
		t.Fatalf("attach: %v", err)
	}

	rec := doRequest(h, "POST", "/v1/drives/clone", map[string]any{
		"source_volume_ref": "busy",
		"name":              "clone",
	})
	if rec.Code != http.StatusConflict {
		t.Errorf("status = %d, want 409 (source attached); body=%s", rec.Code, rec.Body.String())
	}
}

func TestDriveEndpoints_MultiAttach(t *testing.T) {
	h, svc, _ := setupHandlerWithStorage(t)
	ctx := context.Background()
	var vms []*domain.VM
	for _, n := range []string{"r1", "r2", "w", "w2"} {
		vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: n, Image: "alpine:latest"})
		if err != nil {
			t.Fatalf("CreateVM %s: %v", n, err)
		}
		vms = append(vms, vm)
	}
	if _, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "tools", Size: "10Mi", MountPath: "/opt/tools"}); err != nil {
		t.Fatalf("CreateDrive: %v", err)
	}
	attach := func(vm *domain.VM, ro bool, want int) {
		t.Helper()
		rec := doRequest(h, "POST", "/v1/drives/tools/attach", map[string]any{"vm_id": vm.ID, "read_only": ro})
		if rec.Code != want {
			t.Fatalf("attach %s ro=%v: status %d, want %d; body=%s", vm.Name, ro, rec.Code, want, rec.Body.String())
		}
	}
	get := func() map[string]any {
		t.Helper()
		rec := doRequest(h, "GET", "/v1/drives/tools", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("get: %d %s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	if got := get(); got["attachments"] == nil || len(got["attachments"].([]any)) != 0 {
		t.Fatalf("detached drive attachments = %v, want []", got["attachments"])
	}
	attach(vms[0], true, http.StatusOK)
	if got := get(); got["vm_id"] != vms[0].ID || got["read_only"] != true {
		t.Fatalf("single attachment convenience fields = %v", got)
	}
	attach(vms[1], true, http.StatusOK)
	attach(vms[2], false, http.StatusOK)
	attach(vms[3], false, http.StatusConflict)
	attach(vms[1], true, http.StatusBadRequest)

	got := get()
	if _, ok := got["vm_id"]; ok {
		t.Fatalf("vm_id set with several attachments: %v", got)
	}
	atts := got["attachments"].([]any)
	if len(atts) != 3 {
		t.Fatalf("attachments = %v, want 3", atts)
	}
	modes := map[string]bool{}
	for _, a := range atts {
		m := a.(map[string]any)
		modes[m["vm_id"].(string)] = m["read_only"].(bool)
	}
	if !modes[vms[0].ID] || !modes[vms[1].ID] || modes[vms[2].ID] {
		t.Fatalf("attachment modes = %v", modes)
	}

	if rec := doRequest(h, "POST", "/v1/drives/tools/detach", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("detach without vm_id: %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	if rec := doRequest(h, "DELETE", "/v1/drives/tools", nil); rec.Code != http.StatusConflict {
		t.Fatalf("delete attached: %d, want 409", rec.Code)
	}
	if rec := doRequest(h, "POST", "/v1/drives/tools/detach?vm_id=w", nil); rec.Code != http.StatusOK {
		t.Fatalf("detach w: %d %s", rec.Code, rec.Body.String())
	}
	if n := len(get()["attachments"].([]any)); n != 2 {
		t.Fatalf("after detach: %d attachments, want 2", n)
	}
}

// Pause and Resume make mockRuntime a domain.Pauser.
func (m *mockRuntime) Pause(context.Context, string) error  { return nil }
func (m *mockRuntime) Resume(context.Context, string) error { return nil }

func TestHoldReleaseGeneration(t *testing.T) {
	h := setupHandler()
	createRec := doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "held", "tags": []string{"agent"}, "image": "alpine:latest", "runtime": "runc",
	})
	var created map[string]any
	decodeJSON(t, createRec, &created)
	id := created["id"].(string)
	if rec := doRequest(h, "POST", "/v1/vms/"+id+"/start", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
	}

	rec := doRequest(h, "POST", "/v1/vms/"+id+"/interrupt", map[string]any{"hold_id": "g1", "reason": "harmful"})
	if rec.Code != http.StatusOK {
		t.Fatalf("interrupt: %d %s", rec.Code, rec.Body.String())
	}
	var vm map[string]any
	decodeJSON(t, rec, &vm)
	if vm["state"] != "paused" || vm["held"] != true || vm["hold_generation"] != float64(1) || vm["hold_id"] != "g1" || vm["hold_reason"] != "harmful" || vm["held_by"] == "" {
		t.Fatalf("interrupted vm = %v", vm)
	}
	// The typed hold and paused (Proto nexus.v1.VmRef) sit beside the flat fields.
	if h, _ := vm["hold"].(map[string]any); vm["paused"] != true || h["held"] != true || h["generation"] != float64(1) || h["hold_id"] != "g1" || h["reason"] != "harmful" || h["principal"] != vm["held_by"] {
		t.Fatalf("interrupted vm hold = %v paused = %v", vm["hold"], vm["paused"])
	}
	sample := protosample.Load(t, "nexus/v1/vm_ref_held.json")
	protosample.SameShape(t, "vm_ref_held", map[string]any{"hold": sample["hold"], "paused": sample["paused"], "state": sample["state"]}, vm)

	for _, q := range []string{"", "?generation=2"} {
		rec = doRequest(h, "DELETE", "/v1/vms/"+id+"/hold"+q, nil)
		if rec.Code != http.StatusConflict {
			t.Fatalf("release%s: %d %s, want 409", q, rec.Code, rec.Body.String())
		}
		var e map[string]any
		decodeJSON(t, rec, &e)
		if e["check"] != "hold_generation" {
			t.Fatalf("release%s: body %v, want check hold_generation", q, e)
		}
	}

	rec = doRequest(h, "DELETE", "/v1/vms/"+id+"/hold", map[string]any{"generation": 1, "resume": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("release with resume: %d %s", rec.Code, rec.Body.String())
	}
	decodeJSON(t, rec, &vm)
	if vm["state"] != "running" || vm["held"] != false || vm["hold_generation"] != float64(1) {
		t.Fatalf("released vm = %v", vm)
	}
	if h, _ := vm["hold"].(map[string]any); vm["paused"] != false || h == nil || h["held"] != nil || h["generation"] != float64(1) || h["hold_id"] != nil {
		t.Fatalf("released vm hold = %v paused = %v", vm["hold"], vm["paused"])
	}

	// A forced release ends any generation; releasing a paused VM stops it.
	doRequest(h, "POST", "/v1/vms/"+id+"/interrupt", nil)
	rec = doRequest(h, "DELETE", "/v1/vms/"+id+"/hold?force=true", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("force release: %d %s", rec.Code, rec.Body.String())
	}
	decodeJSON(t, rec, &vm)
	if vm["state"] != "stopped" || vm["held"] != false || vm["hold_generation"] != float64(2) {
		t.Fatalf("force-released vm = %v", vm)
	}
}

func TestStartResumeHeldVM(t *testing.T) {
	h := setupHandler()
	createRec := doRequest(h, "POST", "/v1/vms", map[string]any{
		"name": "heldstart", "tags": []string{"agent"}, "image": "alpine:latest", "runtime": "runc",
	})
	var created map[string]any
	decodeJSON(t, createRec, &created)
	id := created["id"].(string)
	if rec := doRequest(h, "POST", "/v1/vms/"+id+"/start", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
	}

	wantConflict := func(name, path, check string) {
		t.Helper()
		rec := doRequest(h, "POST", "/v1/vms/"+id+path, nil)
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s: %d %s, want 409", name, rec.Code, rec.Body.String())
		}
		var e map[string]any
		decodeJSON(t, rec, &e)
		gotCheck, _ := e["check"].(string)
		gotCode, _ := e["code"].(string)
		if gotCheck != check || gotCode != check {
			t.Fatalf("%s: body %v, want code and check %q", name, e, check)
		}
		if check == "held" && !strings.Contains(e["detail"].(string), "is held") {
			t.Fatalf("%s: detail %q does not say the VM is held", name, e["detail"])
		}
	}

	// Starting a running VM is a plain 409.
	wantConflict("start running", "/start", "")

	if rec := doRequest(h, "POST", "/v1/vms/"+id+"/interrupt", nil); rec.Code != http.StatusOK {
		t.Fatalf("interrupt: %d %s", rec.Code, rec.Body.String())
	}
	wantConflict("resume held", "/resume", "held")

	if rec := doRequest(h, "POST", "/v1/vms/"+id+"/stop", nil); rec.Code/100 != 2 {
		t.Fatalf("stop: %d %s", rec.Code, rec.Body.String())
	}
	wantConflict("start held", "/start", "held")
}
