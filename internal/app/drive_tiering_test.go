// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/internal/infra/storage"
)

// tierStorage is an in-memory volume backend whose send stream is a length
// header plus the volume's content. Its receive reads only what the header
// announces, like a btrfs receive stopping at the end command, so the
// service must drain the stream itself to verify the digest.
type tierStorage struct {
	mu          sync.Mutex
	vols        map[string][]byte
	quota       map[string]uint64
	receivedMax map[string]uint64
	calls       []string
	sendErr     error
}

func newTierStorage() *tierStorage {
	return &tierStorage{vols: map[string][]byte{}, quota: map[string]uint64{}, receivedMax: map[string]uint64{}}
}

func (s *tierStorage) log(f string, a ...any) { s.calls = append(s.calls, fmt.Sprintf(f, a...)) }

func (s *tierStorage) has(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.vols[name]
	return ok
}

func (s *tierStorage) called(prefix string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func (s *tierStorage) CreateVolume(_ context.Context, name string, _ uint64) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vols[name] = []byte("data of " + name)
	s.log("create %s", name)
	return "/tier/" + name, nil
}

func (s *tierStorage) DeleteVolume(_ context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.vols[name]; !ok {
		return fmt.Errorf("delete %s: no such volume", name)
	}
	delete(s.vols, name)
	s.log("delete %s", name)
	return nil
}

func (s *tierStorage) SetVolumeQuota(_ context.Context, name string, size uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.quota[name] = size
	s.log("quota %s=%d", name, size)
	return nil
}

func (s *tierStorage) VolumePath(name string) string { return "/tier/" + name }

func (s *tierStorage) VolumeExists(name string) (bool, error) { return s.has(name), nil }

func (s *tierStorage) SendVolume(_ context.Context, name string, w io.Writer) error {
	s.mu.Lock()
	data, ok := s.vols[name]
	err := s.sendErr
	s.log("send %s", name)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("send %s: no such volume", name)
	}
	var hdr [8]byte
	binary.BigEndian.PutUint64(hdr[:], uint64(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func (s *tierStorage) ReceiveVolume(_ context.Context, name string, r io.Reader, maxBytes uint64) error {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	data := make([]byte, binary.BigEndian.Uint64(hdr[:]))
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.vols[name]; ok {
		return fmt.Errorf("receive %s: %w", name, os.ErrExist)
	}
	s.vols[name] = data
	s.receivedMax[name] = maxBytes
	s.log("receive %s max=%d", name, maxBytes)
	return nil
}

func (s *tierStorage) SnapshotVolume(context.Context, string, string) error { return nil }
func (s *tierStorage) RestoreVolume(context.Context, string, string) error  { return nil }
func (s *tierStorage) CloneVolume(context.Context, string, string) error    { return nil }
func (s *tierStorage) DeleteVolumeSnapshot(context.Context, string) error   { return nil }
func (s *tierStorage) SendVolumeSnapshot(context.Context, string, io.Writer) error {
	return nil
}

const testCooldown = time.Hour

type tierEnv struct {
	svc   *app.VMService
	store *mockStore
	ds    *mockDriveStore
	st    *tierStorage
	cold  *storage.POSIXColdDriveStore
	dir   string
}

func newTierEnv(t *testing.T, compress bool) tierEnv {
	t.Helper()
	dir := t.TempDir()
	cold, err := storage.NewPOSIXColdDriveStore(dir, compress)
	if err != nil {
		t.Fatal(err)
	}
	store, ds, st := newMockStore(), newMockDriveStore(), newTierStorage()
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(ds, st),
		app.WithColdDrives(app.ColdDriveConfig{Enabled: true, IdleCooldown: testCooldown, MaxConcurrent: 2}, cold))
	return tierEnv{svc: svc, store: store, ds: ds, st: st, cold: cold, dir: dir}
}

// later is a time past every cooldown started by the test.
func later() time.Time { return time.Now().UTC().Add(testCooldown + time.Hour) }

func (e tierEnv) drive(t *testing.T, name string) *domain.Drive {
	t.Helper()
	d, err := e.svc.CreateDrive(context.Background(), domain.CreateDriveParams{Name: name, Size: "1Mi", MountPath: "/" + name})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (e tierEnv) vmWithDrive(t *testing.T, vmName string, d *domain.Drive) *domain.VM {
	t.Helper()
	ctx := context.Background()
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: vmName, Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.AttachDrive(ctx, d.ID, vm.ID); err != nil {
		t.Fatal(err)
	}
	return vm
}

func (e tierEnv) tier(t *testing.T, id string) domain.DriveTier {
	t.Helper()
	d, err := e.ds.GetDrive(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return d.EffectiveTier()
}

func (e tierEnv) coldExists(t *testing.T, id string) bool {
	t.Helper()
	ok, err := e.cold.Exists(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestTierIdleOffloadsStoppedVMDrive(t *testing.T) {
	for _, compress := range []bool{false, true} {
		t.Run(fmt.Sprintf("compress=%v", compress), func(t *testing.T) {
			e := newTierEnv(t, compress)
			ctx := context.Background()
			d := e.drive(t, "data")
			e.vmWithDrive(t, "vm1", d)

			if n := e.svc.TierIdleDrives(ctx, time.Now().UTC()); n != 0 {
				t.Fatalf("offloaded %d drives before the cooldown", n)
			}
			if n := e.svc.TierIdleDrives(ctx, later()); n != 1 {
				t.Fatalf("offloaded %d drives, want 1", n)
			}
			if got := e.tier(t, d.ID); got != domain.DriveTierCold {
				t.Fatalf("tier = %s, want cold", got)
			}
			if e.st.has("data") {
				t.Fatal("hot volume still exists after offload")
			}
			if !e.coldExists(t, d.ID) {
				t.Fatal("no cold stream after offload")
			}
			if n := e.svc.TierIdleDrives(ctx, later()); n != 0 {
				t.Fatalf("offloaded a cold drive again (%d)", n)
			}
		})
	}
}

func TestTierIdleSkipsRunningVMAndPinnedDrive(t *testing.T) {
	e := newTierEnv(t, true)
	ctx := context.Background()
	running := e.drive(t, "running")
	vm := e.vmWithDrive(t, "vm1", running)
	if err := e.svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	pinned := e.drive(t, "pinned")
	if _, err := e.svc.SetDrivePinHot(ctx, pinned.Name, true); err != nil {
		t.Fatal(err)
	}
	if n := e.svc.TierIdleDrives(ctx, later()); n != 0 {
		t.Fatalf("offloaded %d drives, want 0", n)
	}
	if e.tier(t, running.ID) != domain.DriveTierHot || e.tier(t, pinned.ID) != domain.DriveTierHot {
		t.Fatal("drives left the hot tier")
	}
	// Unpinned, the detached drive goes.
	if _, err := e.svc.SetDrivePinHot(ctx, pinned.ID, false); err != nil {
		t.Fatal(err)
	}
	if n := e.svc.TierIdleDrives(ctx, later()); n != 1 {
		t.Fatalf("offloaded %d drives after unpin, want 1", n)
	}
}

func TestStartVMStagesColdDriveBack(t *testing.T) {
	e := newTierEnv(t, true)
	ctx := context.Background()
	d := e.drive(t, "data")
	vm := e.vmWithDrive(t, "vm1", d)
	want := string(e.st.vols["data"])
	if n := e.svc.TierIdleDrives(ctx, later()); n != 1 {
		t.Fatalf("offloaded %d, want 1", n)
	}
	e.st.calls = nil

	if err := e.svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatalf("start: %v", err)
	}
	if got := e.tier(t, d.ID); got != domain.DriveTierHot {
		t.Fatalf("tier = %s, want hot", got)
	}
	if got := string(e.st.vols["data"]); got != want {
		t.Fatalf("staged content = %q, want %q", got, want)
	}
	if e.st.receivedMax["data"] != d.SizeBytes {
		t.Fatalf("receive maxBytes = %d, want %d", e.st.receivedMax["data"], d.SizeBytes)
	}
	if e.st.quota["data"] != d.SizeBytes || !e.st.called("quota data=") {
		t.Fatalf("quota not re-applied after staging: %v", e.st.calls)
	}
	if e.coldExists(t, d.ID) {
		t.Fatal("cold stream left after staging")
	}
}

func TestStageFailureLeavesDriveCold(t *testing.T) {
	e := newTierEnv(t, false)
	ctx := context.Background()
	d := e.drive(t, "data")
	vm := e.vmWithDrive(t, "vm1", d)
	if n := e.svc.TierIdleDrives(ctx, later()); n != 1 {
		t.Fatalf("offloaded %d, want 1", n)
	}
	// Corrupt the recorded digest: the data reads fine, the check fails.
	if err := os.WriteFile(filepath.Join(e.dir, d.ID+".sha256"), []byte(strings.Repeat("0", 64)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := e.svc.StartVM(ctx, vm.ID)
	if !errors.Is(err, storage.ErrColdChecksum) {
		t.Fatalf("start err = %v, want checksum mismatch", err)
	}
	if got := e.tier(t, d.ID); got != domain.DriveTierCold {
		t.Fatalf("tier = %s, want cold", got)
	}
	if e.st.has("data") {
		t.Fatal("partly staged hot volume left behind")
	}
	if !e.coldExists(t, d.ID) {
		t.Fatal("cold stream removed after a failed stage")
	}
	got, _ := e.store.Get(ctx, vm.ID)
	if got.State == domain.VMStateRunning {
		t.Fatal("VM started with a failed drive")
	}
}

func TestOffloadSendFailureKeepsDriveHot(t *testing.T) {
	e := newTierEnv(t, true)
	ctx := context.Background()
	d := e.drive(t, "data")
	e.st.sendErr = errors.New("send broke")
	if n := e.svc.TierIdleDrives(ctx, later()); n != 0 {
		t.Fatalf("offloaded %d, want 0", n)
	}
	if e.tier(t, d.ID) != domain.DriveTierHot || !e.st.has("data") || e.coldExists(t, d.ID) {
		t.Fatal("failed offload did not leave the drive hot with no stream")
	}
	entries, _ := os.ReadDir(e.dir)
	if len(entries) != 0 {
		t.Fatalf("cold dir not empty after failed offload: %v", entries)
	}
}

func TestDeleteColdDrive(t *testing.T) {
	e := newTierEnv(t, true)
	ctx := context.Background()
	d := e.drive(t, "data")
	if n := e.svc.TierIdleDrives(ctx, later()); n != 1 {
		t.Fatalf("offloaded %d, want 1", n)
	}
	e.st.calls = nil
	if err := e.svc.DeleteDrive(ctx, d.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if e.coldExists(t, d.ID) {
		t.Fatal("cold stream left after delete")
	}
	if e.st.called("delete") {
		t.Fatalf("deleted a hot volume for a cold drive: %v", e.st.calls)
	}
	if _, err := e.ds.GetDrive(ctx, d.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("drive record still there: %v", err)
	}
}

func TestAttachColdDriveStagesIt(t *testing.T) {
	e := newTierEnv(t, true)
	ctx := context.Background()
	d := e.drive(t, "data")
	if n := e.svc.TierIdleDrives(ctx, later()); n != 1 {
		t.Fatalf("offloaded %d, want 1", n)
	}
	e.vmWithDrive(t, "vm1", d)
	if e.tier(t, d.ID) != domain.DriveTierHot || !e.st.has("data") {
		t.Fatal("attached drive was not staged back")
	}
}

func TestRecoverMigratingToCold(t *testing.T) {
	ctx := context.Background()
	t.Run("hot volume left", func(t *testing.T) {
		e := newTierEnv(t, true)
		d := e.drive(t, "data")
		// A partial stream and the interrupted state.
		if _, _, err := e.cold.PutStream(ctx, d.ID, strings.NewReader("partial")); err != nil {
			t.Fatal(err)
		}
		_ = e.ds.UpdateDriveTier(ctx, d.ID, domain.DriveTierMigratingToCold, time.Now())
		if n := e.svc.RecoverDriveTiers(ctx); n != 1 {
			t.Fatalf("recovered %d, want 1", n)
		}
		if e.tier(t, d.ID) != domain.DriveTierHot || e.coldExists(t, d.ID) || !e.st.has("data") {
			t.Fatal("want hot with its volume and no stream")
		}
	})
	t.Run("hot volume gone", func(t *testing.T) {
		e := newTierEnv(t, true)
		d := e.drive(t, "data")
		var buf strings.Builder
		_ = e.st.SendVolume(ctx, "data", &buf)
		if _, _, err := e.cold.PutStream(ctx, d.ID, strings.NewReader(buf.String())); err != nil {
			t.Fatal(err)
		}
		_ = e.st.DeleteVolume(ctx, "data")
		_ = e.ds.UpdateDriveTier(ctx, d.ID, domain.DriveTierMigratingToCold, time.Now())
		if n := e.svc.RecoverDriveTiers(ctx); n != 1 {
			t.Fatalf("recovered %d, want 1", n)
		}
		if e.tier(t, d.ID) != domain.DriveTierCold || !e.coldExists(t, d.ID) {
			t.Fatal("want cold with its stream")
		}
	})
}

func TestRecoverMigratingToHot(t *testing.T) {
	ctx := context.Background()
	e := newTierEnv(t, false)
	d := e.drive(t, "data")
	if n := e.svc.TierIdleDrives(ctx, later()); n != 1 {
		t.Fatalf("offloaded %d, want 1", n)
	}
	// Crash after the receive, before the drive was marked hot.
	e.st.vols["data"] = []byte("partly staged")
	_ = e.ds.UpdateDriveTier(ctx, d.ID, domain.DriveTierMigratingToHot, time.Now())
	if n := e.svc.RecoverDriveTiers(ctx); n != 1 {
		t.Fatalf("recovered %d, want 1", n)
	}
	if e.tier(t, d.ID) != domain.DriveTierCold || e.st.has("data") || !e.coldExists(t, d.ID) {
		t.Fatal("want cold with its stream and no hot volume")
	}
	// It stages normally afterwards.
	vm := e.vmWithDrive(t, "vm1", d)
	if err := e.svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if e.tier(t, d.ID) != domain.DriveTierHot {
		t.Fatal("drive not hot after start")
	}
}

func TestTieringDisabledIsNoop(t *testing.T) {
	svc, _, _, ds, _ := newSvcWithDrives()
	ctx := context.Background()
	d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "data", Size: "1Mi", MountPath: "/d"})
	if err != nil {
		t.Fatal(err)
	}
	if n := svc.TierIdleDrives(ctx, later()); n != 0 {
		t.Fatalf("offloaded %d with tiering off", n)
	}
	if n := svc.RecoverDriveTiers(ctx); n != 0 {
		t.Fatalf("recovered %d with tiering off", n)
	}
	got, _ := ds.GetDrive(ctx, d.ID)
	if got.EffectiveTier() != domain.DriveTierHot {
		t.Fatalf("tier = %s", got.EffectiveTier())
	}
}

// A cold drive counts once toward its owner's storage quota: not zero (it
// still holds data) and not twice.
func TestColdDriveCountsOnceTowardQuota(t *testing.T) {
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [{"principals": ["agent-a"], "capabilities": ["drive:create"],
		"limits": {"max_storage_gib": 2}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	cold, err := storage.NewPOSIXColdDriveStore(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	st := newTierStorage()
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(store, st),
		app.WithColdDrives(app.ColdDriveConfig{Enabled: true, IdleCooldown: testCooldown}, cold))
	svc.SetPolicyProvider(func() *auth.PolicyEngine { return pe })
	agent := auth.WithPrincipal(context.Background(), auth.Principal{Subject: "agent-a", AuthMethod: "apikey"})

	big, err := svc.CreateDrive(agent, domain.CreateDriveParams{Name: "big", Size: "1536Mi", MountPath: "/big"})
	if err != nil {
		t.Fatal(err)
	}
	if n := svc.TierIdleDrives(context.Background(), later()); n != 1 {
		t.Fatalf("offloaded %d, want 1", n)
	}
	got, err := store.GetDrive(context.Background(), big.ID)
	if err != nil || got.EffectiveTier() != domain.DriveTierCold {
		t.Fatalf("drive not cold: %v %v", got, err)
	}
	if _, err := svc.CreateDrive(agent, domain.CreateDriveParams{Name: "over", Size: "1Gi", MountPath: "/o"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("over-quota create err = %v, want ErrForbidden (cold drive must still count)", err)
	}
	if _, err := svc.CreateDrive(agent, domain.CreateDriveParams{Name: "fits", Size: "256Mi", MountPath: "/f"}); err != nil {
		t.Fatalf("create within quota: %v (cold drive counted twice?)", err)
	}
}
