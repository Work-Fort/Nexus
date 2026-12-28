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
	"slices"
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
	syncErr     error
	onSync      func()
	usage       map[string]uint64 // overrides the measured usage
}

func newTierStorage() *tierStorage {
	return &tierStorage{vols: map[string][]byte{}, quota: map[string]uint64{}, receivedMax: map[string]uint64{}, usage: map[string]uint64{}}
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

func (s *tierStorage) SyncVolumes(context.Context) error {
	s.mu.Lock()
	fn, err := s.onSync, s.syncErr
	s.log("sync")
	s.mu.Unlock()
	if fn != nil {
		fn()
	}
	return err
}

func (s *tierStorage) VolumeUsage(_ context.Context, name string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u, ok := s.usage[name]; ok {
		return u, nil
	}
	return uint64(len(s.vols[name])), nil
}

// QuarantineVolume moves the volume to ".quarantine-<name>", like the btrfs
// backend's rename aside.
func (s *tierStorage) QuarantineVolume(_ context.Context, name string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.vols[name]
	if !ok {
		return "", fmt.Errorf("quarantine %s: no such volume", name)
	}
	q := ".quarantine-" + name
	s.vols[q] = data
	delete(s.vols, name)
	s.log("quarantine %s", name)
	return "/tier/" + q, nil
}

func (s *tierStorage) quarantined(name string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.vols[".quarantine-"+name]
	return data, ok
}

func (s *tierStorage) SnapshotVolume(context.Context, string, string) error { return nil }
func (s *tierStorage) RestoreVolume(context.Context, string, string) error  { return nil }
func (s *tierStorage) CloneVolume(context.Context, string, string) error    { return nil }
func (s *tierStorage) DeleteVolumeSnapshot(context.Context, string) error   { return nil }
func (s *tierStorage) SnapshotDrive(_ context.Context, vol, driveID, snapID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.vols[vol]
	if !ok {
		return fmt.Errorf("snapshot drive: no volume %s", vol)
	}
	s.vols[".drive-snapshots/"+driveID+"/"+snapID] = append([]byte(nil), data...)
	s.log("snapshot-drive %s", vol)
	return nil
}
func (s *tierStorage) DeleteDriveSnapshot(_ context.Context, driveID, snapID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.vols, ".drive-snapshots/"+driveID+"/"+snapID)
	return nil
}
func (s *tierStorage) CloneFromDriveSnapshot(_ context.Context, driveID, snapID, vol string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.vols[".drive-snapshots/"+driveID+"/"+snapID]
	if !ok {
		return fmt.Errorf("no drive snapshot %s/%s", driveID, snapID)
	}
	s.vols[vol] = append([]byte(nil), data...)
	return nil
}
func (s *tierStorage) RollbackFromDriveSnapshot(_ context.Context, driveID, snapID, vol string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.vols[".drive-snapshots/"+driveID+"/"+snapID]
	if !ok {
		return fmt.Errorf("no drive snapshot %s/%s", driveID, snapID)
	}
	if _, ok := s.vols[vol]; !ok {
		return fmt.Errorf("roll back %s: no such volume", vol)
	}
	s.vols[vol] = append([]byte(nil), data...)
	s.log("rollback %s", vol)
	return nil
}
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

// newColdDir returns a marked cold store directory and a store on it.
func newColdDir(t *testing.T, compress bool) (string, *storage.POSIXColdDriveStore) {
	t.Helper()
	dir := t.TempDir()
	if err := storage.InitPOSIXColdDriveStore(dir); err != nil {
		t.Fatal(err)
	}
	cold, err := storage.NewPOSIXColdDriveStore(dir, compress)
	if err != nil {
		t.Fatal(err)
	}
	return dir, cold
}

func newTierEnv(t *testing.T, compress bool) tierEnv {
	t.Helper()
	dir, cold := newColdDir(t, compress)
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
	// The hot record is durable, so the stream is gone.
	if e.coldExists(t, d.ID) {
		t.Fatal("cold stream kept after a durable stage-back")
	}
	if n := e.svc.TierIdleDrives(ctx, later().Add(2*testCooldown)); n != 0 {
		t.Fatalf("offloaded the drive of a running VM (%d)", n)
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
	if len(entries) != 1 || entries[0].Name() != storage.ColdStoreMarker {
		t.Fatalf("cold dir has more than its marker after failed offload: %v", entries)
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
	e.st.calls = nil
	_ = e.ds.UpdateDriveTier(ctx, d.ID, domain.DriveTierMigratingToHot, time.Now())
	if n := e.svc.RecoverDriveTiers(ctx); n != 1 {
		t.Fatalf("recovered %d, want 1", n)
	}
	if e.tier(t, d.ID) != domain.DriveTierCold || e.st.has("data") || !e.coldExists(t, d.ID) {
		t.Fatal("want cold with its stream and no hot volume")
	}
	// The staged volume is moved aside, never deleted.
	if got, ok := e.st.quarantined("data"); !ok || string(got) != "partly staged" {
		t.Fatalf("staged volume not quarantined intact: %q %v", got, ok)
	}
	if e.st.called("delete") {
		t.Fatalf("recovery deleted a hot volume: %v", e.st.calls)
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
	_, cold := newColdDir(t, true)
	st := newTierStorage()
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(store, st),
		app.WithColdDrives(app.ColdDriveConfig{Enabled: true, IdleCooldown: testCooldown}, cold))
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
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

// forceCold puts the drive on the cold tier behind the service's back, as an
// offload by an earlier daemon would have.
func (e tierEnv) forceCold(t *testing.T, d *domain.Drive) {
	t.Helper()
	ctx := context.Background()
	var buf strings.Builder
	if err := e.st.SendVolume(ctx, d.Name, &buf); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.cold.PutStream(ctx, d.ID, strings.NewReader(buf.String())); err != nil {
		t.Fatal(err)
	}
	if err := e.st.DeleteVolume(ctx, d.Name); err != nil {
		t.Fatal(err)
	}
	if err := e.ds.UpdateDriveTier(ctx, d.ID, domain.DriveTierCold, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// The staged volume is synced to disk while the drive is still recorded as
// migrating (so a power cut leaves the cold copy authoritative), and a sync
// failure fails the stage.
func TestStageSyncsBeforeMarkingHot(t *testing.T) {
	e := newTierEnv(t, true)
	ctx := context.Background()
	d := e.drive(t, "data")
	vm := e.vmWithDrive(t, "vm1", d)
	if n := e.svc.TierIdleDrives(ctx, later()); n != 1 {
		t.Fatalf("offloaded %d, want 1", n)
	}

	e.st.syncErr = errors.New("sync broke")
	if err := e.svc.StartVM(ctx, vm.ID); err == nil || !strings.Contains(err.Error(), "sync broke") {
		t.Fatalf("start err = %v, want the sync error", err)
	}
	if e.tier(t, d.ID) != domain.DriveTierCold || e.st.has("data") || !e.coldExists(t, d.ID) {
		t.Fatal("failed sync did not leave the drive cold with its stream and no volume")
	}

	e.st.syncErr = nil
	synced := false
	e.st.onSync = func() {
		if synced {
			return
		}
		synced = true
		if got := e.tier(t, d.ID); got != domain.DriveTierMigratingToHot {
			t.Errorf("tier at sync = %s, want migrating_to_hot", got)
		}
		if !e.st.has("data") || !e.coldExists(t, d.ID) {
			t.Error("at sync, want both the received volume and the cold stream")
		}
	}
	if err := e.svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if !synced {
		t.Fatal("stage did not sync")
	}
	if e.tier(t, d.ID) != domain.DriveTierHot {
		t.Fatal("drive not hot")
	}
}

// The boot restore stages cold drives back before starting a VM.
func TestRestoreVMsStagesColdDrive(t *testing.T) {
	e := newTierEnv(t, true)
	ctx := context.Background()
	d := e.drive(t, "data")
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm1", Tags: []string{"agent"}, Image: "alpine:latest",
		Runtime: "runc", RestartPolicy: domain.RestartPolicyOnBoot})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.AttachDrive(ctx, d.ID, vm.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	e.forceCold(t, d)

	// A new daemon on the same state.
	svc := app.NewVMService(e.store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(e.ds, e.st),
		app.WithColdDrives(app.ColdDriveConfig{Enabled: true, IdleCooldown: testCooldown}, e.cold))
	svc.PrepareDriveTiering(ctx)
	svc.RestoreVMs(ctx)
	if e.tier(t, d.ID) != domain.DriveTierHot || !e.st.has("data") {
		t.Fatal("boot restore did not stage the cold drive back")
	}
	got, _ := e.store.Get(ctx, vm.ID)
	if got.State != domain.VMStateRunning {
		t.Fatalf("vm state = %s, want running", got.State)
	}
}

// An automatic restart after a crash stages cold drives back, and a VM with
// a pending restart doesn't count as idle.
func TestCrashRestartStagesColdDrive(t *testing.T) {
	_, cold := newColdDir(t, false)
	ds, st := newMockDriveStore(), newTierStorage()
	e := newCrashEnvWith(t, &cni.NoopNetwork{}, func(*app.VMServiceConfig) {},
		app.WithStorage(ds, st),
		app.WithColdDrives(app.ColdDriveConfig{Enabled: true, IdleCooldown: time.Nanosecond}, cold))
	te := tierEnv{svc: e.svc, ds: ds, st: st, cold: cold}
	ctx := context.Background()
	vm, err := e.svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm", Shell: "/bin/sh",
		RestartPolicy: domain.RestartPolicyAlways, RestartStrategy: domain.RestartStrategyFixed})
	if err != nil {
		t.Fatal(err)
	}
	d := te.drive(t, "data")
	if err := e.svc.AttachDrive(ctx, d.ID, vm.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	e.crash(vm.ID)
	if n := e.svc.TierIdleDrives(ctx, later()); n != 0 {
		t.Fatalf("offloaded the drive of a VM about to restart (%d)", n)
	}
	te.forceCold(t, d)
	e.wantRestartAfter(vm.ID, 5*time.Second)
	if te.tier(t, d.ID) != domain.DriveTierHot || !st.has("data") {
		t.Fatal("crash restart did not stage the cold drive back")
	}
}

// With tiering off, using a cold drive fails clearly instead of on a missing
// volume.
func TestColdDriveWithTieringOff(t *testing.T) {
	ctx := context.Background()
	store, ds, st := newMockStore(), newMockDriveStore(), newTierStorage()
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{}, app.WithStorage(ds, st))
	d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "data", Size: "1Mi", MountPath: "/d"})
	if err != nil {
		t.Fatal(err)
	}
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm1", Tags: []string{"agent"}, Image: "alpine:latest", Runtime: "runc"})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.AttachDrive(ctx, d.ID, vm.ID); err != nil {
		t.Fatal(err)
	}
	_ = ds.UpdateDriveTier(ctx, d.ID, domain.DriveTierCold, time.Now())
	svc.PrepareDriveTiering(ctx) // only logs

	for name, err := range map[string]error{
		"start": svc.StartVM(ctx, vm.ID),
		"stage": func() error { _, err := svc.StageDriveHot(ctx, d.ID); return err }(),
	} {
		if !errors.Is(err, domain.ErrInvalidState) || !strings.Contains(err.Error(), "tiering is off") {
			t.Errorf("%s err = %v, want ErrInvalidState about tiering being off", name, err)
		}
	}
}

func TestStageDriveHotOnDemand(t *testing.T) {
	e := newTierEnv(t, true)
	ctx := context.Background()
	d := e.drive(t, "data")
	if n := e.svc.TierIdleDrives(ctx, later()); n != 1 {
		t.Fatalf("offloaded %d, want 1", n)
	}
	got, err := e.svc.StageDriveHot(ctx, d.Name)
	if err != nil {
		t.Fatal(err)
	}
	if got.EffectiveTier() != domain.DriveTierHot || !e.st.has("data") {
		t.Fatalf("drive not staged: %s", got.EffectiveTier())
	}
	if _, err := e.svc.StageDriveHot(ctx, d.ID); err != nil { // hot: no-op
		t.Fatal(err)
	}
}

// In stage-back-only mode nothing is offloaded but cold drives come back.
func TestNoOffloadMode(t *testing.T) {
	e := newTierEnv(t, true)
	ctx := context.Background()
	d := e.drive(t, "data")
	e.forceCold(t, d)
	idle := e.drive(t, "idle")
	svc := app.NewVMService(e.store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(e.ds, e.st),
		app.WithColdDrives(app.ColdDriveConfig{Enabled: true, NoOffload: true, IdleCooldown: testCooldown}, e.cold))
	if n := svc.TierIdleDrives(ctx, later()); n != 0 {
		t.Fatalf("offloaded %d in stage-back-only mode", n)
	}
	if e.tier(t, idle.ID) != domain.DriveTierHot {
		t.Fatal("idle drive moved")
	}
	if _, err := svc.StageDriveHot(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	if e.tier(t, d.ID) != domain.DriveTierHot {
		t.Fatal("cold drive not staged back")
	}
}

// A drive using more than its size (no quota enforcement) would be refused
// on the way back, so it isn't offloaded.
func TestOffloadRefusesOversizedDrive(t *testing.T) {
	e := newTierEnv(t, true)
	ctx := context.Background()
	d := e.drive(t, "data")
	e.st.usage["data"] = d.SizeBytes + 1
	if n := e.svc.TierIdleDrives(ctx, later()); n != 0 {
		t.Fatalf("offloaded %d oversized drives", n)
	}
	if e.tier(t, d.ID) != domain.DriveTierHot || !e.st.has("data") || e.coldExists(t, d.ID) {
		t.Fatal("oversized drive left the hot tier")
	}
	e.st.usage["data"] = d.SizeBytes
	if n := e.svc.TierIdleDrives(ctx, later()); n != 1 {
		t.Fatalf("offloaded %d drives at their size, want 1", n)
	}
}

// corruptReadback is a cold store whose streams read back wrong.
type corruptReadback struct{ domain.ColdDriveStore }

func (c corruptReadback) GetStream(ctx context.Context, id string) (io.ReadCloser, string, error) {
	rc, _, err := c.ColdDriveStore.GetStream(ctx, id)
	return rc, strings.Repeat("0", 64), err
}

// The written stream is read back and checked before the hot volume goes.
func TestOffloadVerifiesReadback(t *testing.T) {
	_, cold := newColdDir(t, false)
	store, ds, st := newMockStore(), newMockDriveStore(), newTierStorage()
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(ds, st),
		app.WithColdDrives(app.ColdDriveConfig{Enabled: true, IdleCooldown: testCooldown}, corruptReadback{cold}))
	ctx := context.Background()
	d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "data", Size: "1Mi", MountPath: "/d"})
	if err != nil {
		t.Fatal(err)
	}
	if n := svc.TierIdleDrives(ctx, later()); n != 0 {
		t.Fatalf("offloaded %d with a bad read-back", n)
	}
	got, _ := ds.GetDrive(ctx, d.ID)
	if got.EffectiveTier() != domain.DriveTierHot || !st.has("data") || st.called("delete") {
		t.Fatal("hot volume removed although the stream read back wrong")
	}
	if ok, _ := cold.Exists(ctx, d.ID); ok {
		t.Fatal("bad stream kept")
	}
}

// A cold drive whose hot volume survived (the removal never reached the
// disk) loses the leftover volume once its stream checks out; with a damaged
// stream the volume is kept and the drive goes back to hot.
func TestRecoverColdDriveWithLeftoverVolume(t *testing.T) {
	ctx := context.Background()
	t.Run("stream whole", func(t *testing.T) {
		e := newTierEnv(t, true)
		d := e.drive(t, "data")
		e.forceCold(t, d)
		e.st.vols["data"] = []byte("leftover")
		e.st.calls = nil
		if n := e.svc.RecoverDriveTiers(ctx); n != 1 {
			t.Fatalf("recovered %d, want 1", n)
		}
		if e.tier(t, d.ID) != domain.DriveTierCold || e.st.has("data") || !e.coldExists(t, d.ID) {
			t.Fatal("want cold with its stream and no hot volume")
		}
		if got, ok := e.st.quarantined("data"); !ok || string(got) != "leftover" {
			t.Fatalf("leftover volume not quarantined intact: %q %v", got, ok)
		}
		if e.st.called("delete") {
			t.Fatalf("recovery deleted a hot volume: %v", e.st.calls)
		}
		vm := e.vmWithDrive(t, "vm1", d)
		if err := e.svc.StartVM(ctx, vm.ID); err != nil {
			t.Fatalf("drive blocked after recovery: %v", err)
		}
	})
	t.Run("stream damaged", func(t *testing.T) {
		e := newTierEnv(t, false)
		d := e.drive(t, "data")
		e.forceCold(t, d)
		e.st.vols["data"] = []byte("leftover")
		if err := os.WriteFile(filepath.Join(e.dir, d.ID+".sha256"), []byte(strings.Repeat("0", 64)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if n := e.svc.RecoverDriveTiers(ctx); n != 1 {
			t.Fatalf("recovered %d, want 1", n)
		}
		if e.tier(t, d.ID) != domain.DriveTierHot || !e.st.has("data") {
			t.Fatal("want hot with the leftover volume kept")
		}
	})
}

// Without the store's marker (an unmounted network directory) nothing is
// offloaded or settled: a missing stream may only mean the store is gone.
func TestTieringSkipsUnmarkedStore(t *testing.T) {
	ctx := context.Background()
	e := newTierEnv(t, true)
	d := e.drive(t, "data")
	staged := e.drive(t, "staged")
	// Crash after a stage-back's receive, before the drive was marked hot.
	_ = e.ds.UpdateDriveTier(ctx, staged.ID, domain.DriveTierMigratingToHot, time.Now())
	if err := os.Remove(filepath.Join(e.dir, storage.ColdStoreMarker)); err != nil {
		t.Fatal(err)
	}
	e.svc.PrepareDriveTiering(ctx)
	if n := e.svc.RecoverDriveTiers(ctx); n != 0 {
		t.Fatalf("recovered %d without the marker", n)
	}
	if got := e.tier(t, staged.ID); got != domain.DriveTierMigratingToHot {
		t.Fatalf("staged drive settled to %s without the marker", got)
	}
	if n := e.svc.TierIdleDrives(ctx, later()); n != 0 {
		t.Fatalf("offloaded %d without the marker", n)
	}
	if e.tier(t, d.ID) != domain.DriveTierHot {
		t.Fatal("drive moved without the marker")
	}
	entries, _ := os.ReadDir(e.dir)
	if len(entries) != 0 {
		t.Fatalf("wrote into the unmarked directory: %v", entries)
	}
}

// Startup removes leftovers of interrupted transfers.
func TestPrepareRemovesColdTempFiles(t *testing.T) {
	e := newTierEnv(t, true)
	d := e.drive(t, "data")
	tmp := filepath.Join(e.dir, "."+d.ID+".tmp-123")
	if err := os.WriteFile(tmp, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.svc.PrepareDriveTiering(context.Background())
	if _, err := os.Stat(tmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temp file left: %v", err)
	}
}

// orderedDriveStore records, at each tier change, whether the drive still
// had its cold stream, and can fail tier changes to one tier.
type orderedDriveStore struct {
	*mockDriveStore
	cold     domain.ColdDriveStore
	mu       sync.Mutex
	events   []string
	failTier domain.DriveTier
}

func (o *orderedDriveStore) UpdateDriveTier(ctx context.Context, id string, tier domain.DriveTier, at time.Time) error {
	ok, _ := o.cold.Exists(ctx, id)
	o.mu.Lock()
	o.events = append(o.events, fmt.Sprintf("%s stream=%v", tier, ok))
	fail := o.failTier == tier
	o.mu.Unlock()
	if fail {
		return errors.New("tier write failed")
	}
	return o.mockDriveStore.UpdateDriveTier(ctx, id, tier, at)
}

// A stage-back removes the cold stream only after the hot record is
// committed (UpdateDriveTier returns once it is durable); if that commit
// fails, the stream stays.
func TestStageDeletesStreamOnlyAfterDurableHotCommit(t *testing.T) {
	ctx := context.Background()
	_, cold := newColdDir(t, true)
	store, st := newMockStore(), newTierStorage()
	ds := &orderedDriveStore{mockDriveStore: newMockDriveStore(), cold: cold}
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(ds, st),
		app.WithColdDrives(app.ColdDriveConfig{Enabled: true, IdleCooldown: testCooldown}, cold))
	d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "data", Size: "1Mi", MountPath: "/d"})
	if err != nil {
		t.Fatal(err)
	}
	if n := svc.TierIdleDrives(ctx, later()); n != 1 {
		t.Fatalf("offloaded %d, want 1", n)
	}

	ds.failTier = domain.DriveTierHot
	if _, err := svc.StageDriveHot(ctx, d.ID); err == nil {
		t.Fatal("stage succeeded although the hot record failed")
	}
	if ok, _ := cold.Exists(ctx, d.ID); !ok {
		t.Fatal("stream removed although the hot record never committed")
	}
	if got, _ := ds.GetDrive(ctx, d.ID); got.EffectiveTier() != domain.DriveTierCold || st.has("data") {
		t.Fatal("failed hot record did not leave the drive cold with no volume")
	}

	ds.failTier = ""
	ds.events = nil
	if _, err := svc.StageDriveHot(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	if want := []string{"migrating_to_hot stream=true", "hot stream=true"}; !slices.Equal(ds.events, want) {
		t.Fatalf("tier changes = %v, want %v", ds.events, want)
	}
	if ok, _ := cold.Exists(ctx, d.ID); ok {
		t.Fatal("stream kept after the durable hot commit")
	}
}

// An offload records the drive cold (durably) before it removes the hot
// volume; if that record fails, the volume and hot tier stay.
func TestOffloadRecordsColdBeforeRemovingVolume(t *testing.T) {
	ctx := context.Background()
	_, cold := newColdDir(t, true)
	store, st := newMockStore(), newTierStorage()
	ds := &orderedDriveStore{mockDriveStore: newMockDriveStore(), cold: cold}
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithStorage(ds, st),
		app.WithColdDrives(app.ColdDriveConfig{Enabled: true, IdleCooldown: testCooldown}, cold))
	d, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "data", Size: "1Mi", MountPath: "/d"})
	if err != nil {
		t.Fatal(err)
	}
	ds.failTier = domain.DriveTierCold
	if n := svc.TierIdleDrives(ctx, later()); n != 0 {
		t.Fatalf("offloaded %d with a failing cold record", n)
	}
	if got, _ := ds.GetDrive(ctx, d.ID); got.EffectiveTier() != domain.DriveTierHot || !st.has("data") || st.called("delete") {
		t.Fatal("hot volume removed although the cold record failed")
	}
	if ok, _ := cold.Exists(ctx, d.ID); ok {
		t.Fatal("stream kept after a failed offload")
	}

	ds.failTier = ""
	st.calls = nil
	ds.events = nil
	if n := svc.TierIdleDrives(ctx, later()); n != 1 {
		t.Fatalf("offloaded %d, want 1", n)
	}
	if want := []string{"migrating_to_cold stream=false", "cold stream=true"}; !slices.Equal(ds.events, want) {
		t.Fatalf("tier changes = %v, want %v", ds.events, want)
	}
	if st.has("data") {
		t.Fatal("hot volume left after offload")
	}
}

// A drive deleted while offloads are off (stage-back-only mode), or with
// tiering off but the cold directory configured, loses any stream it had.
func TestDeleteDriveRemovesStreamWithOffloadOff(t *testing.T) {
	ctx := context.Background()
	for name, cfg := range map[string]app.ColdDriveConfig{
		"stage-back-only": {Enabled: true, NoOffload: true, IdleCooldown: testCooldown},
		"tiering off":     {},
	} {
		t.Run(name, func(t *testing.T) {
			_, cold := newColdDir(t, true)
			store, ds, st := newMockStore(), newMockDriveStore(), newTierStorage()
			svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
				app.WithStorage(ds, st), app.WithColdDrives(cfg, cold))
			hot, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "hot", Size: "1Mi", MountPath: "/h"})
			if err != nil {
				t.Fatal(err)
			}
			// A stream left behind by a stage whose removal failed.
			if _, _, err := cold.PutStream(ctx, hot.ID, strings.NewReader("old")); err != nil {
				t.Fatal(err)
			}
			if err := svc.DeleteDrive(ctx, hot.ID); err != nil {
				t.Fatal(err)
			}
			if ok, _ := cold.Exists(ctx, hot.ID); ok {
				t.Fatal("stream of a deleted hot drive left behind")
			}

			cd, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "cold", Size: "1Mi", MountPath: "/c"})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := cold.PutStream(ctx, cd.ID, strings.NewReader("data")); err != nil {
				t.Fatal(err)
			}
			_ = st.DeleteVolume(ctx, "cold")
			_ = ds.UpdateDriveTier(ctx, cd.ID, domain.DriveTierCold, time.Now())
			if err := svc.DeleteDrive(ctx, cd.ID); err != nil {
				t.Fatal(err)
			}
			if ok, _ := cold.Exists(ctx, cd.ID); ok {
				t.Fatal("stream of a deleted cold drive left behind")
			}
		})
	}
}
