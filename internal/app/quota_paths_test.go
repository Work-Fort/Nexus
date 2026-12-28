// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

// archive builds an export archive whose drives carry streamLen bytes each.
// A VM without cores gets 1, which the test policies cap.
func archive(t *testing.T, m app.ExportManifest, streamLen int) *bytes.Reader {
	t.Helper()
	if m.VM.Cores == 0 {
		m.VM.Cores = 1
	}
	return rawArchive(t, m, streamLen)
}

// rawArchive is archive with the manifest's cores and memory as given.
func rawArchive(t *testing.T, m app.ExportManifest, streamLen int) *bytes.Reader {
	t.Helper()
	m.Version = 1
	if m.VM.Name == "" {
		m.VM.Name = "imported"
	}
	if m.VM.Image == "" {
		m.VM.Image = "alpine:latest"
	}
	manifest, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	zw, err := zstd.NewWriter(&out)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	add := func(name string, data []byte) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	add("manifest.json", manifest)
	add("image.tar", []byte("image"))
	for _, d := range m.Drives {
		add("drives/"+d.Name+".btrfs", make([]byte, streamLen))
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(out.Bytes())
}

func drive(name, size string) app.ManifestDrive {
	return app.ManifestDrive{Name: name, Size: size, MountPath: "/" + name}
}

// counts returns how many VM and drive records exist.
func (e quotaEnv) counts(t *testing.T) (int, int) {
	t.Helper()
	vms, err := e.store.List(context.Background(), domain.VMFilter{})
	if err != nil {
		t.Fatal(err)
	}
	drives, err := e.store.ListDrives(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return len(vms), len(drives)
}

// seedVM stores a stopped VM with a snapshot and one drive, all owned by owner.
func (e quotaEnv) seedVM(t *testing.T, name, owner string, rootSize int64, driveSize uint64) {
	t.Helper()
	ctx := context.Background()
	for _, err := range []error{
		e.store.Create(ctx, &domain.VM{
			ID: "vm-" + name, Name: name, Owner: owner, State: domain.VMStateStopped,
			RootSize: rootSize, Cores: 2, MemoryMiB: 1 << 10, Image: "alpine:latest",
			RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
		}),
		e.store.CreateDrive(ctx, &domain.Drive{
			ID: "drv-" + name, Name: name + "-d", Owner: owner, SizeBytes: driveSize,
			MountPath: "/d", Attachments: []domain.DriveAttachment{{VMID: "vm-" + name}},
		}),
		e.store.CreateSnapshot(ctx, &domain.Snapshot{ID: "snap-" + name, VMID: "vm-" + name, Name: "s"}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestImportVMAttributesOwnerAndCapsTimeouts(t *testing.T) {
	e := newQuotaEnv(t, 5)
	e.openGate()
	res, err := e.svc.ImportVM(e.agent, archive(t, app.ExportManifest{
		VM:     app.ManifestVM{RootSize: "100M"},
		Drives: []app.ManifestDrive{drive("data", "1Ki")},
	}, 4096), false)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := e.store.Get(context.Background(), res.VM.ID)
	if err != nil {
		t.Fatal(err)
	}
	if vm.Owner != "agent-a" || vm.IdleTimeoutSec != 1800 {
		t.Errorf("vm owner = %q, idle = %d; want agent-a, 1800", vm.Owner, vm.IdleTimeoutSec)
	}
	d, err := e.store.GetDriveByName(context.Background(), "data")
	if err != nil {
		t.Fatal(err)
	}
	// The stream is bigger than the declared 1 KiB, so it is what gets charged.
	if d.Owner != "agent-a" || d.SizeBytes != 4096 {
		t.Errorf("drive owner = %q, size = %d; want agent-a, 4096", d.Owner, d.SizeBytes)
	}
}

func TestImportVMEnforcesPolicy(t *testing.T) {
	tag := []string{domain.TagDoNotReap}
	device := func(hostPath string) []app.ManifestDevice {
		return []app.ManifestDevice{{Name: "gpu", HostPath: hostPath}}
	}
	tests := []struct {
		name     string
		maxVMs   int
		manifest app.ExportManifest
		want     error
	}{
		{"max_vms", 1, app.ExportManifest{}, domain.ErrForbidden},
		{"root plus drives over storage", 9, app.ExportManifest{
			VM:     app.ManifestVM{RootSize: "1Gi"},
			Drives: []app.ManifestDrive{drive("data", "1Gi")},
		}, domain.ErrForbidden},
		{"persistent ceiling", 9, app.ExportManifest{VM: app.ManifestVM{Tags: tag}}, domain.ErrForbidden},
		{"gpu device", 9, app.ExportManifest{Devices: device("/dev/dri/renderD128")}, domain.ErrForbidden},
		{"gpu device by unclean path", 9, app.ExportManifest{Devices: device("/dev/../dev/kfd")}, domain.ErrForbidden},
		{"cdi gpu device", 9, app.ExportManifest{Devices: device("vendor.example/gpu=0")}, domain.ErrForbidden},
		{"drive without a size", 9, app.ExportManifest{Drives: []app.ManifestDrive{drive("data", "")}}, domain.ErrValidation},
		{"root size past int64", 9, app.ExportManifest{VM: app.ManifestVM{RootSize: "10000000T"}}, domain.ErrValidation},
		{"drive size past int64", 9, app.ExportManifest{Drives: []app.ManifestDrive{drive("data", "10000000T")}}, domain.ErrValidation},
		{"drive name with a path", 9, app.ExportManifest{Drives: []app.ManifestDrive{drive("../x", "1Mi")}}, domain.ErrValidation},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newQuotaEnv(t, tt.maxVMs)
			e.openGate()
			// One persistent VM already fills max_persistent_vms.
			e.seedVM(t, "seed", "agent-a", 0, 1<<20)
			if _, err := e.svc.SetTags(e.agent, "seed", tag); err != nil {
				t.Fatal(err)
			}
			_, err := e.svc.ImportVM(e.agent, archive(t, tt.manifest, 16), false)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if vms, drives := e.counts(t); vms != 1 || drives != 1 {
				t.Fatalf("records after rejection = %d VMs, %d drives", vms, drives)
			}
		})
	}
}

func TestImportVMRollbackFreesQuota(t *testing.T) {
	e := newQuotaEnv(t, 1)
	e.openGate()
	m := app.ExportManifest{Drives: []app.ManifestDrive{drive("data", "2Gi")}}
	rt := e.runtime
	rt.createErr = errors.New("boom")
	if _, err := e.svc.ImportVM(e.agent, archive(t, m, 16), false); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v, want the runtime error", err)
	}
	if vms, drives := e.counts(t); vms != 0 || drives != 0 {
		t.Fatalf("records after rollback = %d VMs, %d drives", vms, drives)
	}
	rt.createErr = nil
	if _, err := e.svc.ImportVM(e.agent, archive(t, m, 16), false); err != nil {
		t.Fatalf("import after rollback: %v", err)
	}
}

func TestImportVMRejectedDriveStreamRollsBack(t *testing.T) {
	e := newQuotaEnv(t, 1)
	e.openGate()
	m := app.ExportManifest{Drives: []app.ManifestDrive{drive("data", "1Gi"), drive("logs", "1Mi")}}
	e.volumes.receiveErr = map[string]error{"logs": fmt.Errorf("stream over limit: %w", domain.ErrValidation)}
	_, err := e.svc.ImportVM(e.agent, archive(t, m, 16), false)
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("err = %v, want a validation error", err)
	}
	if vms, drives := e.counts(t); vms != 0 || drives != 0 {
		t.Fatalf("records after rejection = %d VMs, %d drives", vms, drives)
	}
	e.volumes.mu.Lock()
	calls := strings.Join(e.volumes.calls, "; ")
	e.volumes.mu.Unlock()
	for _, want := range []string{"receive data max=1073741824", "receive logs max=1048576", "delete data"} {
		if !strings.Contains(calls, want) {
			t.Fatalf("storage calls %q lack %q", calls, want)
		}
	}
	// The reservation was released: the one-VM quota admits the next import.
	e.volumes.receiveErr = nil
	if _, err := e.svc.ImportVM(e.agent, archive(t, m, 16), false); err != nil {
		t.Fatalf("import after rejection: %v", err)
	}
}

func TestCloneSnapshotOwnerAndResources(t *testing.T) {
	e := newQuotaEnv(t, 5)
	e.openGate()
	e.seedVM(t, "src", "someone-else", 1<<20, 1<<20)
	if _, err := e.svc.UpdateStopGrace(context.Background(), "src", 300); err != nil {
		t.Fatal(err)
	}
	ctx, tries := context.Background(), 5
	if _, err := e.svc.UpdateRestartPolicyWithLimit(ctx, "src", domain.RestartPolicyAlways, domain.RestartStrategyFixed, &tries); err != nil {
		t.Fatal(err)
	}
	src, err := e.svc.UpdateHealthCheck(ctx, "src", &domain.HealthCheck{HTTP: &domain.HTTPHealthCheck{Port: 80}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.SetHealthStatus(ctx, src.ID, domain.HealthStatus{GaveUp: true, Restarts: 3}); err != nil {
		t.Fatal(err)
	}
	clone, err := e.svc.CloneSnapshot(e.agent, "src", "s", "copy")
	if err != nil {
		t.Fatal(err)
	}
	vm, err := e.store.Get(context.Background(), clone.ID)
	if err != nil {
		t.Fatal(err)
	}
	if vm.Owner != "agent-a" || vm.Cores != 2 || vm.MemoryMiB != 1<<10 || vm.IdleTimeoutSec != 1800 {
		t.Errorf("clone = %+v, want owner agent-a, 2 cores, 1 GiB, idle 1800", vm)
	}
	if vm.StopGraceSec != 300 {
		t.Errorf("clone stop grace = %d, want 300", vm.StopGraceSec)
	}
	if !reflect.DeepEqual(vm.HealthCheck, src.HealthCheck) || vm.RestartMaxTries != 5 {
		t.Errorf("clone health check = %+v, max tries %d", vm.HealthCheck, vm.RestartMaxTries)
	}
	if vm.Health != (domain.HealthStatus{}) {
		t.Errorf("clone took over the health status %+v", vm.Health)
	}
	drives, err := e.store.GetDrivesByVM(context.Background(), clone.ID)
	if err != nil || len(drives) != 1 || drives[0].Owner != "agent-a" {
		t.Fatalf("cloned drives = %+v, %v", drives, err)
	}
}

func TestCloneSnapshotEnforcesQuotas(t *testing.T) {
	tests := []struct {
		name      string
		maxVMs    int
		rootSize  int64
		driveSize uint64
		ownVM     bool
	}{
		{name: "max_vms", maxVMs: 1, ownVM: true},
		{name: "max_cores", maxVMs: 9, ownVM: true}, // the seed and one clone use all 4
		{name: "storage", maxVMs: 9, rootSize: 1 << 30, driveSize: 1<<30 + 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newQuotaEnv(t, tt.maxVMs)
			e.openGate()
			owner := "someone-else"
			if tt.ownVM {
				owner = "agent-a"
			}
			e.seedVM(t, "src", owner, tt.rootSize, tt.driveSize)
			want := 1
			if tt.name == "max_cores" {
				if _, err := e.svc.CloneSnapshot(e.agent, "src", "s", "first"); err != nil {
					t.Fatal(err)
				}
				want = 2
			}
			_, err := e.svc.CloneSnapshot(e.agent, "src", "s", "copy")
			wantForbidden(t, "clone", err)
			if vms, drives := e.counts(t); vms != want || drives != want {
				t.Fatalf("records = %d VMs, %d drives; want %d", vms, drives, want)
			}
		})
	}
}

func TestExpandRootSizePolicy(t *testing.T) {
	e := newQuotaEnv(t, 5)
	e.openGate()
	e.seedVM(t, "mine", "agent-a", 1<<20, 1<<30)
	e.seedVM(t, "theirs", "someone-else", 1<<20, 1<<20)

	wantForbidden(t, "not the owner", e.svc.ExpandRootSize(e.agent, "theirs", 2<<20))
	wantForbidden(t, "over storage", e.svc.ExpandRootSize(e.agent, "mine", 1<<30+1))
	if err := e.svc.ExpandRootSize(e.agent, "mine", 1<<62); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("huge size: err = %v, want ErrValidation", err)
	}
	for what, err := range map[string]error{
		"owner up to the limit": e.svc.ExpandRootSize(e.agent, "mine", 1<<30),
		"admin":                 e.svc.ExpandRootSize(e.admin, "theirs", 2<<20),
		"loopback":              e.svc.ExpandRootSize(e.loopback, "theirs", 4<<30),
	} {
		if err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestCreateDriveRejectsSizePastInt64(t *testing.T) {
	e := newQuotaEnv(t, 5)
	e.openGate()
	_, err := e.svc.CreateDrive(e.agent, domain.CreateDriveParams{Name: "huge", Size: "10000000T", MountPath: "/d"})
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("err = %v, want ErrValidation", err)
	}
}

// As in TestQuotaCountsInFlightRequests, the first request is held between its
// quota check and its store write.
func TestQuotaCountsInFlightImportCloneExpand(t *testing.T) {
	createVM := func(t *testing.T, e quotaEnv) error {
		_, err := e.svc.CreateVM(e.agent, domain.CreateVMParams{Name: "other", Cores: 1})
		return err
	}
	createDrive := func(size string) func(*testing.T, quotaEnv) error {
		return func(_ *testing.T, e quotaEnv) error {
			_, err := e.svc.CreateDrive(e.agent, domain.CreateDriveParams{Name: "other", Size: size, MountPath: "/d"})
			return err
		}
	}
	importVM := func(t *testing.T, e quotaEnv) error {
		_, err := e.svc.ImportVM(e.agent, archive(t, app.ExportManifest{}, 0), false)
		return err
	}
	clone := func(_ *testing.T, e quotaEnv) error {
		_, err := e.svc.CloneSnapshot(e.agent, "seed", "s", "copy")
		return err
	}
	expand := func(_ *testing.T, e quotaEnv) error {
		return e.svc.ExpandRootSize(e.agent, "seed", 1<<30)
	}
	// The seed VM uses 512 MiB of drive, 1 MiB of root and 1 VM.
	tests := []struct {
		name          string
		maxVMs        int
		first, second func(*testing.T, quotaEnv) error
	}{
		{"import holds a VM", 2, importVM, createVM},
		{"clone holds a VM", 2, clone, createVM},
		{"clone holds storage", 9, clone, createDrive("1025Mi")},
		{"expand holds storage", 9, expand, createDrive("600Mi")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newQuotaEnv(t, tt.maxVMs)
			e.seedVM(t, "seed", "agent-a", 1<<20, 1<<29)
			done := make(chan error, 1)
			go func() { done <- tt.first(t, e) }()
			select {
			case <-e.gate.entered:
			case err := <-done:
				t.Fatalf("first request finished early: %v", err)
			}
			err := tt.second(t, e)
			close(e.gate.release)
			wantForbidden(t, "second request", err)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestExpandRootSizeInParallel(t *testing.T) {
	e := newQuotaEnv(t, 9)
	e.openGate()
	for _, name := range []string{"a", "b", "c"} {
		e.seedVM(t, name, "agent-a", 1<<20, 1<<20)
	}
	var wg sync.WaitGroup
	for _, name := range []string{"a", "b", "c", "a", "b", "c"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := e.svc.ExpandRootSize(e.agent, name, 1<<30)
			// A repeat of an expansion that already happened is a validation error.
			if err != nil && !errors.Is(err, domain.ErrForbidden) && !errors.Is(err, domain.ErrValidation) {
				t.Errorf("expand %s: %v", name, err)
			}
		}()
	}
	wg.Wait()
	vms, err := e.store.List(context.Background(), domain.VMFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, vm := range vms {
		total += vm.RootSize
	}
	// Only one 1 GiB root fits under the 2 GiB limit beside the others.
	if total != 1<<30+2<<20 {
		t.Fatalf("total root size = %d, want one expansion", total)
	}
}
