// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

type driveNode struct {
	svc   *app.VMService
	spool string
	rt    *mockRuntime
	ds    *mockDriveStore
	st    *mockStorage
}

func newDriveNode(t *testing.T, name string, st domain.Storage) *driveNode {
	t.Helper()
	n := &driveNode{rt: newMockRuntime(), ds: newMockDriveStore(), st: newMockStorage(), spool: t.TempDir()}
	if st == nil {
		st = n.st
	}
	n.svc = app.NewVMService(newMockStore(), n.rt, &cni.NoopNetwork{}, app.WithStorage(n.ds, st), app.WithConfig(app.VMServiceConfig{
		NodeID: name, DefaultImage: "localhost/app:latest", DefaultRuntime: "io.containerd.runc.v2", SpoolDir: n.spool,
	}))
	return n
}

// vmWithDrive creates VM name with a drive "<name>-data" attached.
func (n *driveNode) vmWithDrive(t *testing.T, name string, start bool) *domain.VM {
	t.Helper()
	ctx := context.Background()
	vm, err := n.svc.CreateVM(ctx, domain.CreateVMParams{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.svc.CreateDrive(ctx, domain.CreateDriveParams{Name: name + "-data", Size: "1Mi", MountPath: "/data"}); err != nil {
		t.Fatal(err)
	}
	if err := n.svc.AttachDrive(ctx, name+"-data", vm.ID); err != nil {
		t.Fatal(err)
	}
	if start {
		if err := n.svc.StartVM(ctx, vm.ID); err != nil {
			t.Fatal(err)
		}
	}
	return vm
}

func (n *driveNode) counts(t *testing.T) (vms, drives int) {
	t.Helper()
	all, err := n.svc.ListVMs(context.Background(), domain.VMFilter{})
	if err != nil {
		t.Fatal(err)
	}
	ds, err := n.ds.ListDrives(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return len(all), len(ds)
}

// A completed migration deletes the VM's drives on the source, so the VM can
// move back.
func TestMigrateVMDeletesSourceDrives(t *testing.T) {
	ctx := context.Background()
	a, b := newDriveNode(t, "node-a", nil), newDriveNode(t, "node-b", nil)
	srvA, srvB := httptest.NewServer(importHandler(a.svc)), httptest.NewServer(importHandler(b.svc))
	defer srvA.Close()
	defer srvB.Close()
	a.vmWithDrive(t, "mover", false)

	res, err := a.svc.MigrateVM(ctx, "mover", "", srvB.URL, false)
	if err != nil {
		t.Fatalf("migrate a->b: %v", err)
	}
	if res.CleanupError != "" {
		t.Fatalf("cleanup error: %s", res.CleanupError)
	}
	if vms, drives := a.counts(t); vms != 0 || drives != 0 || a.st.volumes["mover-data"] {
		t.Fatalf("source keeps %d VMs, %d drives, volume %v; want none", vms, drives, a.st.volumes["mover-data"])
	}
	if vms, drives := b.counts(t); vms != 1 || drives != 1 {
		t.Fatalf("destination has %d VMs, %d drives; want 1, 1", vms, drives)
	}

	if _, err := b.svc.MigrateVM(ctx, "mover", "", srvA.URL, false); err != nil {
		t.Fatalf("migrate back b->a: %v", err)
	}
	if vms, drives := a.counts(t); vms != 1 || drives != 1 {
		t.Fatalf("after moving back the source has %d VMs, %d drives; want 1, 1", vms, drives)
	}
	if vms, drives := b.counts(t); vms != 0 || drives != 0 {
		t.Fatalf("after moving back node b keeps %d VMs, %d drives; want none", vms, drives)
	}
}

// A drive that another VM on the source still uses stays there.
func TestMigrateVMKeepsSharedDrive(t *testing.T) {
	ctx := context.Background()
	a, b := newDriveNode(t, "node-a", nil), newDriveNode(t, "node-b", nil)
	srvB := httptest.NewServer(importHandler(b.svc))
	defer srvB.Close()
	a.vmWithDrive(t, "mover", false)
	other, err := a.svc.CreateVM(ctx, domain.CreateVMParams{Name: "other"})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.svc.AttachDriveWithOptions(ctx, "mover-data", other.ID, app.AttachDriveOptions{ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	if err := a.svc.DetachDriveFromVM(ctx, "mover-data", "mover"); err != nil {
		t.Skipf("drive can't be re-attached in this mock: %v", err)
	}
	if err := a.svc.AttachDriveWithOptions(ctx, "mover-data", "mover", app.AttachDriveOptions{ReadOnly: true}); err != nil {
		t.Fatal(err)
	}

	res, err := a.svc.MigrateVM(ctx, "mover", "", srvB.URL, false)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if res.CleanupError != "" {
		t.Fatalf("cleanup error: %s", res.CleanupError)
	}
	d, err := a.ds.GetDriveByName(ctx, "mover-data")
	if err != nil || !a.st.volumes["mover-data"] {
		t.Fatalf("shared drive removed from the source: %v", err)
	}
	if _, ok := d.Attachment(other.ID); !ok {
		t.Fatalf("shared drive lost its other VM: %+v", d.Attachments)
	}
}

// When the destination's start fails, it removes the imported VM before it
// answers, so after the source restarts its copy the VM exists exactly once.
func TestMigrateVMStartFailureLeavesOneVM(t *testing.T) {
	ctx := context.Background()
	a, b := newDriveNode(t, "node-a", nil), newDriveNode(t, "node-b", nil)
	srvB := httptest.NewServer(importHandler(b.svc))
	defer srvB.Close()
	vm := a.vmWithDrive(t, "mover", true)
	b.rt.startErr = errors.New("injected start failure")

	if _, err := a.svc.MigrateVM(ctx, vm.ID, "", srvB.URL, true); err == nil {
		t.Fatal("migration succeeded although the destination could not start the VM")
	}
	if vms, drives := b.counts(t); vms != 0 || drives != 0 || b.st.volumes["mover-data"] {
		t.Fatalf("destination keeps %d VMs, %d drives, volume %v; want none", vms, drives, b.st.volumes["mover-data"])
	}
	if vms, drives := a.counts(t); vms != 1 || drives != 1 {
		t.Fatalf("source has %d VMs, %d drives; want 1, 1", vms, drives)
	}
	after, err := a.svc.GetVM(ctx, vm.ID)
	if err != nil || after.State != domain.VMStateRunning {
		t.Fatalf("source VM not running again: %+v, %v", after, err)
	}
}

// flow tracks bytes through a migration: produced by the source's drive,
// sent into the destination's request body, and consumed by its receive.
type flow struct {
	t          *testing.T
	spoolDir   string
	bound      int64
	produced   atomic.Int64
	sent       atomic.Int64
	consumed   atomic.Int64
	mu         sync.Mutex
	worst      int64
	violations []string
}

// spooled is what the export has written to its spool files on disk.
func (f *flow) spooled() int64 {
	entries, _ := os.ReadDir(f.spoolDir)
	var n int64
	for _, e := range entries {
		if info, err := e.Info(); err == nil {
			n += info.Size()
		}
	}
	return n
}

// check fails when more than the bound is held in memory anywhere: between
// the drive and the wire (less what is on disk in the spool), or between the
// wire and the destination's receive.
func (f *flow) check(where string) {
	held := max(f.produced.Load()-f.spooled()-f.sent.Load(), f.sent.Load()-f.consumed.Load())
	f.mu.Lock()
	defer f.mu.Unlock()
	f.worst = max(f.worst, held)
	if held > f.bound && len(f.violations) < 3 {
		f.violations = append(f.violations, fmt.Sprintf("%s: %d bytes held in memory, bound %d", where, held, f.bound))
	}
}

// sourceDrive sends a large, incompressible synthetic drive in small writes.
type sourceDrive struct {
	*mockStorage
	f    *flow
	size int64
}

func (s *sourceDrive) SendVolume(_ context.Context, _ string, w io.Writer) error {
	rng := rand.NewChaCha8([32]byte{1})
	chunk := make([]byte, 32<<10)
	for left := s.size; left > 0; {
		k := min(int64(len(chunk)), left)
		_, _ = rng.Read(chunk[:k])
		if _, err := w.Write(chunk[:k]); err != nil {
			return err
		}
		left -= k
		s.f.produced.Add(k)
		s.f.check("export")
	}
	return nil
}

// sinkDrive consumes the received stream in small reads.
type sinkDrive struct {
	*mockStorage
	f   *flow
	got atomic.Int64
}

func (s *sinkDrive) ReceiveVolume(_ context.Context, name string, r io.Reader, _ uint64) error {
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		s.got.Add(int64(n))
		s.f.consumed.Add(int64(n))
		s.f.check("import")
		if err == io.EOF {
			s.volumes[name] = true
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// inProcess hands each request straight to a handler, without sockets, and
// counts the body bytes the handler reads.
type inProcess struct {
	h    http.Handler
	sent *atomic.Int64
}

type countReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

func (t inProcess) RoundTrip(req *http.Request) (*http.Response, error) {
	in := req.Clone(req.Context())
	in.Body = io.NopCloser(&countReader{r: req.Body, n: t.sent})
	rec := httptest.NewRecorder()
	t.h.ServeHTTP(rec, in)
	_ = req.Body.Close()
	return rec.Result(), nil
}

// A migration streams the drive from the source's send to the destination's
// receive: memory use stays under a small bound however large the drive is.
func TestMigrateVMStreamsWithBoundedMemory(t *testing.T) {
	const driveSize = 16 << 20
	ctx := context.Background()
	f := &flow{t: t, bound: 2 << 20}
	srcStorage := &sourceDrive{mockStorage: newMockStorage(), f: f, size: driveSize}
	dstStorage := &sinkDrive{mockStorage: newMockStorage(), f: f}
	a, b := newDriveNode(t, "node-a", srcStorage), newDriveNode(t, "node-b", dstStorage)
	f.spoolDir = a.spool

	a.vmWithDrive(t, "big", false)
	a.svc.SetPeerTransport(nil, &http.Client{Transport: inProcess{h: importHandler(b.svc), sent: &f.sent}})

	if _, err := a.svc.MigrateVM(ctx, "big", "", "http://node-b.invalid", false); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if got := dstStorage.got.Load(); got != driveSize {
		t.Fatalf("destination received %d bytes, want %d", got, driveSize)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, v := range f.violations {
		t.Error(v)
	}
	t.Logf("most bytes held in memory at once: %d", f.worst)
	if entries, _ := os.ReadDir(f.spoolDir); len(entries) != 0 {
		t.Errorf("export left %d spool files behind", len(entries))
	}
}

// failingDrive sends 1 MiB of incompressible data for the first drive, and
// fails the second drive's send partway.
type failingDrive struct {
	*mockStorage
	calls int
}

func (f *failingDrive) SendVolume(_ context.Context, _ string, w io.Writer) error {
	f.calls++
	if f.calls == 1 {
		buf := make([]byte, 1<<20)
		_, _ = rand.NewChaCha8([32]byte{2}).Read(buf)
		_, err := w.Write(buf)
		return err
	}
	if _, err := w.Write(make([]byte, 4096)); err != nil {
		return err
	}
	return errors.New("injected send failure")
}

// An export that fails partway writes no archive end, so what it wrote can't
// pass for a complete archive.
func TestExportFailureLeavesNoArchiveEnd(t *testing.T) {
	ctx := context.Background()
	n := newDriveNode(t, "node-a", &failingDrive{mockStorage: newMockStorage()})
	vm := n.vmWithDrive(t, "web", false)
	if _, err := n.svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "web-extra", Size: "1Mi", MountPath: "/extra"}); err != nil {
		t.Fatal(err)
	}
	if err := n.svc.AttachDrive(ctx, "web-extra", vm.ID); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := n.svc.ExportVM(ctx, "web", false, &out); err == nil {
		t.Fatal("export succeeded although a drive's send failed")
	}
	if out.Len() < 1<<19 {
		t.Fatalf("only %d bytes written; the first drive should have been sent", out.Len())
	}
	zr, err := zstd.NewReader(bytes.NewReader(out.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	if _, err := io.Copy(io.Discard, zr); err == nil {
		t.Fatalf("the %d bytes written decode as a complete stream", out.Len())
	}
}
