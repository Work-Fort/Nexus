// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

func newLogSvc(t *testing.T, maxBytes int64) (*app.VMService, *mockStore, *mockRuntime, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "vm-logs")
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{}, app.WithConfig(app.VMServiceConfig{
		DefaultImage:   "alpine",
		DefaultRuntime: "io.containerd.runc.v2",
		VMLogDir:       dir,
		VMLogMaxBytes:  maxBytes,
	}))
	return svc, store, rt, dir
}

func writeLog(t *testing.T, path, data string, mtime time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(data); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if !mtime.IsZero() {
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
}

func startedVM(t *testing.T, svc *app.VMService, params domain.CreateVMParams) *domain.VM {
	t.Helper()
	vm, err := svc.CreateVM(context.Background(), params)
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}
	if err := svc.StartVM(context.Background(), vm.ID); err != nil {
		t.Fatalf("StartVM: %v", err)
	}
	got, err := svc.GetVM(context.Background(), vm.ID)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestVMLogs_StartCapturesAndDeleteRemoves(t *testing.T) {
	svc, _, rt, dir := newLogSvc(t, 0)
	vm := startedVM(t, svc, domain.CreateVMParams{Name: "logged"})
	want := filepath.Join(dir, vm.ID+".log")
	if rt.lastStartLogPath != want {
		t.Fatalf("start log path = %q, want %q", rt.lastStartLogPath, want)
	}
	writeLog(t, want, "hello\n", time.Time{})
	writeLog(t, want+".1", "older\n", time.Time{})
	if err := svc.DeleteVM(context.Background(), vm.ID); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{want, want + ".1"} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s not removed: %v", p, err)
		}
	}
}

func TestVMLogs_NotCaptured(t *testing.T) {
	ctx := context.Background()
	svc, store, rt, dir := newLogSvc(t, 0)
	reason := func(svc *app.VMService, id string) string {
		t.Helper()
		tail, err := svc.TailVMLog(ctx, id, 10, 0)
		if err != nil {
			t.Fatal(err)
		}
		return tail.NotCaptured
	}

	idle, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "never-started"})
	if err != nil {
		t.Fatal(err)
	}
	if got := reason(svc, idle.ID); got != "" {
		t.Errorf("never started: %q, want nothing", got)
	}

	// Started, but no log: an earlier version discarded its output.
	vm := startedVM(t, svc, domain.CreateVMParams{Name: "vm"})
	if got := reason(svc, vm.ID); got == "" {
		t.Error("started without a log file: no reason")
	}
	logPath := filepath.Join(dir, vm.ID+".log")
	writeLog(t, logPath, "", time.Time{})
	if got := reason(svc, vm.ID); got != "" {
		t.Errorf("silent but captured: %q, want nothing", got)
	}

	rt.lastStartLogReport("no logger")
	if got := reason(svc, vm.ID); got != "no logger" {
		t.Errorf("reason = %q", got)
	}
	// The VM outlives the daemon, and so must the reason.
	restarted := app.NewVMService(store, rt, &cni.NoopNetwork{}, app.WithConfig(app.VMServiceConfig{VMLogDir: dir}))
	if got := reason(restarted, vm.ID); got != "no logger" {
		t.Errorf("reason after a daemon restart = %q", got)
	}
	rt.lastStartLogReport("")
	if got := reason(svc, vm.ID); got != "" {
		t.Errorf("captured again: %q, want nothing", got)
	}

	rt.lastStartLogReport("no logger")
	writeLog(t, logPath+domain.LogMarkerSuffix, "", time.Time{})
	if err := svc.DeleteVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(logPath + "*"); len(left) != 0 {
		t.Errorf("left after delete: %v", left)
	}
}

func TestVMLogs_DisabledWithoutLogDir(t *testing.T) {
	store := newMockStore()
	rt := newMockRuntime()
	svc := app.NewVMService(store, rt, &cni.NoopNetwork{})
	vm := startedVM(t, svc, domain.CreateVMParams{Name: "nolog"})
	if rt.lastStartLogPath != "" {
		t.Fatalf("log path = %q, want none", rt.lastStartLogPath)
	}
	if _, err := svc.TailVMLog(context.Background(), vm.ID, 10, 0); !errors.Is(err, domain.ErrUnavailable) {
		t.Fatalf("TailVMLog err = %v, want ErrUnavailable", err)
	}
}

func TestVMLogs_BoundedRotationAndTail(t *testing.T) {
	svc, _, _, dir := newLogSvc(t, 32)
	ctx := context.Background()
	vm := startedVM(t, svc, domain.CreateVMParams{Name: "rotating"})
	active := filepath.Join(dir, vm.ID+".log")

	var b strings.Builder
	for i := 1; i <= 6; i++ {
		b.WriteString("line-0" + string(rune('0'+i)) + "\n") // 8 bytes each
	}
	writeLog(t, active, b.String(), time.Time{})

	// 48 bytes > 32: the read sweeps, keeping the newest 32 bytes in .1.
	tail, err := svc.TailVMLog(ctx, vm.Name, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"line-03", "line-04", "line-05", "line-06"}; !reflect.DeepEqual(tail.Lines, want) {
		t.Fatalf("lines after rotation = %q, want %q", tail.Lines, want)
	}
	if fi, _ := os.Stat(active); fi.Size() != 0 {
		t.Fatalf("active log size = %d, want 0 after rotation", fi.Size())
	}
	if fi, _ := os.Stat(active + ".1"); fi.Size() != 32 {
		t.Fatalf("rotated log size = %d, want 32", fi.Size())
	}

	writeLog(t, active, "line-07\n", time.Time{})
	tail, err = svc.TailVMLog(ctx, vm.ID, 3, 0)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"line-05", "line-06", "line-07"}; !reflect.DeepEqual(tail.Lines, want) {
		t.Fatalf("tail 3 across files = %q, want %q", tail.Lines, want)
	}
	// Offsets count the 48 bytes rotated away.
	if tail.Offset != 56 {
		t.Fatalf("offset = %d, want 56", tail.Offset)
	}

	// Following from the offset returns only new output.
	writeLog(t, active, "line-08\n", time.Time{})
	data, next, err := svc.ReadVMLogFrom(vm.ID, tail.Offset, 0)
	if err != nil || string(data) != "line-08\n" || next != 64 {
		t.Fatalf("ReadVMLogFrom = %q, %d, %v", data, next, err)
	}
	// A file that shrank without rotation restarts at its beginning.
	if err := os.Truncate(active, 0); err != nil {
		t.Fatal(err)
	}
	writeLog(t, active, "x\n", time.Time{})
	data, next, err = svc.ReadVMLogFrom(vm.ID, next, 0)
	if err != nil || string(data) != "x\n" || next != 50 {
		t.Fatalf("ReadVMLogFrom after shrink = %q, %d, %v", data, next, err)
	}
}

// eightByteLines returns lines "line-<from>" to "line-<to>", 8 bytes each.
func eightByteLines(from, to int) string {
	var b strings.Builder
	for i := from; i <= to; i++ {
		fmt.Fprintf(&b, "line-%02d\n", i)
	}
	return b.String()
}

func TestVMLogs_ResumeAcrossRotationHasNoGap(t *testing.T) {
	svc, _, _, dir := newLogSvc(t, 32)
	ctx := context.Background()
	vm := startedVM(t, svc, domain.CreateVMParams{Name: "resume"})
	active := filepath.Join(dir, vm.ID+".log")

	writeLog(t, active, eightByteLines(1, 3), time.Time{})
	tail, err := svc.TailVMLog(ctx, vm.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := []int64{tail.Records[0].Offset, tail.Records[1].Offset, tail.Records[2].Offset, tail.Offset}; !reflect.DeepEqual(got, []int64{0, 8, 16, 24}) {
		t.Fatalf("offsets before rotation = %v", got)
	}
	resume := tail.Records[2].Offset // the last event the reader saw

	// More output, then a rotation, before the reader comes back: line-03
	// to line-06 are now only in the backup.
	writeLog(t, active, eightByteLines(4, 6), time.Time{})
	if _, err := svc.TailVMLog(ctx, vm.ID, 0, 0); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(active); fi.Size() != 0 {
		t.Fatalf("active size = %d, want 0 after rotation", fi.Size())
	}
	writeLog(t, active, eightByteLines(7, 7), time.Time{})

	// Resuming sends the event at the offset again, then everything after
	// it, from the backup on into the active file.
	data, next, err := svc.ReadVMLogFrom(vm.ID, resume, 0)
	if err != nil || string(data) != eightByteLines(3, 7) || next != 56 {
		t.Fatalf("ReadVMLogFrom(%d) = %q, %d, %v", resume, data, next, err)
	}
	// A small max stops at the end of the backup, and the next read goes on.
	data, next, err = svc.ReadVMLogFrom(vm.ID, resume, 32)
	if err != nil || string(data) != eightByteLines(3, 6) || next != 48 {
		t.Fatalf("ReadVMLogFrom(%d, 32) = %q, %d, %v", resume, data, next, err)
	}
	data, next, err = svc.ReadVMLogFrom(vm.ID, next, 32)
	if err != nil || string(data) != eightByteLines(7, 7) || next != 56 {
		t.Fatalf("ReadVMLogFrom(48, 32) = %q, %d, %v", data, next, err)
	}

	// The tail's records carry the same offsets across both files.
	tail, err = svc.TailVMLog(ctx, vm.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	var offs []int64
	for _, r := range tail.Records {
		offs = append(offs, r.Offset)
	}
	if want := []int64{16, 24, 32, 40, 48}; !reflect.DeepEqual(offs, want) || tail.Offset != 56 {
		t.Fatalf("tail offsets = %v, %d; want %v, 56", offs, tail.Offset, want)
	}
	data, _, err = svc.ReadVMLogFrom(vm.ID, tail.Records[1].Offset, 0)
	if err != nil || string(data) != eightByteLines(4, 7) {
		t.Fatalf("resume from a backup record = %q, %v", data, err)
	}
}

func TestVMLogs_OffsetOlderThanBackupStartsAtOldestLine(t *testing.T) {
	// A 30-byte cap cuts line-03 in two: the backup starts at line-04.
	svc, _, _, dir := newLogSvc(t, 30)
	ctx := context.Background()
	vm := startedVM(t, svc, domain.CreateVMParams{Name: "old"})
	active := filepath.Join(dir, vm.ID+".log")

	writeLog(t, active, eightByteLines(1, 6), time.Time{})
	if _, err := svc.TailVMLog(ctx, vm.ID, 0, 0); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(active + ".1"); string(b) != eightByteLines(4, 6) {
		t.Fatalf("backup = %q, want whole lines from line-04", b)
	}
	writeLog(t, active, eightByteLines(7, 7), time.Time{})
	for _, off := range []int64{0, 8, 23} {
		data, next, err := svc.ReadVMLogFrom(vm.ID, off, 0)
		if err != nil || string(data) != eightByteLines(4, 7) || next != 56 {
			t.Fatalf("ReadVMLogFrom(%d) = %q, %d, %v", off, data, next, err)
		}
	}

	// A second rotation keeps counting from the first: the backup now holds
	// line-09 to line-11 (offsets 64 to 88).
	writeLog(t, active, eightByteLines(8, 11), time.Time{}) // active is 40 bytes
	if _, err := svc.TailVMLog(ctx, vm.ID, 0, 0); err != nil {
		t.Fatal(err)
	}
	writeLog(t, active, eightByteLines(12, 12), time.Time{})
	data, next, err := svc.ReadVMLogFrom(vm.ID, 72, 0)
	if err != nil || string(data) != eightByteLines(10, 12) || next != 96 {
		t.Fatalf("ReadVMLogFrom(72) after second rotation = %q, %d, %v", data, next, err)
	}
	data, _, err = svc.ReadVMLogFrom(vm.ID, 0, 0)
	if err != nil || string(data) != eightByteLines(9, 12) {
		t.Fatalf("ReadVMLogFrom(0) after second rotation = %q, %v", data, err)
	}
}

func TestVMLogs_TailByteCapCutsGiantLine(t *testing.T) {
	svc, _, _, dir := newLogSvc(t, 1<<20)
	vm := startedVM(t, svc, domain.CreateVMParams{Name: "giant"})
	writeLog(t, filepath.Join(dir, vm.ID+".log"), "first\n"+strings.Repeat("x", 100), time.Time{})
	tail, err := svc.TailVMLog(context.Background(), vm.ID, 10, 10)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{strings.Repeat("x", 10)}; !reflect.DeepEqual(tail.Lines, want) {
		t.Fatalf("lines = %q, want %q", tail.Lines, want)
	}
}

func TestVMLogs_OutputRefreshesIdleTimerUntilMaxDuration(t *testing.T) {
	svc, _, _, dir := newLogSvc(t, 0)
	ctx := context.Background()
	vm := startedVM(t, svc, domain.CreateVMParams{Name: "chatty", IdleTimeoutSec: 10, MaxDurationSec: 30})
	start := *vm.StartedAt
	active := filepath.Join(dir, vm.ID+".log")

	// PID 1 wrote at start+8s: idle only 4s at start+12s.
	writeLog(t, active, "working\n", start.Add(8*time.Second))
	if n := svc.ReapExpiredVMs(ctx, start.Add(12*time.Second)); n != 0 {
		t.Fatalf("reaped %d at +12s, want 0 (recent output)", n)
	}
	// More output at start+20s keeps it alive at +25s.
	writeLog(t, active, "still working\n", start.Add(20*time.Second))
	if n := svc.ReapExpiredVMs(ctx, start.Add(25*time.Second)); n != 0 {
		t.Fatalf("reaped %d at +25s, want 0", n)
	}
	// Output at +29s does not extend past the max duration.
	writeLog(t, active, "more\n", start.Add(29*time.Second))
	events, unsubscribe := svc.SubscribeEvents()
	defer unsubscribe()
	if n := svc.ReapExpiredVMs(ctx, start.Add(31*time.Second)); n != 1 {
		t.Fatalf("reaped %d at +31s, want 1 (max duration)", n)
	}
	ev := <-events
	if ev.Type != app.VMEventReaped || ev.Reason != app.ReapReasonMaxDuration || ev.VMID != vm.ID || ev.VMName != "chatty" {
		t.Fatalf("event = %+v", ev)
	}
}

func TestVMLogs_SilentVMIsReapedIdle(t *testing.T) {
	svc, _, _, dir := newLogSvc(t, 0)
	ctx := context.Background()
	vm := startedVM(t, svc, domain.CreateVMParams{Name: "quiet", IdleTimeoutSec: 10})
	start := *vm.StartedAt
	writeLog(t, filepath.Join(dir, vm.ID+".log"), "boot\n", start.Add(time.Second))
	events, unsubscribe := svc.SubscribeEvents()
	defer unsubscribe()
	if n := svc.ReapExpiredVMs(ctx, start.Add(12*time.Second)); n != 1 {
		t.Fatalf("reaped %d, want 1", n)
	}
	if ev := <-events; ev.Reason != app.ReapReasonIdleTimeout || ev.ExitCode != nil {
		t.Fatalf("event = %+v", ev)
	}
}

func TestHeartbeatVM(t *testing.T) {
	svc, _, _, _ := newLogSvc(t, 0)
	ctx := context.Background()
	vm := startedVM(t, svc, domain.CreateVMParams{Name: "beat", IdleTimeoutSec: 10})
	got, ts, err := svc.HeartbeatVM(ctx, "beat")
	if err != nil || got.ID != vm.ID || ts.Before(*vm.StartedAt) {
		t.Fatalf("HeartbeatVM = %+v, %v, %v", got, ts, err)
	}
	// The heartbeat counts as activity: not idle 9s after it.
	if n := svc.ReapExpiredVMs(ctx, ts.Add(9*time.Second)); n != 0 {
		t.Fatalf("reaped %d after heartbeat, want 0", n)
	}
	if err := svc.StopVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.HeartbeatVM(ctx, vm.ID); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("heartbeat on stopped VM err = %v, want ErrInvalidState", err)
	}
	if _, _, err := svc.HeartbeatVM(ctx, "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("heartbeat on missing VM err = %v, want ErrNotFound", err)
	}
}

func TestExitMetadata_StopAndStart(t *testing.T) {
	svc, store, _, _ := newLogSvc(t, 0)
	ctx := context.Background()
	vm := startedVM(t, svc, domain.CreateVMParams{Name: "meta"})
	if err := svc.StopVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	got, _ := store.Get(ctx, vm.ID)
	if got.State != domain.VMStateStopped || got.ExitReason != domain.ExitReasonStopped || got.LastExitCode != nil || got.StoppedAt == nil {
		t.Fatalf("after stop: %+v", got)
	}
	code := 2
	if err := store.RecordExit(ctx, vm.ID, &code, domain.ExitReasonCrashed, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := svc.StartVM(ctx, vm.ID); err != nil {
		t.Fatal(err)
	}
	got, _ = store.Get(ctx, vm.ID)
	if got.LastExitCode != nil || got.ExitReason != "" {
		t.Fatalf("after start: exit metadata not cleared: %+v", got)
	}
}

func TestStoppedTTL_DefaultsAndValidation(t *testing.T) {
	svc, _, _, _ := newLogSvc(t, 0)
	ctx := context.Background()
	for i, tc := range []struct {
		name string
		p    domain.CreateVMParams
		want int
	}{
		{"unbounded local VM keeps none", domain.CreateVMParams{}, 0},
		{"idle timeout gets default", domain.CreateVMParams{IdleTimeoutSec: 60}, app.DefaultStoppedTTLSec},
		{"max duration gets default", domain.CreateVMParams{MaxDurationSec: 60}, app.DefaultStoppedTTLSec},
		{"explicit kept", domain.CreateVMParams{StoppedTTLSec: 30}, 30},
		{"explicit kept with timeouts", domain.CreateVMParams{IdleTimeoutSec: 60, StoppedTTLSec: 5000}, 5000},
	} {
		tc.p.Name = "ttl-" + string(rune('a'+i))
		vm, err := svc.CreateVM(ctx, tc.p)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if vm.StoppedTTLSec != tc.want {
			t.Errorf("%s: stopped_ttl_sec = %d, want %d", tc.name, vm.StoppedTTLSec, tc.want)
		}
	}
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "neg", StoppedTTLSec: -1}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("negative stopped_ttl_sec err = %v, want ErrValidation", err)
	}
}

func TestStoppedTTL_PolicyClamp(t *testing.T) {
	for _, tc := range []struct {
		name, limits         string
		requested, wantTTL   int
		cfgDefault           int
		wantDefaultFromLimit bool
	}{
		{name: "policy cap applies by default", limits: `"stopped_ttl_sec": 120`, requested: 0, wantTTL: 120},
		{name: "policy cap clamps request", limits: `"stopped_ttl_sec": 120`, requested: 999, wantTTL: 120},
		{name: "shorter request kept", limits: `"stopped_ttl_sec": 120`, requested: 60, wantTTL: 60},
		{name: "daemon default without policy value", limits: `"max_vms": 0`, requested: 0, wantTTL: 300, cfgDefault: 300},
		{name: "builtin default", limits: `"max_vms": 0`, requested: 0, wantTTL: app.DefaultStoppedTTLSec},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pe, err := auth.ParsePolicy([]byte(`{"nexus": [{"principals": ["agent-ttl"], "capabilities": ["vm:launch"], "limits": {` + tc.limits + `}}]}`))
			if err != nil {
				t.Fatal(err)
			}
			svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{}, app.WithConfig(app.VMServiceConfig{
				DefaultImage: "alpine", DefaultRuntime: "runc", DefaultStoppedTTLSec: tc.cfgDefault,
			}))
			svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
			ctx := auth.WithPrincipal(context.Background(), auth.Principal{Subject: "agent-ttl", AuthMethod: "apikey"})
			vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "ttl", StoppedTTLSec: tc.requested})
			if err != nil {
				t.Fatal(err)
			}
			if vm.StoppedTTLSec != tc.wantTTL {
				t.Fatalf("stopped_ttl_sec = %d, want %d", vm.StoppedTTLSec, tc.wantTTL)
			}
		})
	}
}

func TestStoppedTTL_ReaperDeletesAndEmits(t *testing.T) {
	svc, store, _, dir := newLogSvc(t, 0)
	ctx := context.Background()
	vm := startedVM(t, svc, domain.CreateVMParams{Name: "done", StoppedTTLSec: 60})
	keep := startedVM(t, svc, domain.CreateVMParams{Name: "pinned", StoppedTTLSec: 60, Tags: []string{domain.TagDoNotReap}})
	unbounded := startedVM(t, svc, domain.CreateVMParams{Name: "forever"})

	stoppedAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	code := 7
	for _, id := range []string{vm.ID, keep.ID, unbounded.ID} {
		if err := store.RecordExit(ctx, id, &code, domain.ExitReasonCrashed, "", stoppedAt); err != nil {
			t.Fatal(err)
		}
	}
	writeLog(t, filepath.Join(dir, vm.ID+".log"), "crash output\n", time.Time{})

	events, unsubscribe := svc.SubscribeEvents()
	defer unsubscribe()
	if n := svc.ReapExpiredVMs(ctx, stoppedAt.Add(59*time.Second)); n != 0 {
		t.Fatalf("reaped %d before TTL, want 0", n)
	}
	if n := svc.ReapExpiredVMs(ctx, stoppedAt.Add(60*time.Second)); n != 1 {
		t.Fatalf("reaped %d at TTL, want 1", n)
	}
	ev := <-events
	if ev.Type != app.VMEventReaped || ev.Reason != app.ReapReasonStoppedTTL || ev.VMID != vm.ID || ev.ExitCode == nil || *ev.ExitCode != 7 {
		t.Fatalf("event = %+v", ev)
	}
	if _, err := time.Parse(time.RFC3339, ev.Timestamp); err != nil {
		t.Fatalf("timestamp %q: %v", ev.Timestamp, err)
	}
	if _, err := store.Get(ctx, vm.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expired VM not deleted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, vm.ID+".log")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reaped VM's log not removed: %v", err)
	}
	for _, id := range []string{keep.ID, unbounded.ID} {
		if _, err := store.Get(ctx, id); err != nil {
			t.Fatalf("VM %s reaped: %v", id, err)
		}
	}
	if n := svc.ReapExpiredVMs(ctx, stoppedAt.Add(24*time.Hour)); n != 0 {
		t.Fatalf("reaped %d later, want 0 (do-not-reap and unbounded)", n)
	}
}

func TestEvents_SlowSubscriberNeverBlocksPublisher(t *testing.T) {
	svc, store, _, _ := newLogSvc(t, 0)
	ctx := context.Background()
	_, unsubscribe := svc.SubscribeEvents() // never read
	defer unsubscribe()
	stoppedAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 300; i++ {
		vm, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "vm-" + strings.Repeat("a", 1) + string(rune('a'+i%26)) + string(rune('a'+i/26)), StoppedTTLSec: 1})
		if err != nil {
			t.Fatal(err)
		}
		if err := store.RecordExit(ctx, vm.ID, nil, domain.ExitReasonStopped, "", stoppedAt); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan int)
	go func() { done <- svc.ReapExpiredVMs(ctx, stoppedAt.Add(time.Hour)) }()
	select {
	case n := <-done:
		if n != 300 {
			t.Fatalf("reaped %d, want 300", n)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("reaper blocked on a slow event subscriber")
	}
}
