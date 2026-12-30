// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

const testGiB = int64(1) << 30

// Two launches competing for one exclusive physical device (reached through two alias
// paths, which resolve to one PhysicalKey) never both succeed.
func TestHardwareClaimLedgerExclusiveDeviceSerializes(t *testing.T) {
	for range 50 {
		l := NewHardwareClaimLedger(0)
		vm := HardwareClaim{Owner: HardwareClaimVMPrefix + "vm-1", VM: "a", MemoryBytes: testGiB, ExclusiveKeys: []string{"char:226:128"}}
		job := HardwareClaim{Owner: HardwareClaimJobPrefix + "job-1", MemoryBytes: testGiB, ExclusiveKeys: []string{" char:226:128"}}
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i, c := range []HardwareClaim{vm, job} {
			wg.Go(func() { errs[i] = l.Reserve(c) })
		}
		wg.Wait()
		ok, failed := 0, 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrInsufficientCapacity):
				failed++
			default:
				t.Fatalf("unexpected error %v", err)
			}
		}
		if ok != 1 || failed != 1 || len(l.Claims()) != 1 {
			t.Fatalf("ok=%d failed=%d claims=%d, want one winner", ok, failed, len(l.Claims()))
		}
	}
}

// Two launches competing for the last memory headroom never both succeed.
func TestHardwareClaimLedgerMemorySerializes(t *testing.T) {
	for range 50 {
		l := NewHardwareClaimLedger(10 * testGiB)
		if err := l.Reserve(HardwareClaim{Owner: HardwareClaimJobPrefix + "main-lane", MemoryBytes: 4 * testGiB}); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var mu sync.Mutex
		ok := 0
		for _, owner := range []string{HardwareClaimVMPrefix + "vm-1", HardwareClaimJobPrefix + "build-1"} {
			wg.Go(func() {
				if l.Reserve(HardwareClaim{Owner: owner, MemoryBytes: 4 * testGiB}) == nil {
					mu.Lock()
					ok++
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		if ok != 1 {
			t.Fatalf("%d launches fit in 6 GiB of 4 GiB each, want 1", ok)
		}
	}
}

func TestHardwareClaimLedgerSharedClassesShareButCountMemory(t *testing.T) {
	l := NewHardwareClaimLedger(10 * testGiB)
	gpu := []DeviceClass{DeviceClassGPU}
	if err := l.Reserve(HardwareClaim{Owner: HardwareClaimVMPrefix + "a", Classes: gpu, MemoryBytes: 4 * testGiB}); err != nil {
		t.Fatal(err)
	}
	if err := l.Reserve(HardwareClaim{Owner: HardwareClaimVMPrefix + "b", Classes: gpu, MemoryBytes: 4 * testGiB}); err != nil {
		t.Fatalf("shared gpu claim refused: %v", err)
	}
	if got := l.VMMemoryBytes(); got != 8*testGiB {
		t.Fatalf("VM memory %d, want 8 GiB", got)
	}
	if err := l.Reserve(HardwareClaim{Owner: HardwareClaimJobPrefix + "j", Classes: gpu, MemoryBytes: 4 * testGiB}); !errors.Is(err, ErrInsufficientCapacity) {
		t.Fatalf("job over memory: %v, want ErrInsufficientCapacity", err)
	}
	// re-reserving the same owner replaces its claim instead of adding to it
	if err := l.Reserve(HardwareClaim{Owner: HardwareClaimVMPrefix + "b", Classes: gpu, MemoryBytes: 6 * testGiB}); err != nil {
		t.Fatal(err)
	}
}

func TestHardwareClaimLedgerReleaseAndReconcile(t *testing.T) {
	l := NewHardwareClaimLedger(0)
	var seen [][]HardwareClaimSummary
	l.OnChange(func(s []HardwareClaimSummary) { seen = append(seen, s) })
	key := []string{"char:1:2"}
	_ = l.Reserve(HardwareClaim{Owner: HardwareClaimVMPrefix + "stale", ExclusiveKeys: key})
	_ = l.Reserve(HardwareClaim{Owner: HardwareClaimJobPrefix + "job", MemoryBytes: testGiB})
	l.ReconcileVMs([]HardwareClaim{{Owner: HardwareClaimVMPrefix + "running", VM: "web", Persistent: true, Classes: []DeviceClass{DeviceClassGPU}, MemoryBytes: 2 * testGiB}})
	if l.HardwareVMs() != 1 || len(l.Claims()) != 2 {
		t.Fatalf("after reconcile: %+v", l.Claims())
	}
	// the stale VM's exclusive device is free again
	if err := l.Reserve(HardwareClaim{Owner: HardwareClaimVMPrefix + "new", ExclusiveKeys: key}); err != nil {
		t.Fatalf("stale reservation survived reconcile: %v", err)
	}
	if !l.Release(HardwareClaimVMPrefix+"new") || l.Release(HardwareClaimVMPrefix+"new") {
		t.Fatal("release should report the claim once")
	}
	sum := l.VMSummaries()
	if len(sum) != 1 || sum[0].VM != "web" || !sum[0].Persistent || sum[0].MemoryMiB != 2048 {
		t.Fatalf("summaries %+v", sum)
	}
	raw, _ := json.Marshal(sum)
	if strings.Contains(string(raw), "char:") || strings.Contains(string(raw), "/dev/") {
		t.Fatalf("summary leaks device numbers or paths: %s", raw)
	}
	if len(seen) == 0 || len(seen[len(seen)-1]) != 1 {
		t.Fatalf("change hook saw %v", seen)
	}
}

// A device used shared (a job's) conflicts with an exclusive hold of it (a VM's) either
// way, while shared users share it.
func TestHardwareClaimLedgerSharedKeysVsExclusive(t *testing.T) {
	l := NewHardwareClaimLedger(0)
	vm := HardwareClaim{Owner: HardwareClaimVMPrefix + "v", VM: "v", ExclusiveKeys: []string{"char:226:128"}}
	j1 := HardwareClaim{Owner: HardwareClaimJobPrefix + "j1", SharedKeys: []string{"char:226:128"}}
	j2 := HardwareClaim{Owner: HardwareClaimJobPrefix + "j2", SharedKeys: []string{"char:226:128"}}
	if err := l.Reserve(j1); err != nil {
		t.Fatal(err)
	}
	if err := l.Reserve(j2); err != nil {
		t.Fatalf("shared users share: %v", err)
	}
	if err := l.Reserve(vm); !errors.Is(err, ErrInsufficientCapacity) {
		t.Fatalf("exclusive hold beside shared users: %v", err)
	}
	l.Release(j1.Owner)
	l.Release(j2.Owner)
	if err := l.Reserve(vm); err != nil {
		t.Fatal(err)
	}
	if err := l.Reserve(j1); !errors.Is(err, ErrInsufficientCapacity) {
		t.Fatalf("shared use beside an exclusive hold: %v", err)
	}
}

// A machine-exclusive claim (a quiet job) and a VM claim never sit together, whichever
// comes first, also when they race.
func TestHardwareClaimLedgerMachineExclusiveVsVM(t *testing.T) {
	for range 50 {
		l := NewHardwareClaimLedger(0)
		vm := HardwareClaim{Owner: HardwareClaimVMPrefix + "v", VM: "v", MemoryBytes: testGiB}
		quiet := HardwareClaim{Owner: HardwareClaimJobPrefix + "bench", MachineExclusive: true}
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i, c := range []HardwareClaim{vm, quiet} {
			wg.Go(func() { errs[i] = l.Reserve(c) })
		}
		wg.Wait()
		if (errs[0] == nil) == (errs[1] == nil) || len(l.Claims()) != 1 {
			t.Fatalf("errs=%v claims=%d, want one winner", errs, len(l.Claims()))
		}
		for _, err := range errs {
			if err != nil && !errors.Is(err, ErrInsufficientCapacity) {
				t.Fatalf("unexpected error %v", err)
			}
		}
	}
	// a plain job sits beside a VM
	l := NewHardwareClaimLedger(0)
	if err := l.Reserve(HardwareClaim{Owner: HardwareClaimVMPrefix + "v"}); err != nil {
		t.Fatal(err)
	}
	if err := l.Reserve(HardwareClaim{Owner: HardwareClaimJobPrefix + "j"}); err != nil {
		t.Fatal(err)
	}
}

// The published VM claims carry a version that rises on every change, also when the clock
// stands still or steps back, so the newest view always wins in gossip.
func TestHardwareClaimLedgerVersionIsMonotonic(t *testing.T) {
	l := NewHardwareClaimLedger(0)
	clock := int64(100)
	l.now = func() int64 { return clock }
	var seen []int64
	l.OnChange(func([]HardwareClaimSummary) { _, v := l.VMSnapshot(); seen = append(seen, v) })
	_ = l.Reserve(HardwareClaim{Owner: HardwareClaimVMPrefix + "a", VM: "a"})
	clock = 50 // the clock steps back
	_ = l.Reserve(HardwareClaim{Owner: HardwareClaimVMPrefix + "b", VM: "b"})
	l.Release(HardwareClaimVMPrefix + "a")
	_ = l.Reserve(HardwareClaim{Owner: HardwareClaimJobPrefix + "j"}) // not a VM change
	_, v := l.VMSnapshot()
	if len(seen) != 3 || seen[0] != 100 || seen[1] != 101 || seen[2] != 102 || v != 102 {
		t.Fatalf("versions %v, now %d", seen, v)
	}
}
