// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// HardwareClaimOwner prefixes: a claim belongs to a VM or to a scheduler job.
const (
	HardwareClaimVMPrefix  = "vm:"
	HardwareClaimJobPrefix = "job:"
)

// HardwareClaimsGossipPrefix is the observational gossip key prefix under which
// each node publishes its active VM hardware claims ("hardware_claims/<node>").
const HardwareClaimsGossipPrefix = "hardware_claims/"

// HardwareClaim is one local reservation of bounded memory and hardware: a
// running hardware VM's, or a scheduler job's.
type HardwareClaim struct {
	// Owner is "vm:<id>" or "job:<id>".
	Owner string `json:"owner"`
	// VM is the VM's name (VM claims only).
	VM         string        `json:"vm,omitempty"`
	Persistent bool          `json:"persistent,omitempty"`
	Classes    []DeviceClass `json:"classes,omitempty"`
	// MemoryBytes is the bounded memory the claim holds.
	MemoryBytes int64 `json:"memory_bytes"`
	// ExclusiveKeys are the physical device keys (PhysicalKey, such as
	// "char:226:128") held exclusively. Never published: they derive from host
	// device numbers.
	ExclusiveKeys []string `json:"-"`
	// SharedKeys are the physical device keys used shared (a job's devices, a
	// VM's shared devices): any number of shared users may hold one, but never
	// beside an exclusive holder. Never published.
	SharedKeys []string `json:"-"`
	// MachineExclusive marks a claim that needs the machine to itself (a quiet
	// job, such as a benchmark): it never sits beside a VM claim, either way.
	MachineExclusive bool `json:"-"`
}

// IsVM reports whether the claim is a VM's.
func (c HardwareClaim) IsVM() bool { return strings.HasPrefix(c.Owner, HardwareClaimVMPrefix) }

// HardwareClaimSummary is the published view of one VM's claim (no host paths
// or device numbers): what GET /v1/node/status and gossip carry.
type HardwareClaimSummary struct {
	VM         string        `json:"vm"`
	Persistent bool          `json:"persistent"`
	Classes    []DeviceClass `json:"classes"`
	MemoryMiB  int64         `json:"memory_mib"`
}

// HardwareClaimLedger is the node-local transactional reservation of bounded
// memory and exclusive physical devices shared by the VM service and the
// scheduler. Reserve checks and records a claim in one step, so two launches
// competing for one exclusive device or the last memory cannot both succeed.
// Shared devices carry no exclusive key; their claims still count memory.
type HardwareClaimLedger struct {
	mu       sync.Mutex
	usable   int64 // usable bytes; 0 = memory is not checked
	claims   map[string]HardwareClaim
	onChange []func([]HardwareClaimSummary)
	// version orders the published VM claims: it rises on every change to them
	// (at least the wall clock in nanoseconds, so it keeps rising across restarts).
	version int64
	now     func() int64
}

// NewHardwareClaimLedger returns an empty ledger that checks memory against
// usableBytes (0: memory is not checked, only exclusive devices).
func NewHardwareClaimLedger(usableBytes int64) *HardwareClaimLedger {
	return &HardwareClaimLedger{usable: max(usableBytes, 0), claims: map[string]HardwareClaim{},
		now: func() int64 { return time.Now().UnixNano() }}
}

// SetUsableBytes changes the usable memory claims are checked against.
func (l *HardwareClaimLedger) SetUsableBytes(b int64) {
	l.mu.Lock()
	l.usable = max(b, 0)
	l.mu.Unlock()
}

// UsableBytes is the usable memory claims are checked against (0: unchecked).
func (l *HardwareClaimLedger) UsableBytes() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.usable
}

// OnChange registers fn, called (outside the lock) with the VM claims after
// every change to them.
func (l *HardwareClaimLedger) OnChange(fn func([]HardwareClaimSummary)) {
	if fn == nil {
		return
	}
	l.mu.Lock()
	l.onChange = append(l.onChange, fn)
	l.mu.Unlock()
}

// Reserve records c, replacing an earlier claim of the same owner. It fails
// with ErrInsufficientCapacity when another owner holds one of c's exclusive
// keys, or when c's memory does not fit beside the other claims.
func (l *HardwareClaimLedger) Reserve(c HardwareClaim) error {
	if c.Owner == "" {
		return fmt.Errorf("hardware claim has no owner: %w", ErrValidation)
	}
	c = normalizeClaim(c)
	l.mu.Lock()
	held := int64(0)
	for owner, o := range l.claims {
		if owner == c.Owner {
			continue
		}
		held += o.MemoryBytes
		if err := claimConflict(c, owner, o); err != nil {
			l.mu.Unlock()
			return err
		}
	}
	if l.usable > 0 && c.MemoryBytes > 0 && held+c.MemoryBytes > l.usable {
		l.mu.Unlock()
		return fmt.Errorf("%w: claim of %d MiB does not fit, %d MiB of %d MiB usable is claimed",
			ErrInsufficientCapacity, c.MemoryBytes>>20, held>>20, l.usable>>20)
	}
	l.claims[c.Owner] = c
	l.notifyLocked(c.IsVM())
	return nil
}

// Record records c without checking it, replacing an earlier claim of the
// same owner: for work that already runs (a job a restarted daemon takes over).
func (l *HardwareClaimLedger) Record(c HardwareClaim) {
	if c.Owner == "" {
		return
	}
	c = normalizeClaim(c)
	l.mu.Lock()
	l.claims[c.Owner] = c
	l.notifyLocked(c.IsVM())
}

// Release drops owner's claim; it reports whether there was one.
func (l *HardwareClaimLedger) Release(owner string) bool {
	l.mu.Lock()
	c, ok := l.claims[owner]
	if ok {
		delete(l.claims, owner)
	}
	l.notifyLocked(ok && c.IsVM())
	return ok
}

// ReconcileVMs replaces every VM claim with claims (those of the VMs running
// now), without checking them: they already run. Job claims are kept.
func (l *HardwareClaimLedger) ReconcileVMs(claims []HardwareClaim) {
	l.mu.Lock()
	for owner, c := range l.claims {
		if c.IsVM() {
			delete(l.claims, owner)
		}
	}
	for _, c := range claims {
		if c.Owner == "" {
			continue
		}
		l.claims[c.Owner] = normalizeClaim(c)
	}
	l.notifyLocked(true)
}

// Claim returns owner's claim, if it holds one.
func (l *HardwareClaimLedger) Claim(owner string) (HardwareClaim, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	c, ok := l.claims[owner]
	if ok {
		c.Classes = append([]DeviceClass(nil), c.Classes...)
		c.ExclusiveKeys = append([]string(nil), c.ExclusiveKeys...)
		c.SharedKeys = append([]string(nil), c.SharedKeys...)
	}
	return c, ok
}

// VMSnapshot returns the published view of the VM claims with the version of
// the change that produced it, read in one step: a publisher stamping its
// record with the version never lets an older view replace a newer one.
func (l *HardwareClaimLedger) VMSnapshot() ([]HardwareClaimSummary, int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.version == 0 {
		l.version = l.now()
	}
	return l.vmSummariesLocked(), l.version
}

// Claims returns every claim, ordered by owner.
func (l *HardwareClaimLedger) Claims() []HardwareClaim {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sortedLocked(func(HardwareClaim) bool { return true })
}

// VMSummaries returns the published view of the VM claims, ordered by VM.
func (l *HardwareClaimLedger) VMSummaries() []HardwareClaimSummary {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.vmSummariesLocked()
}

// VMMemoryBytes is the memory the VM claims hold.
func (l *HardwareClaimLedger) VMMemoryBytes() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	var n int64
	for _, c := range l.claims {
		if c.IsVM() {
			n += c.MemoryBytes
		}
	}
	return n
}

// HardwareVMs is the number of VM claims (running hardware VMs).
func (l *HardwareClaimLedger) HardwareVMs() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, c := range l.claims {
		if c.IsVM() {
			n++
		}
	}
	return n
}

func (l *HardwareClaimLedger) sortedLocked(keep func(HardwareClaim) bool) []HardwareClaim {
	out := make([]HardwareClaim, 0, len(l.claims))
	for _, c := range l.claims {
		if keep(c) {
			c.Classes = append([]DeviceClass(nil), c.Classes...)
			c.ExclusiveKeys = append([]string(nil), c.ExclusiveKeys...)
			c.SharedKeys = append([]string(nil), c.SharedKeys...)
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Owner < out[j].Owner })
	return out
}

func (l *HardwareClaimLedger) vmSummariesLocked() []HardwareClaimSummary {
	vms := l.sortedLocked(HardwareClaim.IsVM)
	out := make([]HardwareClaimSummary, 0, len(vms))
	for _, c := range vms {
		name := c.VM
		if name == "" {
			name = strings.TrimPrefix(c.Owner, HardwareClaimVMPrefix)
		}
		classes := c.Classes
		if classes == nil {
			classes = []DeviceClass{}
		}
		out = append(out, HardwareClaimSummary{VM: name, Persistent: c.Persistent, Classes: classes, MemoryMiB: c.MemoryBytes >> 20})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].VM < out[j].VM })
	return out
}

// notifyLocked unlocks l and, when vmChanged, calls the change hooks.
func (l *HardwareClaimLedger) notifyLocked(vmChanged bool) {
	if vmChanged {
		l.version = max(l.now(), l.version+1)
	}
	if !vmChanged || len(l.onChange) == 0 {
		l.mu.Unlock()
		return
	}
	sum := l.vmSummariesLocked()
	hooks := append([]func([]HardwareClaimSummary){}, l.onChange...)
	l.mu.Unlock()
	for _, fn := range hooks {
		fn(sum)
	}
}

func normalizeClaim(c HardwareClaim) HardwareClaim {
	c.Classes = append([]DeviceClass(nil), c.Classes...)
	c.ExclusiveKeys = dedupKeys(c.ExclusiveKeys)
	c.SharedKeys = dedupKeys(c.SharedKeys)
	return c
}

// claimConflict says why c can't sit beside owner's claim o: one of them needs
// the machine to itself while the other is a VM, c holds a device exclusively
// that o uses at all, or c uses a device o holds exclusively.
func claimConflict(c HardwareClaim, owner string, o HardwareClaim) error {
	if c.MachineExclusive && o.IsVM() {
		return fmt.Errorf("%w: the machine is not free: hardware VM %s runs", ErrInsufficientCapacity, o.VM)
	}
	if c.IsVM() && o.MachineExclusive {
		return fmt.Errorf("%w: the machine is held exclusively by %s", ErrInsufficientCapacity, owner)
	}
	for _, k := range c.ExclusiveKeys {
		if slices.Contains(o.ExclusiveKeys, k) || slices.Contains(o.SharedKeys, k) {
			return fmt.Errorf("%w: physical device %s is held by %s", ErrInsufficientCapacity, k, owner)
		}
	}
	for _, k := range c.SharedKeys {
		if slices.Contains(o.ExclusiveKeys, k) {
			return fmt.Errorf("%w: physical device %s is held exclusively by %s", ErrInsufficientCapacity, k, owner)
		}
	}
	return nil
}

func dedupKeys(keys []string) []string {
	if len(keys) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if k = strings.TrimSpace(k); k != "" && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}
