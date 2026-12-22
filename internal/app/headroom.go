// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"fmt"
	"math"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/bytesize"
)

const (
	gib = uint64(1) << 30
	mib = uint64(1) << 20
)

// HeadroomAuto as HeadroomConfig.MinShmFreeBytes means min(2 GiB, 10% of
// /dev/shm).
const HeadroomAuto int64 = -1

// Default headroom limits.
const (
	DefaultMinHostMemFreeBytes = 2 * gib
	defaultMinShmFreeCap       = 2 * gib
	defaultMinShmFreeDiv       = 10 // 10%
)

// HeadroomConfig sets how much memory headroom a VM needs to be created or
// started. Kata's QEMU backs guest memory with files in /dev/shm, so Kata VMs
// whose in-use memory fills /dev/shm crash. With the host Kata config
// (reclaim_guest_freed_memory = true) memory the guest frees returns to the
// host, so a VM's use follows its guest's, page cache included; without it
// the use only grows to the declared size. Declared memory is still what is
// checked, as the worst case, together with every other Kata
// VM, even while the host has RAM left.
type HeadroomConfig struct {
	// MinShmFreeBytes is the free /dev/shm a Kata VM needs to be created or
	// started: HeadroomAuto for min(2 GiB, 10% of /dev/shm), 0 for no check.
	MinShmFreeBytes int64
	// MinHostMemFreeBytes is the host's MemAvailable that any VM needs to
	// start; 0 for no check.
	MinHostMemFreeBytes uint64
	// MaxKataShmRatio caps the declared memory of the running Kata VMs, the
	// stopped reserve-memory ones and the new VM at this multiple of /dev/shm's
	// size; 0 for no cap. Starting a reserve-memory VM is exempt.
	MaxKataShmRatio float64
}

// DefaultHeadroomConfig returns the default headroom limits.
func DefaultHeadroomConfig() HeadroomConfig {
	return HeadroomConfig{MinShmFreeBytes: HeadroomAuto, MinHostMemFreeBytes: DefaultMinHostMemFreeBytes}
}

// ParseHeadroomSize parses a headroom size: "auto" (HeadroomAuto when
// allowAuto), "0" or "" for no check, or a byte size such as 2Gi.
func ParseHeadroomSize(s string, allowAuto bool) (int64, error) {
	switch s {
	case "auto":
		if allowAuto {
			return HeadroomAuto, nil
		}
		return 0, fmt.Errorf("auto is not supported here")
	case "", "0":
		return 0, nil
	}
	n, err := bytesize.Parse(s)
	if err != nil {
		return 0, err
	}
	if n > math.MaxInt64 {
		return 0, fmt.Errorf("size %q too large", s)
	}
	return int64(n), nil
}

// WithHostMemory makes the service check the host's memory headroom with
// probe before it creates or starts a VM. A nil probe checks nothing.
func WithHostMemory(probe domain.HostMemoryProbe, cfg HeadroomConfig) func(*VMService) {
	return func(s *VMService) {
		s.hostMem = probe
		s.headroom = cfg
	}
}

// minShmFree returns the free /dev/shm a Kata VM needs given its total size.
func (c HeadroomConfig) minShmFree(total uint64) uint64 {
	switch {
	case c.MinShmFreeBytes == HeadroomAuto:
		return min(defaultMinShmFreeCap, total/defaultMinShmFreeDiv)
	case c.MinShmFreeBytes > 0:
		return uint64(c.MinShmFreeBytes)
	}
	return 0
}

// checkCreateHeadroom refuses to create a Kata VM that /dev/shm cannot hold.
//
// For a reserve-memory VM the returned release func must be called once the VM
// is stored (or its creation failed): until then the VM's memory is held as
// in flight, so a concurrent create or start can't spend the same memory. The
// release func is never nil.
func (s *VMService) checkCreateHeadroom(ctx context.Context, vm *domain.VM) (func(), error) {
	if s.hostMem == nil || vm.MemoryMiB <= 0 || !domain.IsKataRuntime(vm.Runtime) {
		return func() {}, nil
	}
	return s.checkShmHeadroom(ctx, vm, true, domain.HasTag(vm.Tags, domain.TagReserveMemory), false)
}

// checkStartHeadroom refuses to start a VM without enough free host RAM or,
// for a Kata VM, /dev/shm. MaxKataShmRatio doesn't apply to a reserve-memory VM:
// its memory was reserved when it was created, so it can always come back,
// even if other VMs have pushed the declared memory over the cap since.
//
// A Kata VM's memory is held as in flight until the returned release func is
// called, which the caller does when the VM is recorded as running (so the
// store counts it) or is known to be stopped. Keep it held when a stop failed.
// The release func is never nil.
func (s *VMService) checkStartHeadroom(ctx context.Context, vm *domain.VM) (func(), error) {
	noop := func() {}
	if s.hostMem == nil {
		return noop, nil
	}
	want := s.headroom.MinHostMemFreeBytes
	if s.hasHeldSecrets(vm.ID) {
		// The start puts the VM's secret files on a tmpfs, in host RAM.
		want += domain.SecretsTmpfsBytes
	}
	if want > 0 {
		mem, err := s.hostMem.HostMem(ctx)
		switch {
		case err != nil:
			log.Warn("headroom: read host memory, not checking it", "err", err)
		case mem.MemAvailableBytes < want:
			return noop, fmt.Errorf("%w: host has %s RAM available, starting a VM needs at least %s free",
				domain.ErrInsufficientCapacity, formatBytes(mem.MemAvailableBytes), formatBytes(want))
		}
	}
	if !domain.IsKataRuntime(vm.Runtime) {
		return noop, nil
	}
	return s.checkShmHeadroom(ctx, vm, !domain.HasTag(vm.Tags, domain.TagReserveMemory), true, true)
}

// inflightMem is memory that an admitted create or start holds before the
// store shows it.
type inflightMem struct {
	bytes uint64
	start bool // a start, so it counts as running memory
}

// checkShmHeadroom checks that /dev/shm can take Kata VM vm, and with
// capDeclared also that the declared memory stays within MaxKataShmRatio.
// The cap check and the hold of vm's memory (when hold) are one step under
// memMu, so two requests that fit one by one but not together can't both pass.
// The returned release func drops the hold; it is never nil.
func (s *VMService) checkShmHeadroom(ctx context.Context, vm *domain.VM, capDeclared, hold, start bool) (func(), error) {
	noop := func() {}
	shm, err := s.hostMem.Shm(ctx)
	if err != nil {
		log.Warn("headroom: read /dev/shm, not checking it", "err", err)
		return noop, nil
	}
	requested := uint64(max(vm.MemoryMiB, 0)) * mib
	if requested > shm.TotalBytes {
		return noop, fmt.Errorf("%w: VM requests %s memory, more than /dev/shm's total %s that backs Kata guest memory",
			domain.ErrInsufficientCapacity, formatBytes(requested), formatBytes(shm.TotalBytes))
	}
	if want := s.headroom.minShmFree(shm.TotalBytes); want > 0 && shm.AvailableBytes < want {
		return noop, fmt.Errorf("%w: /dev/shm has %s available, a Kata VM needs at least %s free",
			domain.ErrInsufficientCapacity, formatBytes(shm.AvailableBytes), formatBytes(want))
	}
	ratio := s.headroom.MaxKataShmRatio
	if ratio <= 0 || requested == 0 {
		return noop, nil
	}
	s.memMu.Lock()
	defer s.memMu.Unlock()
	if capDeclared {
		committed, err := s.kataMemoryLocked(ctx, vm.ID, true)
		if err != nil {
			return noop, fmt.Errorf("headroom: list vms: %w", err)
		}
		limit := ratio * float64(shm.TotalBytes)
		if float64(committed+requested) > limit {
			return noop, fmt.Errorf("%w: running and reserve-memory Kata VMs declare %s and this VM requests %s, over the cap of %s (%.2f x /dev/shm %s)",
				domain.ErrInsufficientCapacity, formatBytes(committed), formatBytes(requested),
				formatBytes(uint64(limit)), ratio, formatBytes(shm.TotalBytes))
		}
	}
	if !hold || vm.ID == "" {
		return noop, nil
	}
	if s.memInflight == nil {
		s.memInflight = make(map[string]inflightMem)
	}
	id := vm.ID
	s.memInflight[id] = inflightMem{bytes: requested, start: start}
	return func() {
		s.memMu.Lock()
		defer s.memMu.Unlock()
		delete(s.memInflight, id)
	}, nil
}

// dropHold forgets the memory held for VM id, once its task is known to be
// gone (stopped, deleted, or seen to exit).
func (s *VMService) dropHold(id string) {
	s.memMu.Lock()
	defer s.memMu.Unlock()
	delete(s.memInflight, id)
}

// holdsMemory reports whether memory is held for VM id.
func (s *VMService) holdsMemory(id string) bool {
	s.memMu.Lock()
	defer s.memMu.Unlock()
	_, ok := s.memInflight[id]
	return ok
}

// lowShm describes /dev/shm if it has less free than a Kata VM needs to start,
// by the default limit if that check is off. Otherwise it returns "".
func (s *VMService) lowShm(ctx context.Context) string {
	if s.hostMem == nil {
		return ""
	}
	shm, err := s.hostMem.Shm(ctx)
	if err != nil {
		log.Debug("headroom: read /dev/shm", "err", err)
		return ""
	}
	want := s.headroom.minShmFree(shm.TotalBytes)
	if want == 0 {
		want = DefaultHeadroomConfig().minShmFree(shm.TotalBytes)
	}
	if shm.AvailableBytes >= want {
		return ""
	}
	return fmt.Sprintf("/dev/shm, which backs Kata guest memory, is low: %s of %s available",
		formatBytes(shm.AvailableBytes), formatBytes(shm.TotalBytes))
}

// kataMemory sums the declared memory of this node's running Kata VMs other
// than VM exclude. With reserved it includes the reserve-memory ones that aren't
// running, so that no other VM takes their place while they restart.
//
// Memory that an admitted create or start holds in flight counts once: the
// store's entry for that VM is replaced by the hold.
func (s *VMService) kataMemory(ctx context.Context, exclude string, reserved bool) (uint64, error) {
	s.memMu.Lock()
	defer s.memMu.Unlock()
	return s.kataMemoryLocked(ctx, exclude, reserved)
}

// kataMemoryLocked is kataMemory for a caller that holds memMu.
func (s *VMService) kataMemoryLocked(ctx context.Context, exclude string, reserved bool) (uint64, error) {
	vms, err := s.store.List(ctx, domain.VMFilter{})
	if err != nil {
		return 0, err
	}
	nid := s.nodeID()
	var sum uint64
	for _, v := range vms {
		if v.ID == exclude || !domain.IsKataRuntime(v.Runtime) || v.MemoryMiB <= 0 {
			continue
		}
		if _, held := s.memInflight[v.ID]; held {
			continue // counted below
		}
		if v.State != domain.VMStateRunning && !(reserved && domain.HasTag(v.Tags, domain.TagReserveMemory)) {
			continue
		}
		if nid != "" && v.NodeID != "" && v.NodeID != nid {
			continue
		}
		sum += uint64(v.MemoryMiB) * mib
	}
	for id, h := range s.memInflight {
		if id != exclude && (reserved || h.start) {
			sum += h.bytes
		}
	}
	return sum, nil
}
