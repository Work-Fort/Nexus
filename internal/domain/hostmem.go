// SPDX-License-Identifier: Apache-2.0

package domain

import "context"

// ShmInfo is the size of the shared-memory filesystem (/dev/shm). Kata's QEMU
// backs guest memory with files there, so a full /dev/shm faults running VMs
// even while the host still has free RAM. A VM's share is what its guest
// holds: memory the guest frees returns when Kata's reclaim_guest_freed_memory
// is on (the shipped default), but guest page cache still counts.
type ShmInfo struct {
	TotalBytes     uint64
	UsedBytes      uint64
	AvailableBytes uint64
}

// HostMemInfo is the host's RAM as /proc/meminfo reports it.
type HostMemInfo struct {
	MemTotalBytes     uint64
	MemAvailableBytes uint64
}

// HostMemoryProbe reads the host's /dev/shm and RAM headroom. Each method
// fails on its own, so a host without /dev/shm still reports its RAM.
type HostMemoryProbe interface {
	Shm(ctx context.Context) (ShmInfo, error)
	HostMem(ctx context.Context) (HostMemInfo, error)
}
