// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"fmt"
	"math"
)

// MiBPerGiB is the number of MiB in one GiB.
const MiBPerGiB = 1024

// KataMinMemoryMiB is the smallest memory limit a Kata VM accepts. Kata sizes
// guest memory in MiB and will not run a hypervisor with less than 256 MiB
// (its MinHypervisorMemory); a smaller container limit leaves the guest too
// small to boot its agent.
const KataMinMemoryMiB = 256

// MemoryBytes converts a memory limit in MiB to bytes.
func MemoryBytes(mib int) int64 {
	return int64(mib) << 20
}

// MiBToGiBCeil rounds a memory limit in MiB up to whole GiB, for readers that
// only know memory_gib. 0 stays 0 (no limit).
func MiBToGiBCeil(mib int) int {
	if mib <= 0 {
		return 0
	}
	return (mib + MiBPerGiB - 1) / MiBPerGiB
}

// GiBToMiB converts whole GiB to MiB, refusing values that overflow.
func GiBToMiB(gib int) (int, error) {
	if gib < 0 {
		return 0, fmt.Errorf("memory_gib must be non-negative: %w", ErrValidation)
	}
	if gib > math.MaxInt32/MiBPerGiB {
		return 0, fmt.Errorf("memory_gib %d is too large: %w", gib, ErrValidation)
	}
	return gib * MiBPerGiB, nil
}

// ResolveMemoryMiB merges a memory limit given as memory_mib, memory_gib or
// both into MiB. nil means neither was given. Giving both is refused unless
// they name the same amount.
func ResolveMemoryMiB(mib, gib *int) (*int, error) {
	if mib != nil && *mib < 0 {
		return nil, fmt.Errorf("memory_mib must be non-negative: %w", ErrValidation)
	}
	var fromGiB *int
	if gib != nil {
		v, err := GiBToMiB(*gib)
		if err != nil {
			return nil, err
		}
		fromGiB = &v
	}
	switch {
	case mib != nil && fromGiB != nil:
		if *mib != *fromGiB {
			return nil, fmt.Errorf("memory_mib %d and memory_gib %d disagree; give one of them: %w", *mib, *gib, ErrValidation)
		}
		return mib, nil
	case mib != nil:
		return mib, nil
	default:
		return fromGiB, nil
	}
}

// ValidateMemoryForRuntime refuses a memory limit the runtime cannot run.
// 0 means no limit and is always accepted.
func ValidateMemoryForRuntime(runtime string, mib int) error {
	if mib < 0 {
		return fmt.Errorf("memory_mib must be non-negative: %w", ErrValidation)
	}
	if mib > 0 && mib < KataMinMemoryMiB && IsKataRuntime(runtime) {
		return fmt.Errorf("memory limit %d MiB is below the Kata minimum of %d MiB: %w", mib, KataMinMemoryMiB, ErrValidation)
	}
	return nil
}
