// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

const mibPerGiB = 1024

// parseMemoryMiB parses a --memory value into MiB. A bare number is GiB, as
// --memory always was; a unit picks MiB or GiB: 768M, 768MiB, 1.5G, 2GiB.
// The result must be a whole number of MiB.
func parseMemoryMiB(s string) (int, error) {
	in := strings.TrimSpace(s)
	if in == "" {
		return 0, fmt.Errorf("invalid --memory: empty")
	}
	upper := strings.ToUpper(in)
	num, scale := upper, float64(mibPerGiB)
	for _, u := range []struct {
		suffix string
		scale  float64
	}{
		{"MIB", 1}, {"GIB", mibPerGiB}, {"MB", 1}, {"GB", mibPerGiB}, {"M", 1}, {"G", mibPerGiB},
	} {
		if strings.HasSuffix(upper, u.suffix) {
			num, scale = strings.TrimSpace(strings.TrimSuffix(upper, u.suffix)), u.scale
			break
		}
	}
	v, err := strconv.ParseFloat(num, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, fmt.Errorf("invalid --memory %q: want e.g. 768M, 1.5G or a number of GiB", s)
	}
	if v < 0 {
		return 0, fmt.Errorf("invalid --memory %q: must be non-negative", s)
	}
	mib := v * scale
	if mib > math.MaxInt32 {
		return 0, fmt.Errorf("invalid --memory %q: too large", s)
	}
	if mib != math.Trunc(mib) {
		return 0, fmt.Errorf("invalid --memory %q: not a whole number of MiB", s)
	}
	return int(mib), nil
}

// formatMemoryMiB renders a memory limit: whole GiB as "2 GiB", anything else
// as "768 MiB", and 0 as "no limit".
func formatMemoryMiB(mib int) string {
	switch {
	case mib <= 0:
		return "no limit"
	case mib%mibPerGiB == 0:
		return strconv.Itoa(mib/mibPerGiB) + " GiB"
	default:
		return strconv.Itoa(mib) + " MiB"
	}
}
