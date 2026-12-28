// SPDX-License-Identifier: Apache-2.0

package podman

import (
	"slices"
	"testing"
)

func TestSystemdRunArgsUMask(t *testing.T) {
	args := SystemdRunArgs("w.service", "c", 0, []string{"podman", "run", "x"})
	if !slices.Contains(args, "--property=UMask=0077") {
		t.Fatalf("missing UMask=0077: %v", args)
	}
}
