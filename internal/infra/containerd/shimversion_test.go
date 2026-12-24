// SPDX-License-Identifier: Apache-2.0

package containerd

import (
	"context"
	"os/exec"
)

// The tests' fake shims are shell scripts. Under a loaded parallel test run
// starting one can take longer than the daemon's timeout, so the tests run
// them without it.
func init() {
	runShimVersion = func(ctx context.Context, shim string) ([]byte, error) {
		return exec.CommandContext(context.WithoutCancel(ctx), shim, "--version").Output()
	}
}
