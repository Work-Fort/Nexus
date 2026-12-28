// SPDX-License-Identifier: Apache-2.0

package vsockproof

import "os/exec"

func lookPath(name string) (string, error) { return exec.LookPath(name) }
