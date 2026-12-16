// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"testing"
)

func TestIsKataRuntime(t *testing.T) {
	for handler, want := range map[string]bool{
		"io.containerd.kata.v2":                 true,
		"io.containerd.kata-qemu.v2":            true,
		"":                                      false,
		"kata":                                  false, // containerd has no shim for it
		".kata.v2":                              false,
		"io.containerd.runc.v2":                 false,
		"io.kata.runc.v2":                       false, // containerd-shim-runc-v2
		"io.containerd.runc.kata":               false,
		"io.containerd.katana.v2":               false,
		"/opt/kata/bin/containerd-shim-runc-v2": false,
		"/opt/containerd-shim.kata.v2":          false,
	} {
		if got := IsKataRuntime(handler); got != want {
			t.Errorf("IsKataRuntime(%q) = %v", handler, got)
		}
		if err := ValidateNestedContainers(handler, true); (err == nil) != want || (err != nil && !errors.Is(err, ErrValidation)) {
			t.Errorf("nested containers on %q: %v", handler, err)
		}
		if !NeedsPrivileged(handler, false, true) || NeedsPrivileged(handler, true, false) == want || NeedsPrivileged(handler, false, false) {
			t.Errorf("NeedsPrivileged is wrong for %q", handler)
		}
	}
}
