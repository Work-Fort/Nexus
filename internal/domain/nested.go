// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
	"strings"
)

// IsKataRuntime reports whether a containerd runtime handler runs a Kata shim,
// so that a VM's rights end at its own guest kernel. Permissions depend on it,
// so it goes by the shim that containerd would run: io.containerd.kata.v2 is
// containerd-shim-kata-v2, and io.kata.runc.v2 is containerd-shim-runc-v2. A
// path says nothing about the program behind it, and "" is runc.
func IsKataRuntime(handler string) bool {
	parts := strings.Split(handler, ".")
	if len(parts) < 2 || parts[0] == "" || strings.Contains(handler, "/") {
		return false
	}
	shim := parts[len(parts)-2]
	return shim == "kata" || strings.HasPrefix(shim, "kata-")
}

// WantsInit reports whether a create request asks for init mode: a template is
// an init script, so naming one turns init mode on.
func WantsInit(init bool, templateName string) bool {
	return init || templateName != ""
}

// NeedsPrivileged reports whether a VM has rights that only a caller with the
// vm:privileged permission may hand out: init mode has CAP_SYS_ADMIN, which
// without Kata is on the host's kernel, and nested containers need more than a
// VM normally gets. runtime is the resolved one.
func NeedsPrivileged(runtime string, init, nestedContainers bool) bool {
	return nestedContainers || (init && !IsKataRuntime(runtime))
}

// ValidateNestedContainers refuses nested containers on any runtime but Kata.
func ValidateNestedContainers(runtime string, nestedContainers bool) error {
	if nestedContainers && !IsKataRuntime(runtime) {
		return fmt.Errorf("nested_containers needs a Kata runtime such as io.containerd.kata.v2, not %q: %w", runtime, ErrValidation)
	}
	return nil
}
