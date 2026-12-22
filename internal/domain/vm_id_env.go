// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
)

// VMIDEnvKey is the environment variable Nexus sets in the main process of
// every VM and container it starts, to that VM's own ID. A clone or import
// gets its own ID, never the source's. Nexus's value wins over the image env
// and the caller's env.
const VMIDEnvKey = "NEXUS_VM_ID"

// ErrReservedEnvKey means a caller tried to set an environment variable that
// Nexus sets itself. It is also an ErrValidation.
var ErrReservedEnvKey = fmt.Errorf("reserved env key: %w", ErrValidation)

// IsReservedEnvKey reports whether callers may not set key themselves.
func IsReservedEnvKey(key string) bool {
	return key == VMIDEnvKey
}

// CheckUserEnvKeys refuses env keys Nexus reserves for itself.
func CheckUserEnvKeys(env map[string]string) error {
	for k := range env {
		if IsReservedEnvKey(k) {
			return fmt.Errorf("env key %s is set by Nexus and cannot be set by the caller: %w", k, ErrReservedEnvKey)
		}
	}
	return nil
}
