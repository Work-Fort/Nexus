// SPDX-License-Identifier: Apache-2.0

package cdi

import "github.com/Work-Fort/Nexus/internal/domain"

// Resolver implements domain.CDIResolver from the host's CDI spec directories.
type Resolver struct{}

var _ domain.CDIResolver = Resolver{}

// Present reports whether name is defined in dirs; nil means DefaultDirs.
func (Resolver) Present(dirs []string, name string) bool {
	if dirs == nil {
		dirs = DefaultDirs
	}
	_, _, err := Resolve(dirs, name)
	return err == nil
}
