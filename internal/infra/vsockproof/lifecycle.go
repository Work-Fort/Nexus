// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// DefaultNetNSRoot is where the harness bind-mounts child namespaces. Every
// child path is derived from a validated sandbox generation; callers never
// choose a path.
const DefaultNetNSRoot = "/run/nexus/vsockproof/netns"

var generationRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Roots confines namespace bind mounts to one directory.
type Roots struct {
	NetNS string
}

// NSPath returns the bind-mount path for a sandbox generation, refusing any
// generation that is not a plain lower-case identifier.
func (r Roots) NSPath(generation string) (string, error) {
	if !generationRE.MatchString(generation) {
		return "", fmt.Errorf("vsockproof: invalid sandbox generation %q", generation)
	}
	root := r.NetNS
	if root == "" {
		root = DefaultNetNSRoot
	}
	if !filepath.IsAbs(root) {
		return "", fmt.Errorf("vsockproof: netns root %q is not absolute", root)
	}
	p := filepath.Join(root, generation)
	if filepath.Dir(p) != filepath.Clean(root) {
		return "", fmt.Errorf("vsockproof: generation escapes netns root")
	}
	return p, nil
}

// Orphans lists generations bind-mounted under the root that are not in
// live. Crash reconciliation tears these down.
func (r Roots) Orphans(live map[string]bool) ([]string, error) {
	root := r.NetNS
	if root == "" {
		root = DefaultNetNSRoot
	}
	ents, err := os.ReadDir(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range ents {
		name := e.Name()
		if strings.HasPrefix(name, ".") || !generationRE.MatchString(name) {
			continue
		}
		if !live[name] {
			out = append(out, name)
		}
	}
	return out, nil
}
