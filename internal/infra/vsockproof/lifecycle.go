// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Work-Fort/Nexus/internal/helperroots"
)

// DefaultNetNSRoot is where the harness bind-mounts child namespaces. It sits
// beneath the compiled helperroots.NetNS system root (/run/nexus/netns), so
// every mount is confined to a directory Nexus owns. Every child path is
// derived from a validated sandbox generation; callers never choose a path.
const DefaultNetNSRoot = "/run/nexus/netns/vsockproof"

// IsolatedNetNSRoot is where the daemon bind-mounts the child namespaces of
// isolated sandboxes, and the only place the isolated shim joins one from.
const IsolatedNetNSRoot = "/run/nexus/netns/isolated"

var generationRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Roots confines namespace bind mounts to one directory, which must be an
// allowed helperroots.NetNS root or beneath one.
type Roots struct {
	NetNS string
	// Confine is the helperroots NetNS allowlist every open goes through
	// (openat2 RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS). nil loads
	// helperroots.Load(helperroots.NetNS); tests pass helperroots.LoadWith.
	Confine *helperroots.Roots
	// Parent is the helperroots Storage allowlist used only to create a
	// missing NetNS root (e.g. /run/nexus/netns beneath /run/nexus). nil
	// loads helperroots.Load(helperroots.Storage).
	Parent *helperroots.Roots
	// OwnerOnly refuses a root that is not owned by the calling user or that anyone else can
	// use. The setcap helper sets it.
	OwnerOnly bool
}

func (r Roots) netnsRoot() string {
	if r.NetNS == "" {
		return DefaultNetNSRoot
	}
	return r.NetNS
}

func (r Roots) confine() (*helperroots.Roots, error) {
	if r.Confine != nil {
		return r.Confine, nil
	}
	return helperroots.Load(helperroots.NetNS)
}

// NSPath returns the bind-mount path for a sandbox generation, refusing any
// generation that is not a plain lower-case identifier and any root outside
// the helperroots NetNS roots.
func (r Roots) NSPath(generation string) (string, error) {
	if !generationRE.MatchString(generation) {
		return "", fmt.Errorf("vsockproof: invalid sandbox generation %q", generation)
	}
	root := r.netnsRoot()
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return "", fmt.Errorf("vsockproof: netns root %q is not a clean absolute path", root)
	}
	p := filepath.Join(root, generation)
	if filepath.Dir(p) != root {
		return "", fmt.Errorf("vsockproof: generation escapes netns root")
	}
	return p, nil
}

// Orphans lists generations with a namespace or gate mount under the root that are not in
// live. Crash reconciliation tears these down.
func (r Roots) Orphans(live map[string]bool) ([]string, error) {
	dirFd, err := r.openRootDir(false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer closeFd(dirFd)
	ents, err := os.ReadDir(helperroots.FdDirPath(dirFd))
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, e := range ents {
		name := strings.TrimSuffix(e.Name(), gateSuffix)
		if strings.HasPrefix(name, ".") || !generationRE.MatchString(name) {
			continue
		}
		if !live[name] && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out, nil
}
