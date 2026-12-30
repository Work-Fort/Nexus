// SPDX-License-Identifier: Apache-2.0

package vsockproof

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// KataPassthroughDir is where Kata puts a sandbox's mounts within its virtiofs share, as
// virtiofsd sees it.
const KataPassthroughDir = "/passthrough"

// ExpectedBindMount allows one bind mount of a host file or directory in virtiofsd's mount
// namespace. Kata mounts it at /passthrough/sandbox-<8 random hex digits>-<base name of Source>.
// The name only selects the mount: what is proven is its backing, which must be exactly the
// device and filesystem root the trusted /proc/1/mountinfo gives for Source. A replaced or
// removed Source shows another root there ("//deleted"), so it never matches.
type ExpectedBindMount struct {
	Source string // host path the caller derived itself, never one read from a mountinfo
	// ReadOnly requires a read-only mount and that no writable mount in the namespace reaches
	// Source. Otherwise the mount must be writable.
	ReadOnly bool
}

var bindNameRE = regexp.MustCompile(`^sandbox-[0-9a-f]{8}-(.+)$`)

func (b ExpectedBindMount) names(point string) bool {
	m := bindNameRE.FindStringSubmatch(filepath.Base(point))
	return m != nil && filepath.Dir(point) == KataPassthroughDir && m[1] == filepath.Base(b.Source)
}

func validateBinds(binds []ExpectedBindMount) error {
	seen := map[string]bool{}
	for _, b := range binds {
		if !cleanNonRootAbs(b.Source) || strings.ContainsAny(b.Source, "\n\x00") {
			return fmt.Errorf("%w: a bind source must be a clean absolute path other than the root", ErrRefused)
		}
		if base := filepath.Base(b.Source); seen[base] {
			return fmt.Errorf("%w: two bind sources have the same name", ErrRefused)
		} else {
			seen[base] = true
		}
	}
	return nil
}

// bindProof is an expected bind with its backing on the host and the mount that matched it.
type bindProof struct {
	ExpectedBindMount
	dev, root string
	point     string // "" until found
}

type bindProofs []*bindProof

func newBindProofs(host []mountEntry, binds []ExpectedBindMount) (bindProofs, error) {
	var out bindProofs
	for _, b := range binds {
		dev, root, ok := hostSubtree(host, b.Source)
		if !ok || root == "/" {
			return nil, fmt.Errorf("%w: a bind source is not a subtree of a host mount", ErrRefused)
		}
		out = append(out, &bindProof{ExpectedBindMount: b, dev: dev, root: root})
	}
	return out, nil
}

// match reports whether m is one of the expected binds. A mount that has the name of one but is
// not exactly it, or is a second one, is refused.
func (ps bindProofs) match(m mountEntry) (bool, error) {
	for _, p := range ps {
		if !p.names(m.point) {
			continue
		}
		what := filepath.Base(p.Source)
		switch {
		case p.point != "":
			return false, fmt.Errorf("%w: more than one mount of %s", ErrRefused, what)
		case m.dev != p.dev || m.root != p.root:
			return false, fmt.Errorf("%w: the mount of %s is not backed by the expected host file or directory", ErrRefused, what)
		case p.ReadOnly && !m.ro:
			return false, fmt.Errorf("%w: the mount of %s is writable, want read-only", ErrRefused, what)
		case !p.ReadOnly && m.ro:
			return false, fmt.Errorf("%w: the mount of %s is read-only, want writable", ErrRefused, what)
		}
		p.point = m.point
		return true, nil
	}
	return false, nil
}

// complete requires every expected bind to be mounted, and no writable mount to reach the
// source of a read-only one: neither the source itself nor a directory that holds it.
func (ps bindProofs) complete(mounts []mountEntry) error {
	for _, p := range ps {
		what := filepath.Base(p.Source)
		if p.point == "" {
			return fmt.Errorf("%w: %s is not mounted", ErrRefused, what)
		}
		if !p.ReadOnly {
			continue
		}
		for _, m := range mounts {
			if !m.ro && m.dev == p.dev && (pathWithin(p.root, m.root) || pathWithin(m.root, p.root)) {
				return fmt.Errorf("%w: %s has a writable alias", ErrRefused, what)
			}
		}
	}
	return nil
}
