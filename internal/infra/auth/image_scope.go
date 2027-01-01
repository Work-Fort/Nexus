// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/distribution/reference"
)

// ImageScope limits the image:import capability of a nexus rule to some image
// repositories. Each entry is a repository name ("ghcr.io/org/app"), or a
// prefix ending in "/*" ("ghcr.io/org/*") that covers every repository below
// it. Every entry starts with its registry host ("docker.io/library/app", not
// "app"); references are compared by their full normalized name, registry host
// included.
type ImageScope struct {
	Repositories []string `json:"repositories"`
}

// UnmarshalJSON rejects anything but a scope that names repositories, so that
// a mistake never reads as "all repositories".
func (s *ImageScope) UnmarshalJSON(raw []byte) error {
	type plain ImageScope
	var in plain
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return fmt.Errorf("image_scope: %w", err)
	}
	if len(in.Repositories) == 0 {
		return errors.New("image_scope.repositories must name at least one image repository")
	}
	for _, entry := range in.Repositories {
		if _, _, err := normalizeRepoPattern(entry); err != nil {
			return fmt.Errorf("image_scope.repositories: invalid entry %q: %w", entry, err)
		}
	}
	*s = ImageScope(in)
	return nil
}

// normalizeRepoPattern returns the normalized repository name of entry and
// whether it is a prefix ("/*") pattern.
func normalizeRepoPattern(entry string) (string, bool, error) {
	entry = strings.TrimSpace(entry)
	prefix := false
	if base, ok := strings.CutSuffix(entry, "/*"); ok {
		entry, prefix = base, true
	}
	if entry == "" {
		return "", false, errors.New("empty repository")
	}
	// The registry host must be written, so that a pull can't fetch the same
	// repository name from another registry.
	host, _, _ := strings.Cut(entry, "/")
	if !strings.ContainsAny(host, ".:") && host != "localhost" {
		return "", false, errors.New("a repository must start with its registry host (for example ghcr.io/org/app or localhost/app)")
	}
	if prefix {
		// A prefix may be a bare registry host; check it as part of a name.
		named, err := reference.ParseNormalizedNamed(entry + "/x")
		if err != nil {
			return "", false, err
		}
		return strings.TrimSuffix(named.Name(), "/x"), true, nil
	}
	named, err := reference.ParseNormalizedNamed(entry)
	if err != nil {
		return "", false, err
	}
	if hasTag(named) || reference.Domain(named) != host {
		return "", false, errors.New("a repository has no tag or digest, and names its registry host as written (docker.io, not index.docker.io)")
	}
	return named.Name(), false, nil
}

func hasTag(n reference.Named) bool {
	_, tagged := n.(reference.Tagged)
	_, digested := n.(reference.Digested)
	return tagged || digested
}

// ImageRepository returns the normalized repository name of an image
// reference ("app:1" is "docker.io/library/app"). A reference that names no
// repository, such as a bare tag or an image ID, is an error.
func ImageRepository(ref string) (string, error) {
	named, err := reference.ParseNormalizedNamed(strings.TrimSpace(ref))
	if err != nil {
		return "", err
	}
	return named.Name(), nil
}

// checkImageScope rejects an image_scope on a rule whose capabilities it can't limit.
func checkImageScope(rule NexusPolicyRule) error {
	switch {
	case rule.ImageScope == nil:
		return nil
	case grantsAll(rule):
		return errors.New("image_scope cannot limit " + unscopedCapabilities + "; grant them in a rule of their own")
	case !slices.Contains(rule.Capabilities, CapImageImport):
		return fmt.Errorf("image_scope limits only %q, which the rule does not grant", CapImageImport)
	}
	return nil
}

// ImageAccess is the set of image repositories a caller may import into. The
// zero value is none.
type ImageAccess struct {
	all      bool
	exact    map[string]bool
	prefixes []string
}

// AllImages is access to every repository.
func AllImages() ImageAccess { return ImageAccess{all: true} }

// All reports whether no image_scope limits the caller.
func (a ImageAccess) All() bool { return a.all }

// AllowsRepository reports whether a covers the normalized repository name repo.
func (a ImageAccess) AllowsRepository(repo string) bool {
	if a.all {
		return true
	}
	if a.exact[repo] {
		return true
	}
	for _, p := range a.prefixes {
		if strings.HasPrefix(repo, p+"/") {
			return true
		}
	}
	return false
}

// AllowsRef reports whether a covers the repository of the image reference ref.
// A reference without a repository is covered only by unlimited access.
func (a ImageAccess) AllowsRef(ref string) bool {
	if a.all {
		return true
	}
	repo, err := ImageRepository(ref)
	return err == nil && a.AllowsRepository(repo)
}

// Repositories lists the repositories a limited caller may import into.
func (a ImageAccess) Repositories() string {
	names := make([]string, 0, len(a.exact)+len(a.prefixes))
	for n := range a.exact {
		names = append(names, n)
	}
	for _, p := range a.prefixes {
		names = append(names, p+"/*")
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

// ImageAccess returns the image repositories p may import into, once the
// request itself was admitted. A caller that a rule with an image_scope
// matches is limited to the repositories of all such rules, unless another
// rule grants it image:import without one, or grants "*", node:admin,
// policy:admin or policy:delegate. An acl rule does not lift the limit.
func (e *PolicyEngine) ImageAccess(p Principal) ImageAccess {
	if e.scopeExempt(p, func(rule NexusPolicyRule) bool { return rule.ImageScope != nil }) {
		return AllImages()
	}
	identities := e.expandIdentities(p)
	a := ImageAccess{exact: map[string]bool{}}
	scoped := false
	for _, rule := range e.nexusRules {
		if !matchSrc(rule.Principals, identities) {
			continue
		}
		if rule.ImageScope == nil {
			if grantsAll(rule) || slices.Contains(rule.Capabilities, CapImageImport) {
				return AllImages()
			}
			continue
		}
		scoped = true
		a.addScope(rule.ImageScope.Repositories)
	}
	a.all = !scoped
	return a
}

// PrivateImageAccess returns the possibly private (credential-backed) image
// repositories p may run, once the request itself was admitted. Unlike
// ImageAccess, which narrows callers that already hold image:import, it
// denies by default: a caller is limited to the repositories of the
// image_scope rules that match it, and a caller no such rule matches gets
// none. Only an exempt principal, or a rule without an image_scope that
// grants "*", node:admin, policy:admin or policy:delegate, lifts the limit.
func (e *PolicyEngine) PrivateImageAccess(p Principal) ImageAccess {
	if e.scopeExempt(p, func(rule NexusPolicyRule) bool { return rule.ImageScope != nil }) {
		return AllImages()
	}
	identities := e.expandIdentities(p)
	a := ImageAccess{exact: map[string]bool{}}
	for _, rule := range e.nexusRules {
		if !matchSrc(rule.Principals, identities) {
			continue
		}
		if rule.ImageScope == nil {
			if grantsAll(rule) {
				return AllImages()
			}
			continue
		}
		a.addScope(rule.ImageScope.Repositories)
	}
	return a
}

// addScope adds the image_scope repository patterns entries to a.
func (a *ImageAccess) addScope(entries []string) {
	for _, entry := range entries {
		name, prefix, err := normalizeRepoPattern(entry)
		if err != nil {
			continue // rejected at parse time
		}
		if prefix {
			a.prefixes = append(a.prefixes, name)
		} else {
			a.exact[name] = true
		}
	}
}
