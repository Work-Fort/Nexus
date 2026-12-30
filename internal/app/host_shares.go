// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"slices"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// ListHostShares lists the host shares this node offers, sorted by name, with
// whether the caller may attach each one. It answers "why was I refused"
// without reading the policy, and never returns a host path.
func (s *VMService) ListHostShares(ctx context.Context) []domain.HostShareOffer {
	return hostShareOffers(s.hostShareAllowlist(), s.callerShareAccess(ctx))
}

// hostShareOffers describes shares as access sees them.
func hostShareOffers(shares map[string]domain.HostShare, access domain.HostShareAccess) []domain.HostShareOffer {
	grants := access.Grants()
	out := make([]domain.HostShareOffer, 0, len(shares))
	for _, sh := range shares {
		o := domain.HostShareOffer{
			Name:          sh.Name,
			ContainerPath: sh.ContainerPath,
			Writable:      sh.Writable,
			AllowSubpaths: sh.AllowSubpaths || sh.SubpathsOnly,
			SubpathsOnly:  sh.SubpathsOnly,
			AutoAttach:    sh.AutoAttach,
			Restricted:    sh.Restricted,
		}
		switch {
		case !sh.Restricted || access.All() || access.Allows(sh.Name):
			o.Attachable = true
		case o.AllowSubpaths:
			for _, g := range grants {
				if name, sub, ok := strings.Cut(g, "/"); ok && name == sh.Name {
					o.AttachableSubpaths = append(o.AttachableSubpaths, sub)
				}
			}
			o.Attachable = len(o.AttachableSubpaths) > 0
		}
		out = append(out, o)
	}
	slices.SortFunc(out, func(a, b domain.HostShareOffer) int { return strings.Compare(a.Name, b.Name) })
	return out
}
