// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ErrBypassNetworkOnCloudNode is returned when a macvlan or ipvlan network would be
// used, or exists, on a node with a cloud account: their traffic leaves through the
// parent interface without crossing the host forward chain, so the metadata block
// cannot see it.
var ErrBypassNetworkOnCloudNode = errors.New("macvlan and ipvlan networks are refused on a node with a cloud account (their traffic bypasses the metadata block)")

// IsBypassNetworkDriver reports whether a network driver (macvlan or ipvlan, case
// insensitive) bypasses the host forward chain.
func IsBypassNetworkDriver(driver string) bool {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "macvlan", "ipvlan":
		return true
	}
	return false
}

// CheckNetworkDriverAllowed refuses a macvlan or ipvlan network (kind and name name
// it in the error) on a node with a cloud account.
func CheckNetworkDriverAllowed(cloudNode bool, driver, kind, name string) error {
	if !cloudNode || !IsBypassNetworkDriver(driver) {
		return nil
	}
	return fmt.Errorf("%s %q uses network driver %s: %w: %w", kind, name, strings.ToLower(strings.TrimSpace(driver)), ErrBypassNetworkOnCloudNode, ErrValidation)
}

// BypassNetwork is a network on this host whose traffic bypasses the host forward
// chain. Source names where it was found (for example "netlink" or "podman").
type BypassNetwork struct {
	Name   string
	Driver string
	Source string
}

// BypassNetworkLister lists the bypass networks present on this host.
type BypassNetworkLister interface {
	BypassNetworks(ctx context.Context) ([]BypassNetwork, error)
}

// CheckNoBypassNetworks refuses to start as a broker while any lister reports a
// bypass network; the error names every one found. A lister error is returned as is.
func CheckNoBypassNetworks(ctx context.Context, listers ...BypassNetworkLister) error {
	var found []string
	for _, l := range listers {
		if l == nil {
			continue
		}
		nets, err := l.BypassNetworks(ctx)
		if err != nil {
			return fmt.Errorf("list bypass networks: %w", err)
		}
		for _, n := range nets {
			found = append(found, fmt.Sprintf("%s %q (%s)", n.Source, n.Name, n.Driver))
		}
	}
	if len(found) == 0 {
		return nil
	}
	sort.Strings(found)
	return fmt.Errorf("found %s: %w: %w", strings.Join(found, ", "), ErrBypassNetworkOnCloudNode, ErrValidation)
}
