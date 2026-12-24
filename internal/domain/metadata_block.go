// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// MetadataIPv4Address is the IPv4 link-local instance metadata address every
// supported provider answers on.
const MetadataIPv4Address = "169.254.169.254"

// DefaultMetadataAddresses are the metadata addresses blocked from every workload
// network on a node with a cloud account: the IPv4 link-local address plus the
// first provider's IPv6 address. A provider adapter adds its own addresses through
// MetadataAddressDeclarer, so a later provider needs no rule-code change.
var DefaultMetadataAddresses = []string{MetadataIPv4Address, "fd00:ec2::254"}

// MetadataAddressDeclarer is implemented by a cloud provider adapter registration
// that declares the instance metadata addresses its instances answer on.
type MetadataAddressDeclarer interface {
	MetadataAddresses() []string
}

// ErrLocalWorkloadsDisabled refuses a local workload on a node that runs none
// (scheduler.local_workloads: false, a broker-only node).
var ErrLocalWorkloadsDisabled = errors.New("this node runs no local workloads (scheduler.local_workloads: false); only cloud steps are brokered from it")

// ErrHostNetworkOnCloudNode is returned when a host-network workload would run on a
// node with a cloud account: no firewall rule can separate it from the daemon, so it
// could reach the instance metadata service.
var ErrHostNetworkOnCloudNode = errors.New("host-network workloads are refused on a node with a cloud account (the instance metadata service would be reachable)")

// MetadataBlockAddresses merges the default metadata addresses with those the
// given providers declare; the result is validated, de-duplicated and sorted.
func MetadataBlockAddresses(providers ...MetadataAddressDeclarer) ([]string, error) {
	all := append([]string(nil), DefaultMetadataAddresses...)
	for _, p := range providers {
		if p != nil {
			all = append(all, p.MetadataAddresses()...)
		}
	}
	return NormalizeMetadataAddresses(all)
}

// NormalizeMetadataAddresses validates each entry as a single IPv4 or IPv6 address
// and returns the canonical, de-duplicated, sorted list.
func NormalizeMetadataAddresses(addrs []string) ([]string, error) {
	seen := make(map[string]struct{}, len(addrs))
	out := make([]string, 0, len(addrs))
	for _, raw := range addrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		a, err := netip.ParseAddr(raw)
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("invalid metadata address %q: %w", raw, ErrValidation)
		}
		s := a.Unmap().String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out, nil
}

// CheckHostNetworkAllowed refuses a host-network workload (kind and name name it in
// the error) on a node with a cloud account.
func CheckHostNetworkAllowed(cloudNode, hostNetwork bool, kind, name string) error {
	if !cloudNode || !hostNetwork {
		return nil
	}
	return fmt.Errorf("%s %q uses network host: %w: %w", kind, name, ErrHostNetworkOnCloudNode, ErrValidation)
}

// InstanceMetadataOptions are a cloud instance's metadata service options as read
// through the provider API.
type InstanceMetadataOptions struct {
	// TokensRequired is true when only token-based (session) access is allowed.
	TokensRequired bool
	// HopLimit is the response hop limit of metadata tokens.
	HopLimit int
}

// MetadataCheckStatus is the outcome of one cloud check item.
type MetadataCheckStatus string

const (
	MetadataCheckOK      MetadataCheckStatus = "ok"
	MetadataCheckWarning MetadataCheckStatus = "warning"
	MetadataCheckFailed  MetadataCheckStatus = "failed"
	MetadataCheckSkipped MetadataCheckStatus = "skipped"
)

// MetadataCheckResult is one `cloud check` item about the metadata service.
type MetadataCheckResult struct {
	Name     string              `json:"name"`
	Status   MetadataCheckStatus `json:"status"`
	Required bool                `json:"required"`
	Detail   string              `json:"detail,omitempty"`
}

// MetadataOptionsCheckName names the cloud check item for the metadata options.
const MetadataOptionsCheckName = "instance metadata options"

// CheckInstanceMetadataOptions evaluates the metadata options of the node's
// instance. isInstance is false when the node does not answer metadata (not a
// cloud instance): the item is skipped. readable is false when the pool identity
// may not read the options: the item is a warning. Otherwise token-only access and
// a hop limit of 1 are required.
func CheckInstanceMetadataOptions(isInstance, readable bool, opts InstanceMetadataOptions) MetadataCheckResult {
	r := MetadataCheckResult{Name: MetadataOptionsCheckName}
	switch {
	case !isInstance:
		r.Status = MetadataCheckSkipped
		r.Detail = "node does not answer instance metadata; not a cloud instance"
	case !readable:
		r.Status = MetadataCheckWarning
		r.Detail = "the pool identity may not read the instance metadata options; set token-only access and a response hop limit of 1"
	default:
		r.Required = true
		var problems []string
		if !opts.TokensRequired {
			problems = append(problems, "token-less metadata access is allowed (require tokens)")
		}
		if opts.HopLimit != 1 {
			problems = append(problems, fmt.Sprintf("response hop limit is %d (must be 1)", opts.HopLimit))
		}
		if len(problems) == 0 {
			r.Status = MetadataCheckOK
			r.Detail = "token-only access, response hop limit 1"
		} else {
			r.Status = MetadataCheckFailed
			r.Detail = strings.Join(problems, "; ")
		}
	}
	return r
}

// MetadataBlockCheckName names the cloud check item for the live metadata block.
const MetadataBlockCheckName = "metadata block installed"

// CheckMetadataBlockInstalled reports whether the live firewall table holds the
// metadata block for every wanted address (required).
func CheckMetadataBlockInstalled(wanted, installed []string) MetadataCheckResult {
	r := MetadataCheckResult{Name: MetadataBlockCheckName, Required: true}
	have := make(map[string]struct{}, len(installed))
	for _, a := range installed {
		have[a] = struct{}{}
	}
	var missing []string
	for _, a := range wanted {
		if _, ok := have[a]; !ok {
			missing = append(missing, a)
		}
	}
	if len(wanted) == 0 || len(missing) > 0 {
		r.Status = MetadataCheckFailed
		if len(wanted) == 0 {
			r.Detail = "no metadata addresses configured"
		} else {
			r.Detail = "not blocked: " + strings.Join(missing, ", ")
		}
		return r
	}
	r.Status = MetadataCheckOK
	r.Detail = "blocked: " + strings.Join(wanted, ", ")
	return r
}
