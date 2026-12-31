// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// PublishSettingsKey is the node setting that holds the PublishSettings JSON.
const PublishSettingsKey = "endpoint_publish"

// ErrPortRangeFull is returned when the publish port range has no free port.
var ErrPortRangeFull = errors.New("publish port range is full")

// PublishSettings say how a node publishes VM endpoints on host ports. They
// are a runtime setting kept in the database; the operator decides what the
// addresses are.
type PublishSettings struct {
	// Addresses are the node addresses (IPv4 or IPv6) host ports bind to.
	// Never an unspecified address.
	Addresses []string `json:"addresses,omitempty"`
	// PortMin and PortMax bound the host ports Nexus hands out, inclusive.
	PortMin int `json:"port_min,omitempty"`
	PortMax int `json:"port_max,omitempty"`
	// AllowedSources are the source addresses or CIDRs that may reach a
	// published port. Every other source is refused. A family with no entry
	// is refused entirely.
	AllowedSources []string `json:"allowed_sources,omitempty"`
}

// Enabled reports whether s publishes anything: it needs addresses and a range.
func (s PublishSettings) Enabled() bool {
	return len(s.Addresses) > 0 && s.PortMin > 0 && s.PortMax >= s.PortMin
}

// Normalize returns s with canonical, sorted and unique addresses and sources.
func (s PublishSettings) Normalize() PublishSettings {
	out := PublishSettings{PortMin: s.PortMin, PortMax: s.PortMax}
	for _, a := range s.Addresses {
		if ip, err := netip.ParseAddr(strings.TrimSpace(a)); err == nil {
			out.Addresses = append(out.Addresses, ip.Unmap().String())
		} else {
			out.Addresses = append(out.Addresses, strings.TrimSpace(a))
		}
	}
	for _, c := range s.AllowedSources {
		if p, err := ParseSource(c); err == nil {
			out.AllowedSources = append(out.AllowedSources, p.String())
		} else {
			out.AllowedSources = append(out.AllowedSources, strings.TrimSpace(c))
		}
	}
	sort.Strings(out.Addresses)
	out.Addresses = slices.Compact(out.Addresses)
	sort.Strings(out.AllowedSources)
	out.AllowedSources = slices.Compact(out.AllowedSources)
	return out
}

// ParseSource parses an allowed source: an address (a single-host prefix) or a CIDR.
func ParseSource(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, err
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	ip = ip.Unmap()
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}

// Validate checks s. advertised is the node's operator-configured advertised
// address (host or host:port); when s is enabled its host must be one of the
// publish addresses, since endpoint addresses are built from it.
func (s PublishSettings) Validate(advertised string) error {
	if len(s.Addresses) == 0 && s.PortMin == 0 && s.PortMax == 0 && len(s.AllowedSources) == 0 {
		return nil // publishing off
	}
	if len(s.Addresses) == 0 {
		return fmt.Errorf("publish settings: at least one publish address is needed: %w", ErrValidation)
	}
	for _, a := range s.Addresses {
		ip, err := netip.ParseAddr(strings.TrimSpace(a))
		if err != nil {
			return fmt.Errorf("publish address %q is not an IP address: %w", a, ErrValidation)
		}
		if ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("publish address %q must be a unicast address of this node, not unspecified or multicast: %w", a, ErrValidation)
		}
	}
	if s.PortMin < 1 || s.PortMax > 65535 || s.PortMin > s.PortMax {
		return fmt.Errorf("publish port range %d-%d: need 1 <= port_min <= port_max <= 65535: %w", s.PortMin, s.PortMax, ErrValidation)
	}
	for _, c := range s.AllowedSources {
		if _, err := ParseSource(c); err != nil {
			return fmt.Errorf("allowed source %q is not an address or CIDR: %w", c, ErrValidation)
		}
	}
	host := AdvertisedHost(advertised)
	if host == "" {
		return fmt.Errorf("publish settings need the node's advertised address to be set: %w", ErrValidation)
	}
	hip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("advertised address %q must be an IP address to publish endpoints: %w", host, ErrValidation)
	}
	n := s.Normalize()
	if !slices.Contains(n.Addresses, hip.Unmap().String()) {
		return fmt.Errorf("advertised address %s is not among the publish addresses %s: %w", host, strings.Join(n.Addresses, ", "), ErrValidation)
	}
	return nil
}

// AdvertisedHost returns the host part of an advertised address (host or
// host:port, IPv6 in brackets with a port), "" for none.
func AdvertisedHost(advertised string) string {
	advertised = strings.TrimSpace(advertised)
	if advertised == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(advertised); err == nil {
		return h
	}
	return strings.Trim(advertised, "[]")
}

// Publishable reports whether e gets a host port: TCP-carried protocols whose
// roles are not only "metrics" and "preview". Those are reached through Nexus,
// which checks the caller's grant; a host port would bypass that.
func Publishable(e VMEndpoint) bool {
	if e.Protocol == "udp" {
		return false
	}
	if len(e.Roles) == 0 {
		return true
	}
	for _, r := range e.Roles {
		if r != EndpointRoleMetrics && r != EndpointRolePreview {
			return true
		}
	}
	return false
}

// PublishKey names one published endpoint.
type PublishKey struct {
	VMID     string `json:"vm_id"`
	Endpoint string `json:"endpoint"`
}

// PublishedPort is a host port allocated to one VM endpoint.
type PublishedPort struct {
	VMID     string `json:"vm_id"`
	Endpoint string `json:"endpoint"`
	HostPort int    `json:"host_port"`
}

// Key returns p's key.
func (p PublishedPort) Key() PublishKey { return PublishKey{p.VMID, p.Endpoint} }

// PublishStore keeps node settings and the host port allocations.
type PublishStore interface {
	// GetNodeSetting returns a node setting's value, "" when unset.
	GetNodeSetting(ctx context.Context, key string) (string, error)
	SetNodeSetting(ctx context.Context, key, value string) error
	ListPublishedPorts(ctx context.Context) ([]PublishedPort, error)
	AddPublishedPort(ctx context.Context, p PublishedPort) error
	DeletePublishedPort(ctx context.Context, vmID, endpoint string) error
}

// PortPlan is the result of PlanPorts.
type PortPlan struct {
	// Ports are the allocations for every wanted key that got a port.
	Ports []PublishedPort
	// Added are new allocations; Removed are allocations to free.
	Added   []PublishedPort
	Removed []PublishedPort
	// Full are wanted keys that found no free port.
	Full []PublishKey
}

// PlanPorts allocates host ports for wanted from [min, max]. An existing
// allocation for a wanted key keeps its port when it is still in range, so a
// (vm, endpoint) keeps its port across restarts; allocations for keys no
// longer wanted are freed. New keys get the lowest free port, in key order.
func PlanPorts(minPort, maxPort int, existing []PublishedPort, wanted []PublishKey) PortPlan {
	var plan PortPlan
	want := make(map[PublishKey]bool, len(wanted))
	for _, k := range wanted {
		want[k] = true
	}
	used := map[int]bool{}
	have := map[PublishKey]bool{}
	ex := append([]PublishedPort(nil), existing...)
	sort.Slice(ex, func(i, j int) bool { return ex[i].HostPort < ex[j].HostPort })
	for _, p := range ex {
		k := p.Key()
		if !want[k] || have[k] || used[p.HostPort] || p.HostPort < minPort || p.HostPort > maxPort {
			plan.Removed = append(plan.Removed, p)
			continue
		}
		have[k] = true
		used[p.HostPort] = true
		plan.Ports = append(plan.Ports, p)
	}
	keys := append([]PublishKey(nil), wanted...)
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].VMID != keys[j].VMID {
			return keys[i].VMID < keys[j].VMID
		}
		return keys[i].Endpoint < keys[j].Endpoint
	})
	next := minPort
	for _, k := range keys {
		if have[k] {
			continue
		}
		have[k] = true
		for next <= maxPort && used[next] {
			next++
		}
		if next > maxPort {
			plan.Full = append(plan.Full, k)
			continue
		}
		p := PublishedPort{VMID: k.VMID, Endpoint: k.Endpoint, HostPort: next}
		used[next] = true
		plan.Ports = append(plan.Ports, p)
		plan.Added = append(plan.Added, p)
	}
	sort.Slice(plan.Ports, func(i, j int) bool { return plan.Ports[i].HostPort < plan.Ports[j].HostPort })
	return plan
}

// PublishRule is one host port forwarded to a VM endpoint on one bind address.
type PublishRule struct {
	VMID     string `json:"vm_id"`
	Endpoint string `json:"endpoint"`
	BindAddr string `json:"bind_addr"`
	HostPort int    `json:"host_port"`
	VMIP     string `json:"vm_ip"`
	VMPort   int    `json:"vm_port"`
}

// PortPublisher installs the published ports and their source allowlist in
// the node firewall. An error means nothing new was published.
type PortPublisher interface {
	SetPublishedPorts(ctx context.Context, rules []PublishRule, allowedSources []string) error
}
