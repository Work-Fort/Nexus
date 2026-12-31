// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Endpoint roles and protocols Nexus knows. Roles are open strings: Nexus
// reads only the roles below and keeps any other role as given.
const (
	EndpointRoleMetrics = "metrics"
	// EndpointRolePreview marks an HTTP endpoint that callers with
	// CapVMPreview reach through Nexus, WebSockets included.
	EndpointRolePreview = "preview"
	// DefaultMetricsPath is the path scraped for a metrics endpoint that
	// declares none.
	DefaultMetricsPath = "/metrics"
	maxEndpoints       = 32
	maxEndpointRoles   = 16
	maxEndpointPathLen = 1024
	maxProjectIDLen    = 128
)

// EndpointProtocols are the protocols an endpoint may declare. "udp" is
// reserved: it is accepted and kept, but Nexus does not serve it yet.
var EndpointProtocols = []string{"http", "https", "tcp", "tls", "udp"}

var (
	endpointNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	endpointRoleRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	projectIDRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]*$`)
)

// VMEndpoint is a network endpoint a VM declares: a port something inside the
// VM listens on. Roles say what it is for; they grant nothing.
type VMEndpoint struct {
	Name     string   `json:"name"`
	Port     int      `json:"port"`
	Protocol string   `json:"protocol"`
	Roles    []string `json:"roles,omitempty"`
	// Path is the HTTP path to scrape for the role "metrics"; empty means
	// DefaultMetricsPath.
	Path string `json:"path,omitempty"`
	// Address is "<node advertised address>:<host port>" while the endpoint
	// is published on a host port, else empty. Nexus sets it on output and
	// never stores or reads it from a request.
	Address string `json:"address,omitempty"`
}

// HasRole reports whether e declares role.
func (e VMEndpoint) HasRole(role string) bool { return slices.Contains(e.Roles, role) }

// MetricsPath returns the path to scrape, DefaultMetricsPath when none is set.
func (e VMEndpoint) MetricsPath() string {
	if e.Path == "" {
		return DefaultMetricsPath
	}
	return e.Path
}

// ValidateProjectID checks a VM's project ID: empty, or an opaque ID of at
// most 128 letters, digits, '.', '_', ':' and '-'.
func ValidateProjectID(id string) error {
	if id == "" {
		return nil
	}
	if len(id) > maxProjectIDLen || !projectIDRe.MatchString(id) {
		return fmt.Errorf("project_id %q: at most %d letters, digits, '.', '_', ':' and '-', starting with a letter or digit: %w", id, maxProjectIDLen, ErrValidation)
	}
	return nil
}

// ValidateEndpoints checks a VM's endpoints: at most 32, each with a unique
// lowercase DNS-label name, a port from 1 to 65535, a known protocol, at most
// 16 unique lowercase roles, and a path that starts with "/" when set.
func ValidateEndpoints(eps []VMEndpoint) error {
	if len(eps) > maxEndpoints {
		return fmt.Errorf("at most %d endpoints: %w", maxEndpoints, ErrValidation)
	}
	names := make(map[string]bool, len(eps))
	for _, e := range eps {
		if !endpointNameRe.MatchString(e.Name) {
			return fmt.Errorf("endpoint name %q: 1 to 63 lowercase letters, digits and '-', not starting or ending with '-': %w", e.Name, ErrValidation)
		}
		if names[e.Name] {
			return fmt.Errorf("endpoint name %q is used twice: %w", e.Name, ErrValidation)
		}
		names[e.Name] = true
		if e.Port < 1 || e.Port > 65535 {
			return fmt.Errorf("endpoint %q: port %d is not from 1 to 65535: %w", e.Name, e.Port, ErrValidation)
		}
		if !slices.Contains(EndpointProtocols, e.Protocol) {
			return fmt.Errorf("endpoint %q: protocol %q is not one of %s: %w", e.Name, e.Protocol, strings.Join(EndpointProtocols, ", "), ErrValidation)
		}
		if len(e.Roles) > maxEndpointRoles {
			return fmt.Errorf("endpoint %q: at most %d roles: %w", e.Name, maxEndpointRoles, ErrValidation)
		}
		for i, r := range e.Roles {
			if !endpointRoleRe.MatchString(r) {
				return fmt.Errorf("endpoint %q: role %q: 1 to 63 lowercase letters, digits, '.', '_' and '-': %w", e.Name, r, ErrValidation)
			}
			if slices.Contains(e.Roles[:i], r) {
				return fmt.Errorf("endpoint %q: role %q is listed twice: %w", e.Name, r, ErrValidation)
			}
		}
		if e.Path != "" {
			if !strings.HasPrefix(e.Path, "/") || len(e.Path) > maxEndpointPathLen || strings.ContainsAny(e.Path, " \t\r\n#") {
				return fmt.Errorf("endpoint %q: path %q must start with '/', hold no spaces or '#', and be at most %d characters: %w", e.Name, e.Path, maxEndpointPathLen, ErrValidation)
			}
			if e.Protocol != "http" && e.Protocol != "https" {
				return fmt.Errorf("endpoint %q: a path needs protocol http or https: %w", e.Name, ErrValidation)
			}
		}
		for _, role := range []string{EndpointRoleMetrics, EndpointRolePreview} {
			if e.HasRole(role) && e.Protocol != "http" && e.Protocol != "https" {
				return fmt.Errorf("endpoint %q: the role %q needs protocol http or https: %w", e.Name, role, ErrValidation)
			}
		}
	}
	return nil
}

// CopyEndpoints returns a deep copy of eps, nil for none.
func CopyEndpoints(eps []VMEndpoint) []VMEndpoint {
	if len(eps) == 0 {
		return nil
	}
	out := make([]VMEndpoint, len(eps))
	for i, e := range eps {
		e.Roles = slices.Clone(e.Roles)
		out[i] = e
	}
	return out
}

// StripEndpointAddresses returns a copy of eps with every Address cleared,
// for storing endpoints from a request.
func StripEndpointAddresses(eps []VMEndpoint) []VMEndpoint {
	out := CopyEndpoints(eps)
	for i := range out {
		out[i].Address = ""
	}
	return out
}

// Endpoint returns vm's endpoint named name.
func (vm *VM) Endpoint(name string) (VMEndpoint, bool) {
	for _, e := range vm.Endpoints {
		if e.Name == name {
			return e, true
		}
	}
	return VMEndpoint{}, false
}
