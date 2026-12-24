// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// publishState is what the last publish reconcile produced.
type publishState struct {
	mu        sync.Mutex
	reconcile sync.Mutex
	// addrs maps a published endpoint to its "<advertised host>:<port>".
	addrs map[domain.PublishKey]string
	// errs holds why a VM's endpoints are not published, by VM ID; "" key is
	// a node-wide error (the firewall refused the rules).
	errs map[string]string
	// applied is whether the firewall holds published-port rules from us.
	applied bool
}

// WithPublishStore enables publishing VM endpoints on host ports, with the
// settings and port allocations kept in ps. Publishing also needs a firewall
// that implements domain.PortPublisher.
func WithPublishStore(ps domain.PublishStore) func(*VMService) {
	return func(s *VMService) { s.publishStore = ps }
}

// PublishStatus is the published-endpoint state of the node.
type PublishStatus struct {
	Settings domain.PublishSettings `json:"settings"`
	Ports    []PublishedEndpoint    `json:"ports"`
	// Error is a node-wide reason nothing is published, such as the firewall
	// refusing the rules.
	Error string `json:"error,omitempty"`
	// VMErrors are per-VM reasons, such as a full port range.
	VMErrors map[string]string `json:"vm_errors,omitempty"`
}

// PublishedEndpoint is one live published endpoint.
type PublishedEndpoint struct {
	domain.PublishedPort
	Address string `json:"address"`
}

// PublishSettings returns the node's publish settings (zero when unset).
func (s *VMService) PublishSettings(ctx context.Context) (domain.PublishSettings, error) {
	var st domain.PublishSettings
	if s.publishStore == nil {
		return st, nil
	}
	raw, err := s.publishStore.GetNodeSetting(ctx, domain.PublishSettingsKey)
	if err != nil || raw == "" {
		return st, err
	}
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return st, fmt.Errorf("decode publish settings: %w", err)
	}
	return st, nil
}

// SetPublishSettings validates, stores and applies new publish settings. The
// advertised address must be one of the publish addresses.
func (s *VMService) SetPublishSettings(ctx context.Context, st domain.PublishSettings) (domain.PublishSettings, error) {
	if s.publishStore == nil {
		return st, fmt.Errorf("publishing endpoints is not available on this node: %w", domain.ErrValidation)
	}
	if err := st.Validate(s.AdvertisedAddress()); err != nil {
		return st, err
	}
	st = st.Normalize()
	raw, err := json.Marshal(st)
	if err != nil {
		return st, err
	}
	if err := s.publishStore.SetNodeSetting(ctx, domain.PublishSettingsKey, string(raw)); err != nil {
		return st, err
	}
	return st, s.ReconcilePublished(ctx)
}

// PublishStatus returns the settings and the live published endpoints.
func (s *VMService) PublishStatus(ctx context.Context) (PublishStatus, error) {
	st, err := s.PublishSettings(ctx)
	if err != nil {
		return PublishStatus{}, err
	}
	out := PublishStatus{Settings: st, Ports: []PublishedEndpoint{}}
	s.publish.mu.Lock()
	defer s.publish.mu.Unlock()
	for k, a := range s.publish.addrs {
		_, port, _ := net.SplitHostPort(a)
		p, _ := strconv.Atoi(port)
		out.Ports = append(out.Ports, PublishedEndpoint{PublishedPort: domain.PublishedPort{VMID: k.VMID, Endpoint: k.Endpoint, HostPort: p}, Address: a})
	}
	for id, e := range s.publish.errs {
		if id == "" {
			out.Error = e
			continue
		}
		if out.VMErrors == nil {
			out.VMErrors = map[string]string{}
		}
		out.VMErrors[id] = e
	}
	sortPublished(out.Ports)
	return out, nil
}

func sortPublished(ps []PublishedEndpoint) {
	for i := 1; i < len(ps); i++ {
		for j := i; j > 0 && ps[j].HostPort < ps[j-1].HostPort; j-- {
			ps[j], ps[j-1] = ps[j-1], ps[j]
		}
	}
}

// PublishError returns why vmID's endpoints are not published, "" when they
// are (or publishing is off).
func (s *VMService) PublishError(vmID string) string {
	s.publish.mu.Lock()
	defer s.publish.mu.Unlock()
	if e := s.publish.errs[vmID]; e != "" {
		return e
	}
	return s.publish.errs[""]
}

// endpointAddress returns the published address of vmID's endpoint, or "".
func (s *VMService) endpointAddress(vmID, endpoint string) string {
	s.publish.mu.Lock()
	defer s.publish.mu.Unlock()
	return s.publish.addrs[domain.PublishKey{VMID: vmID, Endpoint: endpoint}]
}

// withEndpointAddresses returns a copy of eps with each published endpoint's
// address set and every other address cleared.
func (s *VMService) withEndpointAddresses(vmID string, eps []domain.VMEndpoint) []domain.VMEndpoint {
	out := domain.CopyEndpoints(eps)
	for i := range out {
		out[i].Address = s.endpointAddress(vmID, out[i].Name)
	}
	return out
}

func (s *VMService) reconcilePublishedLogged(ctx context.Context, why string) {
	if err := s.ReconcilePublished(ctx); err != nil {
		log.Warn("reconcile published endpoints failed", "after", why, "err", err)
	}
}

// ReconcilePublished brings the published host ports in line with the VMs on
// this node: it frees ports of deleted VMs and endpoints, allocates ports for
// new ones, and replaces the firewall's published-port rules with rules that
// point at every VM's current address. The daemon calls it at start and after
// VM create, delete, move and address change.
//
// It fails closed: when the firewall refuses the rules, no address is shown
// and the error is kept for the VMs and the node status.
func (s *VMService) ReconcilePublished(ctx context.Context) error {
	if s.publishStore == nil {
		return nil
	}
	s.publish.reconcile.Lock()
	defer s.publish.reconcile.Unlock()

	settings, err := s.PublishSettings(ctx)
	if err != nil {
		return err
	}
	pub, _ := s.firewall.(domain.PortPublisher)

	var wanted []domain.PublishKey
	targets := map[domain.PublishKey]domain.PublishRule{}
	host := domain.AdvertisedHost(s.AdvertisedAddress())
	vmErrs := map[string]string{}
	enabled := settings.Enabled()
	if enabled {
		if err := settings.Validate(s.AdvertisedAddress()); err != nil {
			enabled = false
			vmErrs[""] = err.Error()
		}
	}
	if enabled {
		vms, err := s.store.List(ctx, domain.VMFilter{})
		if err != nil {
			return err
		}
		for _, vm := range vms {
			ip, err := netip.ParseAddr(strings.TrimSpace(vm.IP))
			if err != nil {
				continue // no address: nothing to point a port at
			}
			for _, e := range vm.Endpoints {
				if !domain.Publishable(e) {
					continue
				}
				k := domain.PublishKey{VMID: vm.ID, Endpoint: e.Name}
				wanted = append(wanted, k)
				targets[k] = domain.PublishRule{VMID: vm.ID, Endpoint: e.Name, VMIP: ip.Unmap().String(), VMPort: e.Port}
			}
		}
	}

	existing, err := s.publishStore.ListPublishedPorts(ctx)
	if err != nil {
		return err
	}
	plan := domain.PlanPorts(settings.PortMin, settings.PortMax, existing, wanted)
	for _, k := range plan.Full {
		msg := fmt.Sprintf("endpoint %s: %v (%d-%d)", k.Endpoint, domain.ErrPortRangeFull, settings.PortMin, settings.PortMax)
		if prev := vmErrs[k.VMID]; prev != "" {
			msg = prev + "; " + msg
		}
		vmErrs[k.VMID] = msg
		log.Warn("publish endpoint refused", "vm", k.VMID, "endpoint", k.Endpoint, "err", domain.ErrPortRangeFull)
	}

	norm := settings.Normalize()
	var rules []domain.PublishRule
	for _, p := range plan.Ports {
		t := targets[p.Key()]
		for _, a := range norm.Addresses {
			r := t
			r.BindAddr, r.HostPort = a, p.HostPort
			rules = append(rules, r)
		}
	}

	// Firewall first: ports for deleted or moved VMs stop pointing at old
	// addresses even when the store update below fails.
	s.publish.mu.Lock()
	hadRules := s.publish.applied
	s.publish.mu.Unlock()
	var applyErr error
	switch {
	case len(rules) == 0 && !hadRules:
		// Nothing published before or now: no firewall change needed.
	case pub == nil && len(rules) > 0:
		applyErr = errors.New("the firewall cannot publish ports (no nexus-nft helper)")
	case pub != nil:
		applyErr = pub.SetPublishedPorts(ctx, rules, norm.AllowedSources)
	}

	// Free removed ports even when the apply failed: the previous live rules
	// may still name them, but a failed apply keeps those, and the next
	// reconcile replaces them.
	for _, p := range plan.Removed {
		if err := s.publishStore.DeletePublishedPort(ctx, p.VMID, p.Endpoint); err != nil {
			return fmt.Errorf("free published port %d: %w", p.HostPort, err)
		}
	}
	addrs := map[domain.PublishKey]string{}
	if applyErr == nil {
		for _, p := range plan.Added {
			if err := s.publishStore.AddPublishedPort(ctx, p); err != nil {
				return fmt.Errorf("store published port %d: %w", p.HostPort, err)
			}
		}
		for _, p := range plan.Ports {
			addrs[p.Key()] = net.JoinHostPort(host, strconv.Itoa(p.HostPort))
		}
	} else {
		vmErrs[""] = "publish endpoints: " + applyErr.Error()
		log.Error("publish endpoints: firewall refused the rules; nothing is published", "err", applyErr)
	}

	s.publish.mu.Lock()
	s.publish.addrs = addrs
	s.publish.errs = vmErrs
	if applyErr == nil {
		s.publish.applied = len(rules) > 0
	}
	s.publish.mu.Unlock()
	if applyErr != nil {
		return applyErr
	}
	return nil
}
