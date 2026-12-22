// SPDX-License-Identifier: Apache-2.0

// Package brokernet lists host networks whose traffic bypasses the host forward
// chain (macvlan, macvtap, ipvlan, ipvtap), so a broker node can refuse to start
// while any exist.
package brokernet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strings"

	"github.com/vishvananda/netlink"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// SourceNetlink and SourcePodman name where a bypass network was found.
const (
	SourceNetlink = "netlink"
	SourcePodman  = "podman"
)

// LinkLister lists host links; netlink.LinkList in production.
type LinkLister func() ([]netlink.Link, error)

// NetlinkLister reports host links of type macvlan, macvtap, ipvlan or ipvtap.
type NetlinkLister struct {
	List LinkLister
}

// NewNetlinkLister returns a lister backed by netlink.LinkList.
func NewNetlinkLister() *NetlinkLister {
	return &NetlinkLister{List: netlink.LinkList}
}

var bypassLinkTypes = map[string]bool{"macvlan": true, "macvtap": true, "ipvlan": true, "ipvtap": true}

// BypassNetworks implements domain.BypassNetworkLister.
func (l *NetlinkLister) BypassNetworks(context.Context) ([]domain.BypassNetwork, error) {
	list := l.List
	if list == nil {
		list = netlink.LinkList
	}
	links, err := list()
	if err != nil {
		return nil, fmt.Errorf("list host links: %w", err)
	}
	var out []domain.BypassNetwork
	for _, link := range links {
		if link == nil || link.Attrs() == nil {
			continue
		}
		typ := strings.ToLower(link.Type())
		if !bypassLinkTypes[typ] {
			continue
		}
		out = append(out, domain.BypassNetwork{Name: link.Attrs().Name, Driver: typ, Source: SourceNetlink})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// CommandRunner runs a command and returns its standard output.
type CommandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ExecRunner runs the command with os/exec.
func ExecRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output()
}

// PodmanLister reports Podman networks whose driver is macvlan or ipvlan.
type PodmanLister struct {
	// Binary is the podman binary; "podman" when empty.
	Binary string
	// LookPath resolves Binary; exec.LookPath when nil.
	LookPath func(string) (string, error)
	// Run runs the command; ExecRunner when nil.
	Run CommandRunner
}

// NewPodmanLister returns a lister that runs the podman binary from PATH.
func NewPodmanLister() *PodmanLister {
	return &PodmanLister{Binary: "podman", LookPath: exec.LookPath, Run: ExecRunner}
}

type podmanNetwork struct {
	Name   string `json:"name"`
	Driver string `json:"driver"`
}

// BypassNetworks implements domain.BypassNetworkLister. A missing podman binary
// means no Podman networks.
func (l *PodmanLister) BypassNetworks(ctx context.Context) ([]domain.BypassNetwork, error) {
	bin := l.Binary
	if bin == "" {
		bin = "podman"
	}
	look := l.LookPath
	if look == nil {
		look = exec.LookPath
	}
	path, err := look(bin)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("find %s: %w", bin, err)
	}
	run := l.Run
	if run == nil {
		run = ExecRunner
	}
	data, err := run(ctx, path, "network", "ls", "--format", "json")
	if err != nil {
		return nil, fmt.Errorf("podman network ls: %w", err)
	}
	var nets []podmanNetwork
	if trimmed := strings.TrimSpace(string(data)); trimmed != "" && trimmed != "null" {
		if err := json.Unmarshal([]byte(trimmed), &nets); err != nil {
			return nil, fmt.Errorf("parse podman network ls: %w", err)
		}
	}
	var out []domain.BypassNetwork
	for _, n := range nets {
		if domain.IsBypassNetworkDriver(n.Driver) {
			out = append(out, domain.BypassNetwork{Name: n.Name, Driver: strings.ToLower(n.Driver), Source: SourcePodman})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// BypassNetworkDrivers maps each macvlan or ipvlan Podman network name to its
// driver, so a caller can check the networks an engine attaches.
func (l *PodmanLister) BypassNetworkDrivers(ctx context.Context) (map[string]string, error) {
	nets, err := l.BypassNetworks(ctx)
	if err != nil {
		return nil, err
	}
	m := make(map[string]string, len(nets))
	for _, n := range nets {
		m[n.Name] = n.Driver
	}
	return m, nil
}

var (
	_ domain.BypassNetworkLister = (*NetlinkLister)(nil)
	_ domain.BypassNetworkLister = (*PodmanLister)(nil)
)
