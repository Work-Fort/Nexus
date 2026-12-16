// SPDX-License-Identifier: Apache-2.0

// Package dnslink manages the dummy network link that Nexus registers its DNS
// domains on with systemd-resolved. The VM bridge can't be used for that: resolved
// ignores the DNS settings of a link without a carrier, and the bridge has none
// while no running VM is on it. A dummy link always has one.
//
// Setup and Remove need CAP_NET_ADMIN, so the nexus-cni-exec helper runs them.
package dnslink

import (
	"errors"
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	// Name is the name of the link. The polkit rule allows this name only.
	Name = "nexus-dns"

	// Address is the address of the link. Nothing uses it, but resolved ignores
	// a link without an address of global scope. It is from a range reserved for
	// documentation (TEST-NET-1), which no real network should use.
	Address = "192.0.2.53/32"

	// SetupCommand and RemoveCommand are the nexus-cni-exec subcommands that run
	// Setup and Remove.
	SetupCommand  = "setup-dns-link"
	RemoveCommand = "remove-dns-link"

	linkType = "dummy"
)

// handle is the part of *netlink.Handle that this package uses.
type handle interface {
	LinkByName(name string) (netlink.Link, error)
	LinkAdd(link netlink.Link) error
	LinkDel(link netlink.Link) error
	LinkSetUp(link netlink.Link) error
	AddrList(link netlink.Link, family int) ([]netlink.Addr, error)
	AddrAdd(link netlink.Link, addr *netlink.Addr) error
	AddrDel(link netlink.Link, addr *netlink.Addr) error
}

// Index returns the interface index of the link, or 0 if there is no such link.
// It needs no privileges.
func Index() (int, error) { return index(&netlink.Handle{}) }

// Setup creates the link, or repairs the address and state of an existing one. A
// link with the same name that isn't a dummy link is an error and isn't changed.
func Setup() error { return setup(&netlink.Handle{}) }

// Remove deletes the link if it exists. A link with the same name that isn't a
// dummy link is an error and isn't deleted.
func Remove() error { return remove(&netlink.Handle{}) }

func index(h handle) (int, error) {
	link, err := find(h)
	if err != nil || link == nil {
		return 0, err
	}
	return link.Attrs().Index, nil
}

func setup(h handle) error {
	link, err := find(h)
	if err != nil {
		return err
	}
	if link == nil {
		if err := h.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: Name}}); err != nil {
			return fmt.Errorf("create %s link %s: %w", linkType, Name, err)
		}
		if link, err = find(h); err != nil {
			return err
		}
		if link == nil {
			return fmt.Errorf("link %s is gone right after its creation", Name)
		}
	}
	if err := setAddress(h, link); err != nil {
		return err
	}
	if err := h.LinkSetUp(link); err != nil {
		return fmt.Errorf("bring up link %s: %w", Name, err)
	}
	return nil
}

func remove(h handle) error {
	link, err := find(h)
	if err != nil || link == nil {
		return err
	}
	if err := h.LinkDel(link); err != nil {
		return fmt.Errorf("delete link %s: %w", Name, err)
	}
	return nil
}

// find returns the link, or nil if there is none.
func find(h handle) (netlink.Link, error) {
	link, err := h.LinkByName(Name)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("look up link %s: %w", Name, err)
	}
	if link.Type() != linkType {
		return nil, fmt.Errorf("link %s is of type %q, not %q: not created by Nexus", Name, link.Type(), linkType)
	}
	return link, nil
}

// setAddress makes Address, with global scope, the only IPv4 address of the link.
func setAddress(h handle, link netlink.Link) error {
	ip, ipNet, err := net.ParseCIDR(Address)
	if err != nil {
		return err
	}
	want := &netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: ipNet.Mask}, Scope: unix.RT_SCOPE_UNIVERSE}

	addrs, err := h.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("list addresses of %s: %w", Name, err)
	}
	found := false
	for i := range addrs {
		// Equal compares the address and the prefix length. The kernel can't
		// change the scope of an existing address, so one with another scope
		// is deleted too.
		if addrs[i].Equal(*want) && addrs[i].Scope == want.Scope {
			found = true
			continue
		}
		if err := h.AddrDel(link, &addrs[i]); err != nil {
			return fmt.Errorf("delete address %s of %s: %w", addrs[i].IPNet, Name, err)
		}
	}
	if found {
		return nil
	}
	if err := h.AddrAdd(link, want); err != nil {
		return fmt.Errorf("add address %s to %s: %w", Address, Name, err)
	}
	return nil
}
