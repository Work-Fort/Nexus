// SPDX-License-Identifier: Apache-2.0

// Package resolved registers split DNS routing with systemd-resolved
// via D-Bus. This allows the host to resolve VM names (e.g. myvm.nexus)
// without affecting other DNS resolution.
package resolved

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/Work-Fort/Nexus/internal/infra/dnslink"
)

const (
	resolvedDest      = "org.freedesktop.resolve1"
	resolvedPath      = "/org/freedesktop/resolve1"
	resolvedInterface = "org.freedesktop.resolve1.Manager"
	linkInterface     = "org.freedesktop.resolve1.Link"
	errNoSuchLink     = "org.freedesktop.resolve1.NoSuchLink"

	// scopeDNS is the bit for unicast DNS in a link's ScopesMask (SD_RESOLVED_DNS).
	scopeDNS = 1 << 0

	helperTimeout = 10 * time.Second
	callTimeout   = 10 * time.Second

	// resolved learns about a new link and its address from the kernel, at about
	// the same time as the helper exits. Register waits this long for it.
	settleTimeout  = 3 * time.Second
	settleInterval = 50 * time.Millisecond
)

// dnsEntry matches the D-Bus signature (iay) for SetLinkDNS.
type dnsEntry struct {
	Family  int32
	Address []byte
}

// domainEntry matches the D-Bus signature (sb) for SetLinkDomains.
type domainEntry struct {
	Domain      string
	RoutingOnly bool
}

// linkState is what resolved reports about a link.
type linkState struct {
	ScopesMask uint64
	DNS        []dnsEntry
	Domains    []domainEntry
}

// client makes the calls to resolved. Its methods return errLinkUnknown if
// resolved doesn't know the link.
type client interface {
	SetLink(ctx context.Context, ifindex int, dns []dnsEntry, domains []domainEntry) error
	LinkState(ctx context.Context, ifindex int) (linkState, error)
	RevertLink(ctx context.Context, ifindex int) error
	Close() error
}

var errLinkUnknown = errors.New("resolved doesn't know the link")

type dbusClient struct{ conn *dbus.Conn }

func dialResolved() (client, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, fmt.Errorf("connect to system bus: %w", err)
	}
	return &dbusClient{conn: conn}, nil
}

func (c *dbusClient) Close() error { return c.conn.Close() }

func (c *dbusClient) call(ctx context.Context, method string, args ...any) *dbus.Call {
	return c.conn.Object(resolvedDest, resolvedPath).CallWithContext(ctx, resolvedInterface+"."+method, 0, args...)
}

func (c *dbusClient) SetLink(ctx context.Context, ifindex int, dns []dnsEntry, domains []domainEntry) error {
	for _, call := range []struct {
		method string
		arg    any
	}{
		{"SetLinkDNS", dns},
		{"SetLinkDomains", domains},
		{"SetLinkDefaultRoute", false},
	} {
		if err := c.call(ctx, call.method, int32(ifindex), call.arg).Err; err != nil {
			return callError(call.method, err)
		}
	}
	return nil
}

func (c *dbusClient) LinkState(ctx context.Context, ifindex int) (linkState, error) {
	var state linkState
	var path dbus.ObjectPath
	if err := c.call(ctx, "GetLink", int32(ifindex)).Store(&path); err != nil {
		return state, callError("GetLink", err)
	}
	link := c.conn.Object(resolvedDest, path)
	for _, prop := range []struct {
		name string
		dest any
	}{
		{"ScopesMask", &state.ScopesMask},
		{"DNS", &state.DNS},
		{"Domains", &state.Domains},
	} {
		var value dbus.Variant
		if err := link.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0, linkInterface, prop.name).Store(&value); err != nil {
			return state, callError("get "+prop.name, err)
		}
		if err := value.Store(prop.dest); err != nil {
			return state, fmt.Errorf("decode %s: %w", prop.name, err)
		}
	}
	return state, nil
}

func (c *dbusClient) RevertLink(ctx context.Context, ifindex int) error {
	return callError("RevertLink", c.call(ctx, "RevertLink", int32(ifindex)).Err)
}

func callError(method string, err error) error {
	if err == nil {
		return nil
	}
	var dbusErr dbus.Error
	if errors.As(err, &dbusErr) && dbusErr.Name == errNoSuchLink {
		return fmt.Errorf("%s: %w", method, errLinkUnknown)
	}
	return fmt.Errorf("%s: %w", method, err)
}

// Ops implements app.ResolvedOps. It registers domains, as routing-only, on the
// link of package dnslink, and creates and removes that link with the
// nexus-cni-exec helper.
type Ops struct {
	dns     []dnsEntry
	dnsErr  error // why dns is empty
	domains []domainEntry

	// Replaced in tests.
	helper func(command string) error
	index  func() (int, error)
	dial   func() (client, error)
	settle time.Duration
}

// NewOps returns Ops that route queries for domains to the DNS server dnsIP.
// helper is the path of nexus-cni-exec. IsRegistered and Register fail if dnsIP
// is not an IPv4 address.
func NewOps(helper, dnsIP string, domains []string) *Ops {
	dns, err := buildDNSPayload(dnsIP)
	return &Ops{
		dns:     dns,
		dnsErr:  err,
		domains: buildDomainsPayload(domains),
		helper:  func(command string) error { return runHelper(helper, command) },
		index:   dnslink.Index,
		dial:    dialResolved,
		settle:  settleTimeout,
	}
}

func runHelper(helper, command string) error {
	ctx, cancel := context.WithTimeout(context.Background(), helperTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, helper, command).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", command, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// IsRegistered reports whether resolved uses the registration: the link exists,
// has the DNS server and the domains, and resolved has a DNS scope for it.
func (o *Ops) IsRegistered() (bool, error) {
	if o.dnsErr != nil {
		return false, o.dnsErr
	}
	ifindex, err := o.index()
	if err != nil || ifindex == 0 {
		return false, err
	}
	c, err := o.dial()
	if err != nil {
		return false, err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	state, err := c.LinkState(ctx, ifindex)
	if errors.Is(err, errLinkUnknown) {
		return false, nil
	}
	return err == nil && o.inUse(state), err
}

// Register sets up the link, registers the DNS server and the domains on it and
// waits until resolved uses them.
func (o *Ops) Register() error {
	if o.dnsErr != nil {
		return o.dnsErr
	}
	if err := o.helper(dnslink.SetupCommand); err != nil {
		return err
	}
	ifindex, err := o.index()
	if err != nil {
		return err
	}
	if ifindex == 0 {
		return fmt.Errorf("link %s is gone right after its setup", dnslink.Name)
	}
	c, err := o.dial()
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()

	deadline := time.Now().Add(o.settle)
	set := false
	for {
		if !set {
			err = c.SetLink(ctx, ifindex, o.dns, o.domains)
			set = err == nil
		}
		if set {
			var state linkState
			if state, err = c.LinkState(ctx, ifindex); err == nil {
				if o.inUse(state) {
					return nil
				}
				err = fmt.Errorf("registered, but resolved doesn't use link %s", dnslink.Name)
			} else if !errors.Is(err, errLinkUnknown) {
				return err
			}
		} else if !errors.Is(err, errLinkUnknown) {
			return err
		}
		if !time.Now().Before(deadline) {
			return err
		}
		time.Sleep(settleInterval)
	}
}

// Unregister removes the link, and resolved drops the registration with it. If
// the link can't be removed, only the registration is reverted.
func (o *Ops) Unregister() error {
	err := o.helper(dnslink.RemoveCommand)
	if err == nil {
		return nil
	}
	return errors.Join(err, o.revert())
}

func (o *Ops) revert() error {
	ifindex, err := o.index()
	if err != nil || ifindex == 0 {
		return err
	}
	c, err := o.dial()
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	return c.RevertLink(ctx, ifindex)
}

// inUse reports whether state has a DNS scope, the DNS server and all domains.
// resolved lists the server and the domains of a link that it ignores too.
func (o *Ops) inUse(state linkState) bool {
	if state.ScopesMask&scopeDNS == 0 || len(state.DNS) != len(o.dns) {
		return false
	}
	for i, d := range o.dns {
		if state.DNS[i].Family != d.Family || !net.IP(state.DNS[i].Address).Equal(d.Address) {
			return false
		}
	}
	registered := make(map[string]bool, len(state.Domains))
	for _, d := range state.Domains {
		registered[normalizeDomain(d.Domain)] = d.RoutingOnly
	}
	for _, d := range o.domains {
		if !registered[normalizeDomain(d.Domain)] {
			return false
		}
	}
	return true
}

func normalizeDomain(d string) string { return strings.ToLower(strings.TrimSuffix(d, ".")) }

// buildDNSPayload creates the D-Bus payload for SetLinkDNS.
func buildDNSPayload(ip string) ([]dnsEntry, error) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return nil, fmt.Errorf("invalid IP address: %q", ip)
	}
	v4 := parsed.To4()
	if v4 == nil {
		return nil, fmt.Errorf("IPv6 not supported: %q", ip)
	}
	return []dnsEntry{{Family: 2, Address: v4}}, nil // AF_INET = 2
}

// buildDomainsPayload creates the D-Bus payload for SetLinkDomains.
func buildDomainsPayload(domains []string) []domainEntry {
	entries := make([]domainEntry, len(domains))
	for i, d := range domains {
		entries[i] = domainEntry{Domain: d, RoutingOnly: true}
	}
	return entries
}
