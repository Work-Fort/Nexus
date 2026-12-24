// SPDX-License-Identifier: Apache-2.0

package nftables

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// PublishCommentPrefix prefixes the comment of every published-port rule.
const PublishCommentPrefix = "publish:"

type compiledPublish struct {
	input, forward, prerouting []CompiledRule
}

// publishRules compiles published ports. They fail closed: the table is
// swapped in one transaction, so a host port is DNATed only together with its
// drop rule, and only sources in allowed are ever DNATed:
//   - prerouting: an allowed source to BindAddr:HostPort is DNATed to the VM;
//   - input: every other packet to BindAddr:HostPort is dropped (first rule);
//   - forward: DNATed connections to VMIP:VMPort from an allowed source are
//     accepted ahead of the networks' isolation rules.
//
// A bind address whose family differs from the VM's address, or from every
// allowed source, only gets the drop rule.
func publishRules(rules []domain.PublishRule, allowed []string) (compiledPublish, error) {
	var out compiledPublish
	if len(rules) == 0 {
		return out, nil
	}
	var srcs []netip.Prefix
	for _, a := range allowed {
		p, err := domain.ParseSource(a)
		if err != nil {
			return out, fmt.Errorf("invalid publish allowed source %q", a)
		}
		srcs = append(srcs, p)
	}
	sort.Slice(srcs, func(i, j int) bool { return srcs[i].String() < srcs[j].String() })
	sorted := append([]domain.PublishRule(nil), rules...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].HostPort != sorted[j].HostPort {
			return sorted[i].HostPort < sorted[j].HostPort
		}
		return sorted[i].BindAddr < sorted[j].BindAddr
	})
	fwdSeen := map[string]bool{}
	for _, r := range sorted {
		bind, err := netip.ParseAddr(r.BindAddr)
		if err != nil || bind.IsUnspecified() {
			return out, fmt.Errorf("publish %s/%s: invalid bind address %q", r.VMID, r.Endpoint, r.BindAddr)
		}
		bind = bind.Unmap()
		vmip, err := netip.ParseAddr(r.VMIP)
		if err != nil {
			return out, fmt.Errorf("publish %s/%s: invalid VM address %q", r.VMID, r.Endpoint, r.VMIP)
		}
		vmip = vmip.Unmap()
		if r.HostPort < 1 || r.HostPort > 65535 || r.VMPort < 1 || r.VMPort > 65535 {
			return out, fmt.Errorf("publish %s/%s: invalid port", r.VMID, r.Endpoint)
		}
		tag := PublishCommentPrefix + r.VMID + "/" + r.Endpoint + "@" + netip.AddrPortFrom(bind, uint16(r.HostPort)).String() //nolint:gosec // checked above
		bindCIDR := netip.PrefixFrom(bind, bind.BitLen()).String()
		vmCIDR := netip.PrefixFrom(vmip, vmip.BitLen()).String()
		out.input = append(out.input, CompiledRule{
			Chain: "input", Comment: tag + ":deny", DstCIDR: bindCIDR, Protocol: "tcp", Port: r.HostPort, Verdict: VerdictDrop,
		})
		if bind.Is4() != vmip.Is4() {
			continue
		}
		for _, s := range srcs {
			if s.Addr().Is4() != bind.Is4() {
				continue
			}
			out.prerouting = append(out.prerouting, CompiledRule{
				Chain: "prerouting", Comment: tag + ":allow:" + s.String(), SrcCIDR: s.String(), DstCIDR: bindCIDR,
				Protocol: "tcp", Port: r.HostPort, Verdict: VerdictDNAT, ToAddr: vmip.String(), ToPort: r.VMPort,
			})
			fk := s.String() + ">" + vmCIDR + ":" + strconv.Itoa(r.VMPort)
			if fwdSeen[fk] {
				continue
			}
			fwdSeen[fk] = true
			out.forward = append(out.forward, CompiledRule{
				Chain: "forward", Comment: PublishCommentPrefix + r.VMID + "/" + r.Endpoint + ":forward:" + s.String(),
				CtDNAT: true, SrcCIDR: s.String(), DstCIDR: vmCIDR, Protocol: "tcp", Port: r.VMPort, Verdict: VerdictAccept,
			})
		}
	}
	return out, nil
}
