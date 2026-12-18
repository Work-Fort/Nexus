// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// Live RDMA link health (README, "Cluster links"): every node with RDMA enabled probes its own
// RDMA ports now and then (ibv_devinfo only: no debugfs, no module changes) and publishes what
// it saw through gossip. The configured link graph (cluster.links) stays as written; placement
// and gang wiring read it through OverlayLinkHealth, which marks a link down while either end's
// RDMA port is not active (an undocked machine, a pulled cable) and healthy again once both ends
// report it active, without anyone editing the configuration.

// Health words of a link (ClusterLink.Health).
const (
	LinkHealthHealthy  = "healthy"
	LinkHealthDegraded = "degraded"
	LinkHealthDown     = "down"
)

// Where a link's effective health came from (ClusterLink.HealthSource).
const (
	LinkHealthFromConfig = "config"
	LinkHealthFromLive   = "live"
)

// RDMALinkHealthKeyPrefix and RDMALinkHealthKeySuffix frame the gossip key under which a node
// publishes its RDMA port observation: "node.<name>.rdma_ports".
const (
	RDMALinkHealthKeyPrefix = "node."
	RDMALinkHealthKeySuffix = ".rdma_ports"
)

// RDMALinkHealthKey is the gossip key of node's RDMA port observation.
func RDMALinkHealthKey(node string) string {
	return RDMALinkHealthKeyPrefix + node + RDMALinkHealthKeySuffix
}

// NodeFromRDMALinkHealthKey returns the node a gossip key belongs to, if it is an RDMA port
// observation key.
func NodeFromRDMALinkHealthKey(key string) (string, bool) {
	if !strings.HasPrefix(key, RDMALinkHealthKeyPrefix) || !strings.HasSuffix(key, RDMALinkHealthKeySuffix) {
		return "", false
	}
	node := strings.TrimSuffix(strings.TrimPrefix(key, RDMALinkHealthKeyPrefix), RDMALinkHealthKeySuffix)
	return node, node != ""
}

// RDMAPortHealth is one probed RDMA port as a node publishes it: its stable identity, its port
// state (ibv_devinfo, "PORT_ACTIVE" when up), and an optional bandwidth measurement.
type RDMAPortHealth struct {
	IBDev        string   `json:"ibdev,omitempty"`
	PCIAddr      string   `json:"pci_addr,omitempty"`
	NodeGUID     string   `json:"node_guid,omitempty"`
	State        string   `json:"state"`
	MeasuredGbps *float64 `json:"measured_gbps,omitempty"`
}

// Active reports whether the port is up.
func (p RDMAPortHealth) Active() bool { return p.State == "PORT_ACTIVE" }

// NodeRDMAObservation is what one node last saw of its own RDMA ports. Error is set when the
// probe failed (no RDMA stack answering): every RDMA link of the node then counts as down.
type NodeRDMAObservation struct {
	Node       string           `json:"node"`
	ObservedAt time.Time        `json:"observed_at"`
	Ports      []RDMAPortHealth `json:"ports"`
	Error      string           `json:"error,omitempty"`
}

// RDMAObservationFromPorts turns a probe's ports into an observation of node at now.
func RDMAObservationFromPorts(node string, now time.Time, ports []rootdomain.RDMAPortInfo, probeErr error) NodeRDMAObservation {
	obs := NodeRDMAObservation{Node: node, ObservedAt: now.UTC(), Ports: make([]RDMAPortHealth, 0, len(ports))}
	if probeErr != nil {
		obs.Error = probeErr.Error()
		return obs
	}
	for _, p := range ports {
		obs.Ports = append(obs.Ports, RDMAPortHealth{IBDev: p.IBDev, PCIAddr: p.PCIAddr, NodeGUID: p.NodeGUID, State: p.State})
	}
	return obs
}

func normGUID(g string) string {
	s := strings.ToLower(strings.TrimSpace(g))
	s = strings.TrimPrefix(s, "0x")
	return strings.NewReplacer(":", "", "-", "", " ", "").Replace(s)
}

func normPCI(a string) string { return strings.ToLower(strings.TrimSpace(a)) }

// port finds the observed port with the given stable identity (node GUID first, then PCI address).
func (o NodeRDMAObservation) port(guid, pci string) (RDMAPortHealth, bool) {
	if g := normGUID(guid); g != "" {
		for _, p := range o.Ports {
			if normGUID(p.NodeGUID) == g {
				return p, true
			}
		}
	}
	if a := normPCI(pci); a != "" {
		for _, p := range o.Ports {
			if normPCI(p.PCIAddr) == a {
				return p, true
			}
		}
	}
	return RDMAPortHealth{}, false
}

// HasRDMAIdentity reports whether the link names an RDMA port on at least one end.
func (l ClusterLink) HasRDMAIdentity() bool {
	for i := range 2 {
		if strings.TrimSpace(l.RDMAPCIAddrs[i]) != "" || strings.TrimSpace(l.RDMANodeGUIDs[i]) != "" {
			return true
		}
	}
	return false
}

// IsRDMA reports whether the link carries RDMA: it names RDMA ports or has a measured RDMA rate.
func (l ClusterLink) IsRDMA() bool { return l.HasRDMAIdentity() || l.RDMAGbps != nil }

// endState is the live state of one end of a link: "" (no live information), or one of the
// LinkHealth words with a reason.
func endState(machine string, guid, pci string, obs map[string]NodeRDMAObservation, now time.Time, maxAge time.Duration) (state, why string) {
	if strings.TrimSpace(guid) == "" && strings.TrimSpace(pci) == "" {
		return "", ""
	}
	o, ok := obs[machine]
	if !ok {
		return "", ""
	}
	if maxAge > 0 && now.Sub(o.ObservedAt) > maxAge {
		return LinkHealthDown, fmt.Sprintf("%s has not reported its RDMA ports since %s", machine, o.ObservedAt.UTC().Format(time.RFC3339))
	}
	if o.Error != "" {
		return LinkHealthDown, machine + " RDMA probe failed: " + o.Error
	}
	p, found := o.port(guid, pci)
	if !found {
		id := guid
		if strings.TrimSpace(id) == "" {
			id = pci
		}
		return LinkHealthDown, machine + " has no RDMA port " + strings.TrimSpace(id)
	}
	if !p.Active() {
		st := p.State
		if st == "" {
			st = "unknown"
		}
		return LinkHealthDown, machine + " RDMA port " + portName(p, guid, pci) + " is " + st
	}
	if p.MeasuredGbps != nil && *p.MeasuredGbps < rootdomain.RDMADegradedThresholdGbps {
		return LinkHealthDegraded, fmt.Sprintf("%s RDMA port %s measured %s Gb/s", machine, portName(p, guid, pci), FmtGbps(*p.MeasuredGbps))
	}
	return LinkHealthHealthy, ""
}

// portName names an observed port in a health detail: its ibdev, else the GUID or PCI address
// the link names it by.
func portName(p RDMAPortHealth, guid, pci string) string {
	for _, n := range []string{p.IBDev, guid, pci} {
		if n = strings.TrimSpace(n); n != "" {
			return n
		}
	}
	return "?"
}

// OverlayLinkHealth returns a copy of pairs with each RDMA link's health set from live
// observations (by machine name): down while either end's port is missing, not active, or its
// node's observation is older than maxAge (0: never stale) or failed; degraded when an end
// measured under the degraded threshold; healthy when both observed ends are active. A link the
// configuration marks down stays down (operator override); a link configured degraded stays at
// least degraded. Links without RDMA port identities, or whose ends no node reported on, keep
// their configured health. The configured health is kept in ConfiguredHealth and the source of
// the effective one in HealthSource. pairs itself is never modified.
func OverlayLinkHealth(pairs []ClusterPair, obs map[string]NodeRDMAObservation, now time.Time, maxAge time.Duration) []ClusterPair {
	if pairs == nil {
		return nil
	}
	out := make([]ClusterPair, len(pairs))
	for i, p := range pairs {
		cp := p
		cp.Total = nil
		cp.Links = make([]ClusterLink, len(p.Links))
		for j, l := range p.Links {
			l.ConfiguredHealth = strings.TrimSpace(l.Health)
			l.HealthSource = LinkHealthFromConfig
			l.HealthDetail = ""
			live, why := "", ""
			for end := range 2 {
				st, w := endState(p.Machines[end], l.RDMANodeGUIDs[end], l.RDMAPCIAddrs[end], obs, now, maxAge)
				switch {
				case st == "":
				case st == LinkHealthDown:
					if live != LinkHealthDown {
						live, why = st, w
					}
				case st == LinkHealthDegraded:
					if live != LinkHealthDown {
						live, why = st, w
					}
				case live == "":
					live = st
				}
			}
			switch {
			case live == "":
			case l.IsDown():
				// configured down: an operator took the link out of service
			case live == LinkHealthHealthy && l.IsDegraded():
				// configured or measured degraded: live port state cannot vouch for throughput
			default:
				l.Health = live
				l.HealthSource = LinkHealthFromLive
				l.HealthDetail = why
			}
			cp.Links[j] = l
		}
		out[i] = cp
	}
	return out
}

// RDMAPairs keeps only the RDMA links of pairs (ClusterLink.IsRDMA), dropping pairs left with
// none: the graph RDMA-coupled work is placed on, where a LAN or TCP-only link never counts.
func RDMAPairs(pairs []ClusterPair) []ClusterPair {
	var out []ClusterPair
	for _, p := range pairs {
		cp := p
		cp.Links = nil
		for _, l := range p.Links {
			if l.IsRDMA() {
				cp.Links = append(cp.Links, l)
			}
		}
		if len(cp.Links) > 0 {
			out = append(out, cp)
		}
	}
	return out
}

// BestRDMALink is BestLink over RDMA links only: the address and ports of the best active
// RDMA link from from to to. ok is false when every RDMA link between them is down (or they
// have none).
func BestRDMALink(pairs []ClusterPair, from, to string) (LinkPick, bool) {
	return BestLink(RDMAPairs(pairs), from, to)
}

// ChooseRDMAClusterMembers is ChooseClusterMembers for RDMA-coupled work: only RDMA links
// count, so a member whose RDMA links to the head are all down (reachable over LAN or TCP
// only) is never chosen. With no RDMA links configured at all, no member qualifies.
func ChooseRDMAClusterMembers(head string, cands []MemberCandidate, pairs []ClusterPair, n int) (ClusterPick, string) {
	rp := RDMAPairs(pairs)
	if len(rp) == 0 && n > 1 {
		return ClusterPick{}, fmt.Sprintf("no %d machines with RDMA links to %s: cluster.links has no RDMA link", n, head)
	}
	return ChooseClusterMembers(head, cands, rp, n)
}

// ResolveGangLinks fills in each rank's transport fields that the spec leaves empty
// (link_address, rdma_pci_addr, rdma_node_guid) from the best healthy RDMA link in pairs:
// every rank but 0 uses a link to rank 0, and rank 0 a link to rank 1. Rank 0 is resolved
// first. The candidate links are narrowed by what the rank already names: a link_address picks
// the RDMA link on which the rank has that address, and an rdma_node_guid or rdma_pci_addr
// (without a link_address) the RDMA link whose local port it is. Among the rest, a link on
// which the peer rank's (explicit or already resolved) link_address sits is preferred, so both
// ends of the gang stay on the same link and subnet. Explicit fields are never overwritten.
// resolved lists, per rank, the link chosen for it.
func ResolveGangLinks(spec RDMAGangSpec, pairs []ClusterPair) (RDMAGangSpec, map[int]LinkPick, error) {
	out := spec
	out.Ranks = append([]RDMARankAssignment(nil), spec.Ranks...)
	idxOf := make(map[int]int, len(out.Ranks))
	for i, r := range out.Ranks {
		idxOf[r.Rank] = i
	}
	// rank 0 first, then the others in spec order
	order := make([]int, 0, len(out.Ranks))
	if i, ok := idxOf[0]; ok {
		order = append(order, i)
	}
	for i, r := range out.Ranks {
		if r.Rank != 0 {
			order = append(order, i)
		}
	}
	resolved := map[int]LinkPick{}
	for _, i := range order {
		r := &out.Ranks[i]
		addr := strings.TrimSpace(r.LinkAddress)
		guid := normGUID(r.RDMANodeGUID)
		pci := normPCI(r.RDMAPCIAddr)
		hasDev := guid != "" || pci != "" || strings.TrimSpace(r.IBDevOverride) != ""
		if addr != "" && hasDev {
			// explicit address and device: nothing to wire
			continue
		}
		peerRank := 0
		if r.Rank == 0 {
			peerRank = 1
		}
		pi, ok := idxOf[peerRank]
		if !ok || strings.TrimSpace(r.Machine) == "" {
			continue // Validate reports the malformed spec
		}
		peer := out.Ranks[pi].Machine
		peerAddr := strings.TrimSpace(out.Ranks[pi].LinkAddress)

		match := func(l ClusterLink, local int) bool {
			if addr != "" {
				return strings.TrimSpace(l.Addresses[local]) == addr
			}
			if guid != "" || pci != "" {
				return (guid != "" && normGUID(l.RDMANodeGUIDs[local]) == guid) ||
					(pci != "" && normPCI(l.RDMAPCIAddrs[local]) == pci)
			}
			return true
		}
		pick, found := rdmaLinkWhere(pairs, r.Machine, peer, func(l ClusterLink, local int) bool {
			return match(l, local) && peerAddr != "" && strings.TrimSpace(l.Addresses[1-local]) == peerAddr
		})
		if !found {
			pick, found = rdmaLinkWhere(pairs, r.Machine, peer, match)
		}
		if !found {
			return spec, nil, fmt.Errorf("rank %d (%s): no healthy RDMA link to %s in cluster.links matching the rank's transport fields; set link_address and rdma_pci_addr or rdma_node_guid explicitly: %w", r.Rank, r.Machine, peer, rootdomain.ErrValidation)
		}
		if addr == "" {
			r.LinkAddress = pick.LocalAddress
		}
		if !hasDev {
			r.RDMAPCIAddr = pick.LocalPCIAddr
			r.RDMANodeGUID = pick.LocalNodeGUID
		}
		resolved[r.Rank] = pick
	}
	return out, resolved, nil
}

// rdmaLinkWhere is the best active RDMA link from from to to among the links keep accepts
// (local is the index of from's end of the link).
func rdmaLinkWhere(pairs []ClusterPair, from, to string, keep func(l ClusterLink, local int) bool) (LinkPick, bool) {
	var narrowed []ClusterPair
	for _, p := range RDMAPairs(pairs) {
		localEnd := -1
		switch {
		case p.Machines[0] == from && p.Machines[1] == to:
			localEnd = 0
		case p.Machines[1] == from && p.Machines[0] == to:
			localEnd = 1
		default:
			continue
		}
		cp := p
		cp.Links = nil
		for _, l := range p.Links {
			if keep(l, localEnd) {
				cp.Links = append(cp.Links, l)
			}
		}
		narrowed = append(narrowed, cp)
	}
	return BestLink(narrowed, from, to)
}
