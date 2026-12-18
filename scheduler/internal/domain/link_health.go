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
		return LinkHealthDown, machine + " RDMA port " + p.IBDev + " is " + st
	}
	if p.MeasuredGbps != nil && *p.MeasuredGbps < rootdomain.RDMADegradedThresholdGbps {
		return LinkHealthDegraded, fmt.Sprintf("%s RDMA port %s measured %s Gb/s", machine, p.IBDev, FmtGbps(*p.MeasuredGbps))
	}
	return LinkHealthHealthy, ""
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
// every rank but 0 uses its best link to rank 0, and rank 0 its best link to rank 1. A rank
// that already names a link_address uses the RDMA link on which it has that address. Explicit
// fields are never overwritten. resolved lists, per rank, the link chosen for it.
func ResolveGangLinks(spec RDMAGangSpec, pairs []ClusterPair) (RDMAGangSpec, map[int]LinkPick, error) {
	out := spec
	out.Ranks = append([]RDMARankAssignment(nil), spec.Ranks...)
	machineOf := make(map[int]string, len(out.Ranks))
	for _, r := range out.Ranks {
		machineOf[r.Rank] = r.Machine
	}
	resolved := map[int]LinkPick{}
	for i := range out.Ranks {
		r := &out.Ranks[i]
		if strings.TrimSpace(r.LinkAddress) != "" && (strings.TrimSpace(r.RDMAPCIAddr) != "" || strings.TrimSpace(r.RDMANodeGUID) != "" || strings.TrimSpace(r.IBDevOverride) != "") {
			// explicit address and device: nothing to wire
			continue
		}
		peerRank := 0
		if r.Rank == 0 {
			peerRank = 1
		}
		peer, ok := machineOf[peerRank]
		if !ok || strings.TrimSpace(r.Machine) == "" {
			continue // Validate reports the malformed spec
		}
		var pick LinkPick
		found := false
		if addr := strings.TrimSpace(r.LinkAddress); addr != "" {
			pick, found = rdmaLinkWithLocalAddress(pairs, r.Machine, peer, addr)
		} else {
			pick, found = BestRDMALink(pairs, r.Machine, peer)
		}
		if !found {
			return spec, nil, fmt.Errorf("rank %d (%s): no healthy RDMA link to %s in cluster.links; set link_address and rdma_pci_addr or rdma_node_guid explicitly: %w", r.Rank, r.Machine, peer, rootdomain.ErrValidation)
		}
		if strings.TrimSpace(r.LinkAddress) == "" {
			r.LinkAddress = pick.LocalAddress
		}
		if strings.TrimSpace(r.RDMAPCIAddr) == "" && strings.TrimSpace(r.RDMANodeGUID) == "" && strings.TrimSpace(r.IBDevOverride) == "" {
			r.RDMAPCIAddr = pick.LocalPCIAddr
			r.RDMANodeGUID = pick.LocalNodeGUID
		}
		resolved[r.Rank] = pick
	}
	return out, resolved, nil
}

// rdmaLinkWithLocalAddress is the best active RDMA link from from to to on which from has addr.
func rdmaLinkWithLocalAddress(pairs []ClusterPair, from, to, addr string) (LinkPick, bool) {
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
			if strings.TrimSpace(l.Addresses[localEnd]) == addr {
				cp.Links = append(cp.Links, l)
			}
		}
		narrowed = append(narrowed, cp)
	}
	return BestLink(narrowed, from, to)
}
