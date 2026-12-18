package domain

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

// The link graph of a cluster (README, "Cluster links"): the operator says, on the head, which
// machines are linked point to point, by which links ("rails" are lanes of one link, shown only),
// each end's address on the link, and what was measured on it, as configured. A pair of machines
// is as fast as the sum of its measured links (an RDMA connection stripes over every link to the
// same host: PairRateOf). A cluster job that asks for a number of machines gets the members whose
// pairs with the head are fastest (ChooseClusterMembers), and each worker is reached at its
// address on its best single link to the head (BestLink).

// ClusterPair is the links between two machines (cluster.links): the head's name or a member's.
type ClusterPair struct {
	Machines [2]string     `json:"machines"`
	Links    []ClusterLink `json:"links"`
	// Total: what the pair carries (PairRateOf), filled in for the views.
	Total *PairRate `json:"total,omitempty"`
}

// ClusterLink is one link of a pair: the address of each end on it (in the order of the pair's
// machines), optional stable fabric identifiers (subnet, MACs, RDMA PCI addresses, RDMA node
// GUIDs), health state, its rails, and what was measured on it (nil: not measured).
type ClusterLink struct {
	Name          string    `json:"name,omitempty"`
	Addresses     [2]string `json:"addresses"`
	Subnet        string    `json:"subnet,omitempty"`
	MACs          [2]string `json:"macs,omitempty"`
	RDMAPCIAddrs  [2]string `json:"rdma_pci_addrs,omitempty"`
	RDMANodeGUIDs [2]string `json:"rdma_node_guids,omitempty"`
	Health        string    `json:"health,omitempty"`
	Rails         int       `json:"rails"`
	RDMAGbps      *float64  `json:"rdma_gbps,omitempty"`
	IPGbps        *float64  `json:"ip_gbps,omitempty"`
	MeasuredAt    string    `json:"measured_at,omitempty"`
	// ConfiguredHealth, HealthSource and HealthDetail are filled in by OverlayLinkHealth: the
	// health as configured, where the effective Health came from ("config" or "live"), and why
	// a live state differs.
	ConfiguredHealth string `json:"configured_health,omitempty"`
	HealthSource     string `json:"health_source,omitempty"`
	HealthDetail     string `json:"health_detail,omitempty"`
}

// IsDown reports whether the link is marked down and unusable for traffic.
func (l ClusterLink) IsDown() bool {
	return strings.EqualFold(strings.TrimSpace(l.Health), "down")
}

// IsDegraded reports whether the link is explicitly marked degraded or measured under 10 Gb/s RDMA.
func (l ClusterLink) IsDegraded() bool {
	if strings.EqualFold(strings.TrimSpace(l.Health), "degraded") {
		return true
	}
	return l.RDMAGbps != nil && *l.RDMAGbps < 10.0
}

// Rate is the figure a link is ranked by: its RDMA bandwidth when measured, else its IP
// bandwidth; ok is false when neither was measured.
func (l ClusterLink) Rate() (gbps float64, kind string, ok bool) {
	switch {
	case l.RDMAGbps != nil:
		return *l.RDMAGbps, "rdma", true
	case l.IPGbps != nil:
		return *l.IPGbps, "ip", true
	}
	return 0, "", false
}

// LinkPick is the best link from one machine to another: the link, both endpoints' addresses and
// stable RDMA identities, and its rate (Measured false: a link with no number, ranked below any
// measured one).
type LinkPick struct {
	Link          ClusterLink `json:"link"`
	Address       string      `json:"address"`
	LocalAddress  string      `json:"local_address,omitempty"`
	LocalPCIAddr  string      `json:"local_pci_addr,omitempty"`
	LocalNodeGUID string      `json:"local_node_guid,omitempty"`
	PeerPCIAddr   string      `json:"peer_pci_addr,omitempty"`
	PeerNodeGUID  string      `json:"peer_node_guid,omitempty"`
	Gbps          float64     `json:"gbps,omitempty"`
	Kind          string      `json:"kind,omitempty"`
	Measured      bool        `json:"measured"`
	Degraded      bool        `json:"degraded,omitempty"`
}

// better reports whether p ranks above q: non-degraded above degraded, measured above unmeasured,
// then the higher rate.
func (p LinkPick) better(q LinkPick) bool {
	if p.Degraded != q.Degraded {
		return !p.Degraded
	}
	if p.Measured != q.Measured {
		return p.Measured
	}
	return p.Gbps > q.Gbps
}

// Words says what the pick is: "37.3 Gb/s rdma" or "unmeasured".
func (p LinkPick) Words() string {
	if !p.Measured {
		return "unmeasured"
	}
	return FmtGbps(p.Gbps) + " Gb/s " + p.Kind
}

// Describe names the link and its rate for a worker's record: "link front, 37.3 Gb/s rdma".
func (p LinkPick) Describe() string {
	s := "link"
	if p.Link.Name != "" {
		s += " " + p.Link.Name
	}
	return s + ", " + p.Words()
}

// FmtGbps writes a bandwidth to a tenth, without trailing zeros: 37.3, 40, 79.4 (a sum).
func FmtGbps(g float64) string { return strconv.FormatFloat(math.Round(g*10)/10, 'f', -1, 64) }

// PairRate is what a pair of machines can carry: the sum of its measured links (each its
// rdma_gbps, else its ip_gbps), the kinds summed ("rdma", "ip" or "rdma+ip"), and how many links
// it has and how many of them were measured. A pair with no measured link ranks below any pair
// with one; a pair with some links unmeasured counts the measured ones only (partly measured).
type PairRate struct {
	Gbps         float64 `json:"gbps"`
	Kind         string  `json:"kind,omitempty"`
	Links        int     `json:"links"`
	HealthyLinks int     `json:"healthy_links,omitempty"`
	Measured     int     `json:"measured"`
	Degraded     bool    `json:"degraded,omitempty"`
}

// PairRateOf is the rate of a pair's active (non-down) links.
func PairRateOf(p ClusterPair) PairRate {
	r := PairRate{Links: len(p.Links)}
	rdma, ip := false, false
	active := 0
	for _, l := range p.Links {
		if l.IsDown() {
			continue
		}
		active++
		if !l.IsDegraded() {
			r.HealthyLinks++
		}
		g, kind, ok := l.Rate()
		if !ok {
			continue
		}
		r.Gbps += g
		r.Measured++
		rdma, ip = rdma || kind == "rdma", ip || kind == "ip"
	}
	if active > 0 && r.HealthyLinks == 0 {
		r.Degraded = true
	}
	switch {
	case rdma && ip:
		r.Kind = "rdma+ip"
	case rdma:
		r.Kind = "rdma"
	case ip:
		r.Kind = "ip"
	}
	return r
}

// better reports whether r ranks above q: non-degraded above degraded, measured above
// unmeasured, then the higher sum.
func (r PairRate) better(q PairRate) bool {
	if r.Degraded != q.Degraded {
		return !r.Degraded
	}
	if (r.Measured > 0) != (q.Measured > 0) {
		return r.Measured > 0
	}
	return r.Gbps > q.Gbps
}

// Words says the pair's rate: "80 Gb/s rdma (2 links)", "43 Gb/s rdma (2 links, partly
// measured)", "unmeasured (2 links)", "42 Gb/s rdma".
func (r PairRate) Words() string {
	s := "unmeasured"
	if r.Measured > 0 {
		s = FmtGbps(r.Gbps) + " Gb/s " + r.Kind
	}
	var notes []string
	if r.Links > 1 {
		notes = append(notes, fmt.Sprintf("%d links", r.Links))
	}
	if r.Measured > 0 && r.Measured < r.Links {
		notes = append(notes, "partly measured")
	}
	if len(notes) > 0 {
		s += " (" + strings.Join(notes, ", ") + ")"
	}
	return s
}

// PairOf is the pair of a and b in pairs (in either order).
func PairOf(pairs []ClusterPair, a, b string) (ClusterPair, bool) {
	for _, p := range pairs {
		if p.Machines == [2]string{a, b} || p.Machines == [2]string{b, a} {
			return p, true
		}
	}
	return ClusterPair{}, false
}

// BestLink is the best active (non-down) link between from and to in pairs, with both ends'
// addresses and stable RDMA PCI/GUID identifiers; the first of equal links in the
// configuration wins. ok is false when the two have no active link.
func BestLink(pairs []ClusterPair, from, to string) (LinkPick, bool) {
	var best LinkPick
	found := false
	for _, p := range pairs {
		end := -1
		localEnd := -1
		switch {
		case p.Machines[0] == from && p.Machines[1] == to:
			localEnd, end = 0, 1
		case p.Machines[1] == from && p.Machines[0] == to:
			localEnd, end = 1, 0
		}
		if end < 0 {
			continue
		}
		for _, l := range p.Links {
			if l.IsDown() {
				continue
			}
			g, kind, ok := l.Rate()
			pick := LinkPick{
				Link:          l,
				Address:       l.Addresses[end],
				LocalAddress:  l.Addresses[localEnd],
				LocalPCIAddr:  l.RDMAPCIAddrs[localEnd],
				LocalNodeGUID: l.RDMANodeGUIDs[localEnd],
				PeerPCIAddr:   l.RDMAPCIAddrs[end],
				PeerNodeGUID:  l.RDMANodeGUIDs[end],
				Gbps:          g,
				Kind:          kind,
				Measured:      ok,
				Degraded:      l.IsDegraded(),
			}
			if !found || pick.better(best) {
				best, found = pick, true
			}
		}
	}
	return best, found
}

// MemberCandidate is a member as the head last read it, for a cluster job's choice: Up when its
// daemon answers; Why says why it does not.
type MemberCandidate struct {
	Name string
	Up   bool
	Why  string
}

// ClusterPick is the members a cluster job holds, and why those.
type ClusterPick struct {
	Members []string
	Reason  string
}

// ChooseClusterMembers picks the n-1 members of a cluster job that asks for n machines (the
// head runs the main engine and is one of them). A member is a candidate when it answers and has
// a link to the head (with no links configured, every member counts as linked, unmeasured). The
// set maximizes the bottleneck, the lowest rate among the chosen members' pairs with the
// head (an engine whose workers each talk to the head, such as llama.cpp RPC, is as fast as its
// slowest pair; a pair's rate is the sum of its measured links, PairRateOf); then the sum of the
// rates; then the members' order. Taking the best n-1 pairs does all three at once. waiting
// says why no set exists now ("" when one does).
func ChooseClusterMembers(head string, cands []MemberCandidate, pairs []ClusterPair, n int) (pick ClusterPick, waiting string) {
	k := n - 1
	type linked struct {
		name  string
		rate  PairRate
		order int
	}
	var ok []linked
	var why []string
	for idx, c := range cands {
		if c.Name == head {
			continue
		}
		if !c.Up {
			w := c.Name + " does not answer"
			if c.Why != "" {
				w += " (" + c.Why + ")"
			}
			why = append(why, w)
			continue
		}
		if len(pairs) == 0 {
			ok = append(ok, linked{name: c.Name, order: idx})
			continue
		}
		p, found := PairOf(pairs, head, c.Name)
		if !found || len(p.Links) == 0 {
			why = append(why, c.Name+" has no link to "+head)
			continue
		}
		rate := PairRateOf(p)
		hasActive := false
		for _, l := range p.Links {
			if !l.IsDown() {
				hasActive = true
				break
			}
		}
		if !hasActive {
			why = append(why, c.Name+" links to "+head+" are down")
			continue
		}
		ok = append(ok, linked{c.Name, rate, idx})
	}
	if len(ok) < k {
		return ClusterPick{}, fmt.Sprintf("no %d machines with links to %s answer now (%d of %d members can be held): %s", n, head, len(ok), k, strings.Join(why, "; "))
	}
	sort.SliceStable(ok, func(a, b int) bool { return ok[a].rate.better(ok[b].rate) })
	chosen := ok[:max(k, 0)]
	if k > 1 && len(ok) > k && len(pairs) > 0 {
		bestStart := 0
		nonDegraded := func(win []linked) int {
			cnt := 0
			for _, x := range win {
				if !x.rate.Degraded {
					cnt++
				}
			}
			return cnt
		}
		spread := func(win []linked) float64 {
			return win[0].rate.Gbps - win[len(win)-1].rate.Gbps
		}
		sumGbps := func(win []linked) float64 {
			var s float64
			for _, x := range win {
				s += x.rate.Gbps
			}
			return s
		}
		bestWin := ok[0:k]
		for start := 1; start+k <= len(ok); start++ {
			cand := ok[start : start+k]
			ndBest, ndCand := nonDegraded(bestWin), nonDegraded(cand)
			if ndCand != ndBest {
				if ndCand > ndBest {
					bestStart, bestWin = start, cand
				}
				continue
			}
			botBest, botCand := bestWin[k-1].rate, cand[k-1].rate
			if botCand.better(botBest) {
				bestStart, bestWin = start, cand
				continue
			}
			if botBest.better(botCand) {
				continue
			}
			// Uniformity tie-breaker: equal bottleneck prefers the tightest spread (uniform links).
			spBest, spCand := spread(bestWin), spread(cand)
			if spCand < spBest-1e-9 {
				bestStart, bestWin = start, cand
				continue
			}
			if math.Abs(spCand-spBest) <= 1e-9 && sumGbps(cand) > sumGbps(bestWin) {
				bestStart, bestWin = start, cand
			}
		}
		chosen = ok[bestStart : bestStart+k]
	}
	ok = chosen
	for _, l := range ok {
		pick.Members = append(pick.Members, l.name)
	}
	who := "members " + strings.Join(pick.Members, ", ")
	if len(pick.Members) == 1 {
		who = "member " + pick.Members[0]
	}
	switch {
	case k <= 0:
		pick.Reason = "the head alone"
	case len(pairs) == 0:
		pick.Reason = who + ": the first that answer, in the order of cluster.members (no cluster.links)"
	default:
		low := ok[len(ok)-1]
		pick.Reason = who + ": bottleneck " + low.rate.Words()
		if low.rate.Measured == 0 {
			pick.Reason += "; " + low.name + "'s links to " + head + " have no measured Gb/s"
		}
	}
	return pick, ""
}
