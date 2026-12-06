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
// machines), its rails, and what was measured on it (nil: not measured).
type ClusterLink struct {
	Name       string    `json:"name,omitempty"`
	Addresses  [2]string `json:"addresses"`
	Rails      int       `json:"rails"`
	RDMAGbps   *float64  `json:"rdma_gbps,omitempty"`
	IPGbps     *float64  `json:"ip_gbps,omitempty"`
	MeasuredAt string    `json:"measured_at,omitempty"`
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

// LinkPick is the best link from one machine to another: the link, the other machine's address
// on it, and its rate (Measured false: a link with no number, ranked below any measured one).
type LinkPick struct {
	Link     ClusterLink `json:"link"`
	Address  string      `json:"address"`
	Gbps     float64     `json:"gbps,omitempty"`
	Kind     string      `json:"kind,omitempty"`
	Measured bool        `json:"measured"`
}

// better reports whether p ranks above q: measured above unmeasured, then the higher rate.
func (p LinkPick) better(q LinkPick) bool {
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
	Gbps     float64 `json:"gbps"`
	Kind     string  `json:"kind,omitempty"`
	Links    int     `json:"links"`
	Measured int     `json:"measured"`
}

// PairRateOf is the rate of a pair's links.
func PairRateOf(p ClusterPair) PairRate {
	r := PairRate{Links: len(p.Links)}
	rdma, ip := false, false
	for _, l := range p.Links {
		g, kind, ok := l.Rate()
		if !ok {
			continue
		}
		r.Gbps += g
		r.Measured++
		rdma, ip = rdma || kind == "rdma", ip || kind == "ip"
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

// better reports whether r ranks above q: measured above unmeasured, then the higher sum.
func (r PairRate) better(q PairRate) bool {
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

// BestLink is the best link between from and to in pairs, with to's address on it; the first
// of equal links in the configuration wins. ok is false when the two have no link.
func BestLink(pairs []ClusterPair, from, to string) (LinkPick, bool) {
	var best LinkPick
	found := false
	for _, p := range pairs {
		end := -1
		switch {
		case p.Machines[0] == from && p.Machines[1] == to:
			end = 1
		case p.Machines[1] == from && p.Machines[0] == to:
			end = 0
		}
		if end < 0 {
			continue
		}
		for _, l := range p.Links {
			g, kind, ok := l.Rate()
			pick := LinkPick{Link: l, Address: l.Addresses[end], Gbps: g, Kind: kind, Measured: ok}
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
		name string
		rate PairRate
	}
	var ok []linked
	var why []string
	for _, c := range cands {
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
			ok = append(ok, linked{name: c.Name})
			continue
		}
		p, found := PairOf(pairs, head, c.Name)
		if !found || len(p.Links) == 0 {
			why = append(why, c.Name+" has no link to "+head)
			continue
		}
		ok = append(ok, linked{c.Name, PairRateOf(p)})
	}
	if len(ok) < k {
		return ClusterPick{}, fmt.Sprintf("no %d machines with links to %s answer now (%d of %d members can be held): %s", n, head, len(ok), k, strings.Join(why, "; "))
	}
	sort.SliceStable(ok, func(a, b int) bool { return ok[a].rate.better(ok[b].rate) })
	ok = ok[:max(k, 0)]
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
