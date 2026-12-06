package domain

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// The link graph of a cluster (README, "Cluster links"): the operator says, on the head, which
// machines are linked point to point, by which links ("rails" are lanes of one link), each end's
// address on the link, and what was measured on it. A cluster job that asks for a number of
// machines gets the members best linked to the head (ChooseClusterMembers), and each worker is
// reached at its address on its best link to the head (BestLink).

// ClusterPair is the links between two machines (cluster.links): the head's name or a member's.
type ClusterPair struct {
	Machines [2]string     `json:"machines"`
	Links    []ClusterLink `json:"links"`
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

// FmtGbps writes a bandwidth without trailing zeros: 37.3, 40.
func FmtGbps(g float64) string { return strconv.FormatFloat(g, 'f', -1, 64) }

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
// set maximizes the bottleneck, the lowest rate among the chosen members' best links to the
// head (an engine whose workers each talk to the head, such as llama.cpp RPC, is as fast as its
// slowest link); then the sum of the rates; then the members' order. Taking the best n-1 links
// does all three at once. waiting says why no set exists now ("" when one does).
func ChooseClusterMembers(head string, cands []MemberCandidate, pairs []ClusterPair, n int) (pick ClusterPick, waiting string) {
	k := n - 1
	type linked struct {
		name string
		link LinkPick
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
		l, found := BestLink(pairs, head, c.Name)
		if !found {
			why = append(why, c.Name+" has no link to "+head)
			continue
		}
		ok = append(ok, linked{c.Name, l})
	}
	if len(ok) < k {
		return ClusterPick{}, fmt.Sprintf("no %d machines with links to %s answer now (%d of %d members can be held): %s", n, head, len(ok), k, strings.Join(why, "; "))
	}
	sort.SliceStable(ok, func(a, b int) bool { return ok[a].link.better(ok[b].link) })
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
		pick.Reason = who + ": bottleneck " + low.link.Words()
		if !low.link.Measured {
			pick.Reason += " (" + low.name + "'s links to " + head + " have no measured Gb/s)"
		}
	}
	return pick, ""
}
