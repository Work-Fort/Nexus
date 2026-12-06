package domain_test

import (
	"reflect"
	"strings"
	"testing"

	"nexus/internal/domain"
)

func gbps(g float64) *float64 { return &g }

func link(name, a, b string, rdma, ip *float64) domain.ClusterLink {
	return domain.ClusterLink{Name: name, Addresses: [2]string{a, b}, Rails: 1, RDMAGbps: rdma, IPGbps: ip}
}

// triangle: two nodes back to back with two links (rear and front), and a third linked to each.
func triangle() []domain.ClusterPair {
	return []domain.ClusterPair{
		{Machines: [2]string{"head", "b"}, Links: []domain.ClusterLink{
			link("rear", "10.0.1.1", "10.0.1.2", gbps(42), gbps(30)),
			link("front", "10.0.2.1", "10.0.2.2", gbps(31), nil),
		}},
		{Machines: [2]string{"c", "head"}, Links: []domain.ClusterLink{link("", "10.0.3.2", "10.0.3.1", nil, gbps(9.5))}},
		{Machines: [2]string{"b", "c"}, Links: []domain.ClusterLink{link("", "10.0.4.1", "10.0.4.2", gbps(40), nil)}},
	}
}

func up(names ...string) []domain.MemberCandidate {
	var out []domain.MemberCandidate
	for _, n := range names {
		out = append(out, domain.MemberCandidate{Name: n, Up: true})
	}
	return out
}

func TestBestLink(t *testing.T) {
	g := triangle()
	if l, ok := domain.BestLink(g, "head", "b"); !ok || l.Address != "10.0.1.2" || l.Link.Name != "rear" || l.Words() != "42 Gb/s rdma" || l.Describe() != "link rear, 42 Gb/s rdma" {
		t.Errorf("head to b: %v %+v", ok, l)
	}
	// the pair is written c, head: the member's end is the first address
	if l, ok := domain.BestLink(g, "head", "c"); !ok || l.Address != "10.0.3.2" || l.Words() != "9.5 Gb/s ip" {
		t.Errorf("head to c: %v %+v", ok, l)
	}
	if _, ok := domain.BestLink(g, "head", "d"); ok {
		t.Error("a link to a machine with none")
	}
	// a measured link ranks above an unmeasured one, whatever their order
	g[0].Links = []domain.ClusterLink{link("bare", "x1", "x2", nil, nil), link("slow", "y1", "y2", nil, gbps(1))}
	if l, _ := domain.BestLink(g, "head", "b"); l.Link.Name != "slow" || l.Address != "y2" {
		t.Errorf("measured first: %+v", l)
	}
}

func TestChooseClusterMembers(t *testing.T) {
	for _, c := range []struct {
		name    string
		cands   []domain.MemberCandidate
		pairs   []domain.ClusterPair
		n       int
		want    []string
		reason  string
		waiting string
	}{
		{name: "the triangle, all three", cands: up("b", "c"), pairs: triangle(), n: 3, want: []string{"b", "c"}, reason: "members b, c: bottleneck 9.5 Gb/s ip"},
		{name: "two machines: the faster pair", cands: up("c", "b"), pairs: triangle(), n: 2, want: []string{"b"}, reason: "member b: bottleneck 42 Gb/s rdma"},
		{name: "the head in cluster.members is not a candidate", cands: up("head", "c", "b"), pairs: triangle(), n: 2, want: []string{"b"}},
		{
			name: "unmeasured ranks below measured", cands: up("b", "c"), n: 2, want: []string{"c"},
			pairs: []domain.ClusterPair{
				{Machines: [2]string{"head", "b"}, Links: []domain.ClusterLink{link("", "1", "2", nil, nil)}},
				{Machines: [2]string{"head", "c"}, Links: []domain.ClusterLink{link("", "1", "3", nil, gbps(0.5))}},
			},
		},
		{
			name: "an unmeasured bottleneck says so", cands: up("b", "c"), n: 3, want: []string{"c", "b"},
			pairs: []domain.ClusterPair{
				{Machines: [2]string{"head", "b"}, Links: []domain.ClusterLink{link("", "1", "2", nil, nil)}},
				{Machines: [2]string{"head", "c"}, Links: []domain.ClusterLink{link("", "1", "3", nil, gbps(0.5))}},
			},
			reason: "members c, b: bottleneck unmeasured (b's links to head have no measured Gb/s)",
		},
		{
			name: "an unlinked member is left out", cands: up("b", "c", "d"), pairs: triangle(), n: 3, want: []string{"b", "c"},
		},
		{
			name: "an unlinked member cannot make up the number", cands: up("b", "d"), pairs: triangle(), n: 3,
			waiting: "no 3 machines with links to head answer now (1 of 2 members can be held): d has no link to head",
		},
		{
			name: "ties go to the members' order", cands: up("c", "b"), n: 2, want: []string{"c"},
			pairs: []domain.ClusterPair{
				{Machines: [2]string{"head", "b"}, Links: []domain.ClusterLink{link("", "1", "2", gbps(20), nil)}},
				{Machines: [2]string{"head", "c"}, Links: []domain.ClusterLink{link("", "1", "3", gbps(20), nil)}},
			},
		},
		{
			name: "the bottleneck first, then the sum", cands: up("b", "c", "d"), n: 3, want: []string{"d", "c"},
			pairs: []domain.ClusterPair{
				{Machines: [2]string{"head", "b"}, Links: []domain.ClusterLink{link("", "1", "2", gbps(10), nil)}},
				{Machines: [2]string{"head", "c"}, Links: []domain.ClusterLink{link("", "1", "3", gbps(20), nil)}},
				{Machines: [2]string{"head", "d"}, Links: []domain.ClusterLink{link("", "1", "4", gbps(50), nil)}},
			},
			reason: "members d, c: bottleneck 20 Gb/s rdma",
		},
		{
			name: "a member that does not answer is left out", n: 2, pairs: triangle(), want: []string{"c"},
			cands: []domain.MemberCandidate{{Name: "b", Why: "connection refused"}, {Name: "c", Up: true}},
		},
		{
			name: "and the job waits when too few answer", n: 3, pairs: triangle(),
			cands:   []domain.MemberCandidate{{Name: "b", Why: "connection refused"}, {Name: "c", Up: true}},
			waiting: "no 3 machines with links to head answer now (1 of 2 members can be held): b does not answer (connection refused)",
		},
		{
			name: "no links: every member counts, in order", cands: up("c", "b"), n: 2, want: []string{"c"},
			reason: "member c: the first that answer, in the order of cluster.members (no cluster.links)",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			pick, waiting := domain.ChooseClusterMembers("head", c.cands, c.pairs, c.n)
			if waiting != c.waiting || !reflect.DeepEqual(pick.Members, c.want) {
				t.Errorf("got %v %q, waiting %q", pick.Members, pick.Reason, waiting)
			}
			if c.reason != "" && pick.Reason != c.reason {
				t.Errorf("reason %q, want %q", pick.Reason, c.reason)
			}
			if c.waiting == "" && !strings.HasPrefix(pick.Reason, "member") {
				t.Errorf("reason %q", pick.Reason)
			}
		})
	}
}
