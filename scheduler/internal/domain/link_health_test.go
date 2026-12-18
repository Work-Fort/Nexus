// SPDX-License-Identifier: Apache-2.0
package domain_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

var lhNow = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// lhPairs: head-a and head-b each have one RDMA link to the head plus a LAN link; the
// laptop has one RDMA link to the head.
func lhPairs() []domain.ClusterPair {
	return []domain.ClusterPair{
		{Machines: [2]string{"head", "member-a"}, Links: []domain.ClusterLink{
			{Name: "rdma-a", Addresses: [2]string{"10.1.0.1", "10.1.0.2"}, RDMANodeGUIDs: [2]string{"aa:01", "bb:01"}, RDMAPCIAddrs: [2]string{"0000:c6:00.5", "0000:c7:00.5"}, RDMAGbps: gbps(30)},
			{Name: "lan-a", Addresses: [2]string{"192.168.0.1", "192.168.0.2"}, IPGbps: gbps(2.5)},
		}},
		{Machines: [2]string{"head", "laptop"}, Links: []domain.ClusterLink{
			{Name: "rdma-l", Addresses: [2]string{"10.2.0.1", "10.2.0.2"}, RDMANodeGUIDs: [2]string{"aa:02", "cc:01"}, RDMAGbps: gbps(40)},
		}},
	}
}

func obsActive(node string, at time.Time, guids ...string) domain.NodeRDMAObservation {
	o := domain.NodeRDMAObservation{Node: node, ObservedAt: at}
	for i, g := range guids {
		o.Ports = append(o.Ports, domain.RDMAPortHealth{IBDev: "usb4_rdma" + string(rune('0'+i)), NodeGUID: g, State: "PORT_ACTIVE"})
	}
	return o
}

func allActive(at time.Time) map[string]domain.NodeRDMAObservation {
	return map[string]domain.NodeRDMAObservation{
		"head":     obsActive("head", at, "aa:01", "aa:02"),
		"member-a": obsActive("member-a", at, "bb:01"),
		"laptop":   obsActive("laptop", at, "cc:01"),
	}
}

func linkNamed(t *testing.T, pairs []domain.ClusterPair, name string) domain.ClusterLink {
	t.Helper()
	for _, p := range pairs {
		for _, l := range p.Links {
			if l.Name == name {
				return l
			}
		}
	}
	t.Fatalf("no link %q", name)
	return domain.ClusterLink{}
}

func TestOverlayLinkHealth_HealthyWhenBothEndsActive(t *testing.T) {
	cfg := lhPairs()
	out := domain.OverlayLinkHealth(cfg, allActive(lhNow), lhNow, time.Minute)
	l := linkNamed(t, out, "rdma-l")
	if l.Health != domain.LinkHealthHealthy || l.HealthSource != domain.LinkHealthFromLive {
		t.Fatalf("rdma-l = %q from %q, want healthy from live", l.Health, l.HealthSource)
	}
	lan := linkNamed(t, out, "lan-a")
	if lan.Health != "" || lan.HealthSource != domain.LinkHealthFromConfig {
		t.Fatalf("lan-a = %q from %q, want configured (empty)", lan.Health, lan.HealthSource)
	}
	if cfg[1].Links[0].Health != "" || cfg[1].Links[0].HealthSource != "" {
		t.Fatal("OverlayLinkHealth modified its input")
	}
}

func TestOverlayLinkHealth_UndockDropsLinkAndRedockRecovers(t *testing.T) {
	cfg := lhPairs()
	obs := allActive(lhNow)

	// undock: the laptop's port goes down
	obs["laptop"] = domain.NodeRDMAObservation{Node: "laptop", ObservedAt: lhNow, Ports: []domain.RDMAPortHealth{{IBDev: "usb4_rdma0", NodeGUID: "cc:01", State: "PORT_DOWN"}}}
	out := domain.OverlayLinkHealth(cfg, obs, lhNow, time.Minute)
	l := linkNamed(t, out, "rdma-l")
	if !l.IsDown() || l.HealthSource != domain.LinkHealthFromLive || !strings.Contains(l.HealthDetail, "PORT_DOWN") {
		t.Fatalf("after undock rdma-l = %+v, want live down", l)
	}
	if _, ok := domain.BestLink(out, "head", "laptop"); ok {
		t.Fatal("BestLink found a link to an undocked laptop")
	}

	// the laptop stops reporting at all: a stale observation also counts as down
	obs["laptop"] = obsActive("laptop", lhNow.Add(-10*time.Minute), "cc:01")
	if l := linkNamed(t, domain.OverlayLinkHealth(cfg, obs, lhNow, time.Minute), "rdma-l"); !l.IsDown() {
		t.Fatalf("stale observation: rdma-l = %q, want down", l.Health)
	}

	// the head's port to the laptop is gone from its probe (port vanished)
	obs = allActive(lhNow)
	obs["head"] = obsActive("head", lhNow, "aa:01")
	if l := linkNamed(t, domain.OverlayLinkHealth(cfg, obs, lhNow, time.Minute), "rdma-l"); !l.IsDown() {
		t.Fatalf("missing head port: rdma-l = %q, want down", l.Health)
	}

	// redock: both ends active again, with no config change
	out = domain.OverlayLinkHealth(cfg, allActive(lhNow), lhNow, time.Minute)
	if l := linkNamed(t, out, "rdma-l"); l.Health != domain.LinkHealthHealthy {
		t.Fatalf("after redock rdma-l = %q, want healthy", l.Health)
	}
	if pick, ok := domain.BestLink(out, "head", "laptop"); !ok || pick.Address != "10.2.0.2" {
		t.Fatalf("after redock BestLink = %+v, %v", pick, ok)
	}
}

func TestOverlayLinkHealth_ProbeErrorDropsEveryRDMALinkOfNode(t *testing.T) {
	obs := allActive(lhNow)
	obs["member-a"] = domain.RDMAObservationFromPorts("member-a", lhNow, nil, errors.New("ibv_devinfo: no devices"))
	out := domain.OverlayLinkHealth(lhPairs(), obs, lhNow, time.Minute)
	if l := linkNamed(t, out, "rdma-a"); !l.IsDown() {
		t.Fatalf("rdma-a = %q, want down", l.Health)
	}
	// the LAN link stays usable for ordinary work
	if pick, ok := domain.BestLink(out, "head", "member-a"); !ok || pick.Link.Name != "lan-a" {
		t.Fatalf("BestLink = %+v, %v, want lan-a", pick, ok)
	}
	// but never for RDMA-coupled work
	if _, ok := domain.BestRDMALink(out, "head", "member-a"); ok {
		t.Fatal("BestRDMALink used a LAN link")
	}
}

func TestOverlayLinkHealth_DegradedDemotion(t *testing.T) {
	obs := allActive(lhNow)
	slow := 4.2
	obs["laptop"].Ports[0].MeasuredGbps = &slow
	out := domain.OverlayLinkHealth(lhPairs(), obs, lhNow, time.Minute)
	l := linkNamed(t, out, "rdma-l")
	if l.Health != domain.LinkHealthDegraded || !l.IsDegraded() {
		t.Fatalf("rdma-l = %q, want degraded", l.Health)
	}
	// the degraded laptop ranks below member-a despite its higher configured rate
	cands := []domain.MemberCandidate{{Name: "laptop", Up: true}, {Name: "member-a", Up: true}}
	pick, waiting := domain.ChooseRDMAClusterMembers("head", cands, out, 2)
	if waiting != "" || len(pick.Members) != 1 || pick.Members[0] != "member-a" {
		t.Fatalf("pick = %+v (waiting %q), want member-a", pick, waiting)
	}
}

func TestOverlayLinkHealth_ConfiguredStatesWin(t *testing.T) {
	cfg := lhPairs()
	cfg[1].Links[0].Health = "down"
	cfg[0].Links[0].Health = "degraded"
	out := domain.OverlayLinkHealth(cfg, allActive(lhNow), lhNow, time.Minute)
	if l := linkNamed(t, out, "rdma-l"); !l.IsDown() || l.ConfiguredHealth != "down" || l.HealthSource != domain.LinkHealthFromConfig {
		t.Fatalf("configured down: %+v", l)
	}
	if l := linkNamed(t, out, "rdma-a"); l.Health != "degraded" {
		t.Fatalf("configured degraded: %+v", l)
	}
}

func TestOverlayLinkHealth_NoObservationKeepsConfig(t *testing.T) {
	out := domain.OverlayLinkHealth(lhPairs(), nil, lhNow, time.Minute)
	if l := linkNamed(t, out, "rdma-l"); l.Health != "" || l.HealthSource != domain.LinkHealthFromConfig {
		t.Fatalf("no observations: %+v", l)
	}
}

func TestChooseRDMAClusterMembers_SkipsLANOnlyMembers(t *testing.T) {
	obs := allActive(lhNow)
	obs["laptop"] = domain.NodeRDMAObservation{Node: "laptop", ObservedAt: lhNow}
	out := domain.OverlayLinkHealth(lhPairs(), obs, lhNow, time.Minute)
	cands := []domain.MemberCandidate{{Name: "laptop", Up: true}, {Name: "member-a", Up: true}}

	pick, waiting := domain.ChooseRDMAClusterMembers("head", cands, out, 2)
	if waiting != "" || len(pick.Members) != 1 || pick.Members[0] != "member-a" {
		t.Fatalf("pick = %+v (waiting %q)", pick, waiting)
	}
	if _, waiting := domain.ChooseRDMAClusterMembers("head", cands, out, 3); !strings.Contains(waiting, "laptop links to head are down") {
		t.Fatalf("waiting = %q", waiting)
	}
	// no RDMA links configured at all: nobody qualifies
	lan := []domain.ClusterPair{{Machines: [2]string{"head", "member-a"}, Links: []domain.ClusterLink{{Addresses: [2]string{"a", "b"}, IPGbps: gbps(2.5)}}}}
	if _, waiting := domain.ChooseRDMAClusterMembers("head", cands, lan, 2); waiting == "" {
		t.Fatal("LAN-only graph chose a member for RDMA work")
	}
}

func gangSpec(ranks ...domain.RDMARankAssignment) domain.RDMAGangSpec {
	return domain.RDMAGangSpec{ID: "g", Image: "img", WorldSize: len(ranks), ModelPath: "m.gguf", Ranks: ranks}
}

func TestResolveGangLinks_AutoWiresFromBestHealthyLink(t *testing.T) {
	pairs := lhPairs()
	// a second, faster RDMA link between head and member-a that is down
	pairs[0].Links = append(pairs[0].Links, domain.ClusterLink{Name: "rdma-a2", Addresses: [2]string{"10.3.0.1", "10.3.0.2"}, RDMANodeGUIDs: [2]string{"aa:03", "bb:03"}, RDMAGbps: gbps(60)})
	obs := allActive(lhNow)
	out := domain.OverlayLinkHealth(pairs, obs, lhNow, time.Minute) // aa:03/bb:03 are not active: down

	spec := gangSpec(
		domain.RDMARankAssignment{Rank: 0, Machine: "head", MemoryClaimGiB: 8},
		domain.RDMARankAssignment{Rank: 1, Machine: "member-a", MemoryClaimGiB: 8},
	)
	got, picks, err := domain.ResolveGangLinks(spec, out)
	if err != nil {
		t.Fatal(err)
	}
	r0, _ := got.RankAssignment(0)
	r1, _ := got.RankAssignment(1)
	if r0.LinkAddress != "10.1.0.1" || r0.RDMANodeGUID != "aa:01" || r0.RDMAPCIAddr != "0000:c6:00.5" {
		t.Fatalf("rank 0 = %+v", r0)
	}
	if r1.LinkAddress != "10.1.0.2" || r1.RDMANodeGUID != "bb:01" || r1.RDMAPCIAddr != "0000:c7:00.5" {
		t.Fatalf("rank 1 = %+v", r1)
	}
	if picks[0].Link.Name != "rdma-a" || picks[1].Link.Name != "rdma-a" {
		t.Fatalf("picks = %+v", picks)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("resolved spec invalid: %v", err)
	}
	if spec.Ranks[0].LinkAddress != "" {
		t.Fatal("ResolveGangLinks modified its input")
	}
}

func TestResolveGangLinks_ExplicitOverridesKept(t *testing.T) {
	pairs := lhPairs()
	spec := gangSpec(
		domain.RDMARankAssignment{Rank: 0, Machine: "head", MemoryClaimGiB: 8, LinkAddress: "172.16.0.1", RDMAPCIAddr: "0000:01:00.0"},
		domain.RDMARankAssignment{Rank: 1, Machine: "member-a", MemoryClaimGiB: 8, LinkAddress: "10.1.0.2"},
	)
	got, _, err := domain.ResolveGangLinks(spec, pairs)
	if err != nil {
		t.Fatal(err)
	}
	r0, _ := got.RankAssignment(0)
	if r0.LinkAddress != "172.16.0.1" || r0.RDMAPCIAddr != "0000:01:00.0" || r0.RDMANodeGUID != "" {
		t.Fatalf("explicit rank 0 changed: %+v", r0)
	}
	r1, _ := got.RankAssignment(1)
	if r1.LinkAddress != "10.1.0.2" || r1.RDMANodeGUID != "bb:01" {
		t.Fatalf("rank 1 with explicit address = %+v, want device of the link it names", r1)
	}
}

func TestResolveGangLinks_FailsWithoutHealthyRDMALink(t *testing.T) {
	obs := allActive(lhNow)
	obs["member-a"] = domain.NodeRDMAObservation{Node: "member-a", ObservedAt: lhNow}
	out := domain.OverlayLinkHealth(lhPairs(), obs, lhNow, time.Minute)
	spec := gangSpec(
		domain.RDMARankAssignment{Rank: 0, Machine: "head", MemoryClaimGiB: 8},
		domain.RDMARankAssignment{Rank: 1, Machine: "member-a", MemoryClaimGiB: 8},
	)
	_, _, err := domain.ResolveGangLinks(spec, out)
	if !errors.Is(err, rootdomain.ErrValidation) || !strings.Contains(err.Error(), "no healthy RDMA link") {
		t.Fatalf("err = %v", err)
	}
}

func TestRDMALinkHealthKeyRoundTrip(t *testing.T) {
	k := domain.RDMALinkHealthKey("member-a")
	if n, ok := domain.NodeFromRDMALinkHealthKey(k); !ok || n != "member-a" {
		t.Fatalf("%q -> %q, %v", k, n, ok)
	}
	if _, ok := domain.NodeFromRDMALinkHealthKey("node.member-a.taints"); ok {
		t.Fatal("taints key parsed as rdma ports key")
	}
}

// twoLinkPairs adds a slower secondary RDMA link (rdma-a2) between head and member-a, so the
// best link and an explicitly chosen one differ.
func twoLinkPairs() []domain.ClusterPair {
	pairs := lhPairs()
	pairs[0].Links = append(pairs[0].Links, domain.ClusterLink{Name: "rdma-a2", Addresses: [2]string{"10.3.0.1", "10.3.0.2"}, RDMANodeGUIDs: [2]string{"aa:03", "bb:03"}, RDMAPCIAddrs: [2]string{"0000:c6:00.6", "0000:c7:00.6"}, RDMAGbps: gbps(20)})
	return pairs
}

func resolveRanks(t *testing.T, ranks ...domain.RDMARankAssignment) (domain.RDMARankAssignment, domain.RDMARankAssignment) {
	t.Helper()
	got, _, err := domain.ResolveGangLinks(gangSpec(ranks...), twoLinkPairs())
	if err != nil {
		t.Fatal(err)
	}
	r0, _ := got.RankAssignment(0)
	r1, _ := got.RankAssignment(1)
	return r0, r1
}

func TestResolveGangLinks_ExplicitLocalGUIDWithoutAddress(t *testing.T) {
	r0, r1 := resolveRanks(t,
		domain.RDMARankAssignment{Rank: 0, Machine: "head", MemoryClaimGiB: 8, RDMANodeGUID: "AA:03"},
		domain.RDMARankAssignment{Rank: 1, Machine: "member-a", MemoryClaimGiB: 8},
	)
	if r0.LinkAddress != "10.3.0.1" || r0.RDMANodeGUID != "AA:03" || r0.RDMAPCIAddr != "" {
		t.Fatalf("rank 0 = %+v, want the address of the link its GUID names", r0)
	}
	if r1.LinkAddress != "10.3.0.2" || r1.RDMANodeGUID != "bb:03" {
		t.Fatalf("rank 1 = %+v, want the other end of rank 0's link", r1)
	}
}

func TestResolveGangLinks_ExplicitLocalPCIWithoutAddress(t *testing.T) {
	r0, r1 := resolveRanks(t,
		domain.RDMARankAssignment{Rank: 0, Machine: "head", MemoryClaimGiB: 8},
		domain.RDMARankAssignment{Rank: 1, Machine: "member-a", MemoryClaimGiB: 8, RDMAPCIAddr: "0000:c7:00.6"},
	)
	if r1.LinkAddress != "10.3.0.2" || r1.RDMAPCIAddr != "0000:c7:00.6" || r1.RDMANodeGUID != "" {
		t.Fatalf("rank 1 = %+v, want the address of the link its PCI address names", r1)
	}
	// rank 0 named nothing, so it keeps the best link
	if r0.LinkAddress != "10.1.0.1" || r0.RDMANodeGUID != "aa:01" {
		t.Fatalf("rank 0 = %+v", r0)
	}
}

func TestResolveGangLinks_FollowsRank0SecondaryAddress(t *testing.T) {
	for name, r0in := range map[string]domain.RDMARankAssignment{
		"address only":       {Rank: 0, Machine: "head", MemoryClaimGiB: 8, LinkAddress: "10.3.0.1"},
		"address and device": {Rank: 0, Machine: "head", MemoryClaimGiB: 8, LinkAddress: "10.3.0.1", IBDevOverride: "usb4_rdma2"},
	} {
		t.Run(name, func(t *testing.T) {
			// rank 1 listed first: rank 0 is still resolved first
			r0, r1 := resolveRanks(t, domain.RDMARankAssignment{Rank: 1, Machine: "member-a", MemoryClaimGiB: 8}, r0in)
			if r0.LinkAddress != "10.3.0.1" {
				t.Fatalf("rank 0 = %+v", r0)
			}
			if r0in.IBDevOverride == "" && r0.RDMANodeGUID != "aa:03" {
				t.Fatalf("rank 0 device = %+v, want the secondary link's port", r0)
			}
			if r1.LinkAddress != "10.3.0.2" || r1.RDMANodeGUID != "bb:03" || r1.RDMAPCIAddr != "0000:c7:00.6" {
				t.Fatalf("rank 1 = %+v, want the same link as rank 0", r1)
			}
		})
	}
}

func TestResolveGangLinks_ExplicitDeviceOnDownLinkFails(t *testing.T) {
	obs := allActive(lhNow) // aa:03 / bb:03 not reported: rdma-a2 is down
	out := domain.OverlayLinkHealth(twoLinkPairs(), obs, lhNow, time.Minute)
	spec := gangSpec(
		domain.RDMARankAssignment{Rank: 0, Machine: "head", MemoryClaimGiB: 8, RDMANodeGUID: "aa:03"},
		domain.RDMARankAssignment{Rank: 1, Machine: "member-a", MemoryClaimGiB: 8},
	)
	if _, _, err := domain.ResolveGangLinks(spec, out); !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("err = %v, want a validation error instead of an unrelated link", err)
	}
}

func TestOverlayLinkHealth_DetailNamesPortWithoutIBDev(t *testing.T) {
	obs := allActive(lhNow)
	obs["laptop"] = domain.NodeRDMAObservation{Node: "laptop", ObservedAt: lhNow, Ports: []domain.RDMAPortHealth{{NodeGUID: "cc:01", State: "PORT_DOWN"}}}
	l := linkNamed(t, domain.OverlayLinkHealth(lhPairs(), obs, lhNow, time.Minute), "rdma-l")
	if l.HealthDetail != "laptop RDMA port cc:01 is PORT_DOWN" {
		t.Fatalf("detail = %q", l.HealthDetail)
	}
}
