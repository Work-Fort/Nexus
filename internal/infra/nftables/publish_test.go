// SPDX-License-Identifier: Apache-2.0

package nftables

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func publishSpec() PolicySpec {
	return PolicySpec{
		Networks: []NetworkPolicy{{ID: "n1", CIDR: "10.88.0.0/24", BridgeName: "nexus-br1", Isolation: domain.NetworkIsolationStrict}},
		PublishRules: []domain.PublishRule{
			{VMID: "vm-a", Endpoint: "web", BindAddr: "192.0.2.10", HostPort: 30000, VMIP: "10.88.0.5", VMPort: 8080},
			{VMID: "vm-a", Endpoint: "web", BindAddr: "2001:db8::10", HostPort: 30000, VMIP: "10.88.0.5", VMPort: 8080},
		},
		PublishAllowedSources: []string{"198.51.100.7"},
	}
}

func TestBuildPlan_PublishDenyByDefault(t *testing.T) {
	plan, err := BuildPlan(publishSpec())
	if err != nil {
		t.Fatal(err)
	}
	// Both families get a drop on the host port, ahead of every input rule.
	if len(plan.InputRules) < 2 {
		t.Fatalf("input = %+v", plan.InputRules)
	}
	drops := map[string]bool{}
	for _, r := range plan.InputRules[:2] {
		if r.Verdict != VerdictDrop || r.Port != 30000 || r.Protocol != "tcp" || r.SrcCIDR != "" {
			t.Fatalf("first input rules must be the host port drops: %+v", r)
		}
		drops[r.DstCIDR] = true
	}
	if !drops["192.0.2.10/32"] || !drops["2001:db8::10/128"] {
		t.Fatalf("drops = %v", drops)
	}
	// Only the allowed IPv4 source is DNATed; IPv6 has no allowlist entry
	// (and an IPv4 VM), so nothing is DNATed there.
	if len(plan.PreroutingRules) != 1 {
		t.Fatalf("prerouting = %+v", plan.PreroutingRules)
	}
	pr := plan.PreroutingRules[0]
	if pr.Verdict != VerdictDNAT || pr.SrcCIDR != "198.51.100.7/32" || pr.DstCIDR != "192.0.2.10/32" ||
		pr.ToAddr != "10.88.0.5" || pr.ToPort != 8080 || pr.Port != 30000 {
		t.Fatalf("dnat = %+v", pr)
	}
	// The DNATed connection is accepted in forward before strict isolation drops it.
	fwdAt, denyAt := -1, -1
	for i, r := range plan.ForwardRules {
		if r.CtDNAT && r.Verdict == VerdictAccept && r.SrcCIDR == "198.51.100.7/32" && r.DstCIDR == "10.88.0.5/32" && r.Port == 8080 {
			fwdAt = i
		}
		if strings.HasPrefix(r.Comment, "strict-deny-ingress:") {
			denyAt = i
		}
	}
	if fwdAt < 0 || denyAt < 0 || fwdAt > denyAt {
		t.Fatalf("forward accept at %d, strict deny at %d: %+v", fwdAt, denyAt, plan.ForwardRules)
	}
}

func TestBuildPlan_PublishIPv6Source(t *testing.T) {
	spec := publishSpec()
	spec.PublishRules = append(spec.PublishRules, domain.PublishRule{VMID: "vm-6", Endpoint: "web", BindAddr: "2001:db8::10", HostPort: 30001, VMIP: "fd00::5", VMPort: 80})
	spec.PublishAllowedSources = []string{"2001:db8:1::7"}
	plan, err := BuildPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	// No IPv4 source: the IPv4 port is drop-only. The IPv6 VM is DNATed for the IPv6 source.
	if len(plan.PreroutingRules) != 1 || plan.PreroutingRules[0].ToAddr != "fd00::5" || plan.PreroutingRules[0].SrcCIDR != "2001:db8:1::7/128" {
		t.Fatalf("prerouting = %+v", plan.PreroutingRules)
	}
	if _, err := compileAll("prerouting", plan.PreroutingRules); err != nil {
		t.Fatal(err)
	}
}

func TestBuildPlan_PublishRejectsBadInput(t *testing.T) {
	for _, mut := range []func(*PolicySpec){
		func(s *PolicySpec) { s.PublishRules[0].BindAddr = "0.0.0.0" },
		func(s *PolicySpec) { s.PublishRules[0].VMIP = "x" },
		func(s *PolicySpec) { s.PublishRules[0].HostPort = 0 },
		func(s *PolicySpec) { s.PublishAllowedSources = []string{"nope"} },
	} {
		spec := publishSpec()
		mut(&spec)
		if _, err := BuildPlan(spec); err == nil {
			t.Errorf("want an error for %+v", spec.PublishRules)
		}
	}
}

func TestCompile_PublishRules(t *testing.T) {
	plan, err := BuildPlan(publishSpec())
	if err != nil {
		t.Fatal(err)
	}
	for chain, rules := range map[string][]CompiledRule{"input": plan.InputRules, "forward": plan.ForwardRules, "prerouting": plan.PreroutingRules} {
		if _, err := compileAll(chain, rules); err != nil {
			t.Fatalf("%s: %v", chain, err)
		}
	}
	if _, err := compileExprs(CompiledRule{Verdict: VerdictDNAT, ToAddr: "10.0.0.1"}); err == nil {
		t.Fatal("dnat without a port must fail")
	}
}

func TestEnforcer_PublishFailClosed(t *testing.T) {
	var payloads []PolicySpec
	fail := false
	e := NewHelperEnforcer("nexus-nft", WithApply(func(_ context.Context, b []byte) error {
		if fail {
			return errors.New("apply failed")
		}
		var s PolicySpec
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		if _, err := BuildPlan(s); err != nil {
			return err
		}
		payloads = append(payloads, s)
		return nil
	}))
	ctx := context.Background()
	first := publishSpec().PublishRules[:1]
	if err := e.SetPublishedPorts(ctx, first, []string{"198.51.100.7"}); err != nil {
		t.Fatal(err)
	}
	fail = true
	second := append(first, domain.PublishRule{VMID: "vm-b", Endpoint: "web", BindAddr: "192.0.2.10", HostPort: 30001, VMIP: "10.88.0.6", VMPort: 80})
	if err := e.SetPublishedPorts(ctx, second, []string{"198.51.100.7"}); err == nil {
		t.Fatal("want the apply error")
	}
	if got := e.PublishedPorts(); len(got) != 1 {
		t.Fatalf("failed apply changed the remembered ports: %+v", got)
	}
	// A later apply for another reason (a network sync) keeps the rules: a
	// daemon-side reapply never drops the published ports' allowlist.
	fail = false
	if err := e.Reapply(ctx); err != nil {
		t.Fatal(err)
	}
	last := payloads[len(payloads)-1]
	if len(last.PublishRules) != 1 || len(last.PublishAllowedSources) != 1 {
		t.Fatalf("reapply payload = %+v", last)
	}
	// Without the helper nothing can be published.
	if err := NewHelperEnforcer("").SetPublishedPorts(ctx, first, nil); err == nil {
		t.Fatal("publishing without the helper must fail")
	}
}
