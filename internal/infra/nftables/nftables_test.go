// SPDX-License-Identifier: Apache-2.0

package nftables

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestBuildPlanVPCIsolationAndRules(t *testing.T) {
	spec := PolicySpec{
		VPNInterfaces: []string{"tailscale0"},
		Networks: []NetworkPolicy{
			{
				ID:         "net-a",
				Name:       "alpha",
				CIDR:       "10.89.1.0/24",
				BridgeName: "nxv-alpha",
				Isolation:  domain.NetworkIsolationVPC,
				VPNExpose:  true,
				FirewallRules: []domain.FirewallRule{
					{
						ID:          "allow-b-https",
						Direction:   domain.FirewallDirectionIngress,
						Action:      domain.FirewallActionAllow,
						Protocol:    domain.FirewallProtocolTCP,
						Port:        443,
						TargetNetID: "net-b",
						Priority:    5,
					},
				},
			},
			{
				ID:         "net-b",
				Name:       "beta",
				CIDR:       "10.89.2.0/24",
				BridgeName: "nxv-beta",
				Isolation:  domain.NetworkIsolationStrict,
				VPNExpose:  false,
			},
		},
	}

	plan, err := BuildPlan(spec)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(plan.ForwardRules) == 0 || len(plan.PostroutingRules) == 0 {
		t.Fatalf("expected forward and postrouting rules, got %+v", plan)
	}
	if !plan.ForwardRules[0].Established {
		t.Fatalf("expected first forward rule to allow established/related")
	}

	var sawAllowHTTPS, sawIsolateDrop, sawVPNIngress, sawStrictDeny, sawNoNatVPN, sawMasq bool
	var allowHTTPSIdx, isolateDropIdx = -1, -1
	for i, r := range plan.ForwardRules {
		switch {
		case r.Comment == "rule:net-a:allow-b-https" && r.Verdict == VerdictAccept && r.SrcCIDR == "10.89.2.0/24" && r.Port == 443:
			sawAllowHTTPS = true
			allowHTTPSIdx = i
		case r.Comment == "vpc-isolate-ingress:net-b->net-a" && r.Verdict == VerdictDrop && r.SrcCIDR == "10.89.2.0/24":
			sawIsolateDrop = true
			isolateDropIdx = i
		case r.Comment == "vpn-ingress:net-a:tailscale0" && r.Verdict == VerdictAccept:
			sawVPNIngress = true
		case r.Comment == "strict-deny-ingress:net-b" && r.Verdict == VerdictDrop:
			sawStrictDeny = true
		}
	}
	if !sawAllowHTTPS || !sawIsolateDrop || !sawVPNIngress || !sawStrictDeny {
		t.Fatalf("missing expected rules: allow=%v isolate=%v vpn=%v strict=%v",
			sawAllowHTTPS, sawIsolateDrop, sawVPNIngress, sawStrictDeny)
	}
	if allowHTTPSIdx >= isolateDropIdx {
		t.Fatalf("expected explicit allow rule (%d) before VPC isolation drop (%d)", allowHTTPSIdx, isolateDropIdx)
	}

	for _, r := range plan.PostroutingRules {
		if r.Comment == "no-nat-vpn:net-a:tailscale0" && r.Verdict == VerdictAccept && r.OutIface == "tailscale0" {
			sawNoNatVPN = true
		}
		if r.Comment == "nat-masquerade:net-a" && r.Verdict == VerdictMasquerade {
			sawMasq = true
		}
		if strings.Contains(r.Comment, "net-b") && r.Verdict == VerdictMasquerade {
			t.Fatalf("strict network net-b should not be masqueraded: %+v", r)
		}
	}
	if !sawNoNatVPN || !sawMasq {
		t.Fatalf("missing postrouting rules: noNatVPN=%v masq=%v", sawNoNatVPN, sawMasq)
	}
}

func TestBuildPlanValidationErrors(t *testing.T) {
	if _, err := BuildPlan(PolicySpec{
		Networks: []NetworkPolicy{{ID: "bad", CIDR: "not-a-cidr", BridgeName: "nxv-bad"}},
	}); err == nil {
		t.Fatal("expected CIDR error")
	}

	if _, err := BuildPlan(PolicySpec{
		Networks: []NetworkPolicy{{
			ID: "n1", CIDR: "10.89.1.0/24", BridgeName: "nxv-n1",
			FirewallRules: []domain.FirewallRule{{
				ID: "r1", Direction: domain.FirewallDirectionIngress, Action: domain.FirewallActionAllow,
				Protocol: domain.FirewallProtocolTCP, Port: 80, TargetNetID: "missing-net",
			}},
		}},
	}); err == nil {
		t.Fatal("expected unknown target network error")
	}
}

func TestHelperEnforcerInvokesHelper(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "invocations.txt")
	script := filepath.Join(dir, "mock-nft")
	body := "#!/bin/sh\nset -e\nprintf '%s\\n' \"$1\" >> " + logPath + "\ncat >> " + logPath + "\nprintf '\\n---\\n' >> " + logPath + "\n"
	if err := os.WriteFile(script, []byte(body), 0755); err != nil {
		t.Fatal(err)
	}

	enf := NewHelperEnforcer(script)
	ctx := context.Background()
	err := enf.SyncNetworks(ctx, []*domain.VirtualNetwork{
		{ID: "net-1", Name: "alpha", CIDR: "10.89.1.0/24", BridgeName: "nxv-1", Isolation: domain.NetworkIsolationVPC, VPNExpose: true},
	}, nil, []string{"tailscale0"})
	if err != nil {
		t.Fatalf("SyncNetworks: %v", err)
	}
	if err := enf.Teardown(ctx); err != nil {
		t.Fatalf("Teardown: %v", err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	if !strings.Contains(got, "apply\n") || !strings.Contains(got, "\"tailscale0\"") || !strings.Contains(got, "teardown\n") {
		t.Fatalf("unexpected helper log:\n%s", got)
	}
}

func TestBuildPlan_SandboxEgressOnly(t *testing.T) {
	t.Parallel()

	plan, err := BuildPlan(PolicySpec{
		VPNInterfaces: []string{"tailscale0"},
		Networks: []NetworkPolicy{
			{
				ID:         "net-sandbox",
				Name:       "build-sandbox",
				CIDR:       "10.89.99.0/24",
				BridgeName: "nxbr_sbx",
				Isolation:  domain.NetworkIsolationSandbox,
				VPNExpose:  true, // must be ignored for sandbox
			},
			{
				ID:         "net-vpc",
				Name:       "internal-vpc",
				CIDR:       "10.89.1.0/24",
				BridgeName: "nxbr_vpc",
				Isolation:  domain.NetworkIsolationVPC,
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildPlan failed: %v", err)
	}

	// Input chain: established + UDP 53 + TCP 53 + UDP 67 + final drop on nxbr_sbx.
	if len(plan.InputRules) != 5 {
		t.Fatalf("InputRules count = %d, want 5: %+v", len(plan.InputRules), plan.InputRules)
	}
	if !plan.InputRules[0].Established || plan.InputRules[0].Verdict != VerdictAccept {
		t.Fatalf("expected input[0] established accept, got %+v", plan.InputRules[0])
	}
	if plan.InputRules[1].Protocol != "udp" || plan.InputRules[1].Port != 53 || plan.InputRules[1].Verdict != VerdictAccept {
		t.Fatalf("expected input[1] DNS UDP 53 accept, got %+v", plan.InputRules[1])
	}
	if plan.InputRules[2].Protocol != "tcp" || plan.InputRules[2].Port != 53 || plan.InputRules[2].Verdict != VerdictAccept {
		t.Fatalf("expected input[2] DNS TCP 53 accept, got %+v", plan.InputRules[2])
	}
	if plan.InputRules[3].Protocol != "udp" || plan.InputRules[3].Port != 67 || plan.InputRules[3].Verdict != VerdictAccept {
		t.Fatalf("expected input[3] DHCP UDP 67 accept, got %+v", plan.InputRules[3])
	}
	if plan.InputRules[4].InIface != "nxbr_sbx" || plan.InputRules[4].Verdict != VerdictDrop {
		t.Fatalf("expected input[4] drop remaining host input, got %+v", plan.InputRules[4])
	}

	// Forward chain: blocks all private/CGNAT/link-local/loopback CIDRs, blocks other VPC CIDRs (10.89.1.0/24),
	// ignores VPNExpose, allows public internet egress, drops unsolicited ingress.
	droppedCIDRs := map[string]bool{}
	allowedInternet := false
	deniedIngress := false
	for _, r := range plan.ForwardRules {
		if r.OutIface == "tailscale0" || r.InIface == "tailscale0" {
			t.Fatalf("unexpected VPN rule on sandbox/vpc test: %+v", r)
		}
		if r.InIface == "nxbr_sbx" && r.DstCIDR != "" && r.Verdict == VerdictDrop {
			droppedCIDRs[r.DstCIDR] = true
		}
		if r.InIface == "nxbr_sbx" && r.OutIface == "" && r.DstCIDR == "" && r.Verdict == VerdictAccept {
			allowedInternet = true
		}
		if r.OutIface == "nxbr_sbx" && r.InIface == "" && r.Verdict == VerdictDrop {
			deniedIngress = true
		}
	}
	for _, wantDrop := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8", "10.89.1.0/24"} {
		if !droppedCIDRs[wantDrop] {
			t.Fatalf("expected sandbox drop rule for %s", wantDrop)
		}
	}
	if !allowedInternet {
		t.Fatal("expected sandbox public internet egress accept rule")
	}
	if !deniedIngress {
		t.Fatal("expected sandbox unsolicited ingress drop rule")
	}

	// Postrouting: masquerade present for sandbox CIDR.
	hasMasq := false
	for _, r := range plan.PostroutingRules {
		if r.SrcCIDR == "10.89.99.0/24" && r.Verdict == VerdictMasquerade {
			hasMasq = true
		}
	}
	if !hasMasq {
		t.Fatal("expected masquerade rule for 10.89.99.0/24")
	}
}

func TestBuildPlan_SandboxExplicitHostInputAllowance(t *testing.T) {
	t.Parallel()

	plan, err := BuildPlan(PolicySpec{
		Networks: []NetworkPolicy{
			{
				ID:         "net-sbx",
				Name:       "sbx",
				CIDR:       "10.89.99.0/24",
				BridgeName: "nxbr_sbx",
				Isolation:  domain.NetworkIsolationSandbox,
				FirewallRules: []domain.FirewallRule{
					{
						ID:        "allow-infer",
						Direction: domain.FirewallDirectionEgress,
						Action:    domain.FirewallActionAllow,
						Protocol:  domain.FirewallProtocolTCP,
						Port:      8080,
						CIDR:      "192.168.241.1/32",
						Priority:  10,
					},
					{
						ID:        "deny-daemon",
						Direction: domain.FirewallDirectionEgress,
						Action:    domain.FirewallActionDeny,
						Protocol:  domain.FirewallProtocolTCP,
						Port:      8377,
						CIDR:      "100.64.0.6/32",
						Priority:  5,
					},
					{
						ID:        "allow-wildcard-empty",
						Direction: domain.FirewallDirectionEgress,
						Action:    domain.FirewallActionAllow,
						Protocol:  domain.FirewallProtocolTCP,
						Port:      443,
						Priority:  1,
					},
					{
						ID:        "allow-wildcard-zero",
						Direction: domain.FirewallDirectionEgress,
						Action:    domain.FirewallActionAllow,
						Protocol:  domain.FirewallProtocolTCP,
						Port:      443,
						CIDR:      "0.0.0.0/0",
						Priority:  2,
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}

	// Expect: established, dns-udp, dns-tcp, dhcp, deny-daemon (prio 5), allow-infer (prio 10), sandbox-deny-host-input.
	if len(plan.InputRules) != 7 {
		t.Fatalf("InputRules len = %d, want 7: %+v", len(plan.InputRules), plan.InputRules)
	}
	denyRule := plan.InputRules[4]
	allowRule := plan.InputRules[5]
	defaultDrop := plan.InputRules[6]

	if denyRule.Comment != "sandbox-host-rule:net-sbx:deny-daemon" || denyRule.DstCIDR != "100.64.0.6/32" || denyRule.Port != 8377 || denyRule.Verdict != VerdictDrop {
		t.Fatalf("input[4] unexpected: %+v", denyRule)
	}
	if allowRule.Comment != "sandbox-host-rule:net-sbx:allow-infer" || allowRule.DstCIDR != "192.168.241.1/32" || allowRule.Port != 8080 || allowRule.Verdict != VerdictAccept {
		t.Fatalf("input[5] unexpected: %+v", allowRule)
	}
	if defaultDrop.Comment != "sandbox-deny-host-input:net-sbx" || defaultDrop.Verdict != VerdictDrop {
		t.Fatalf("input[6] unexpected: %+v", defaultDrop)
	}

	for _, r := range plan.InputRules {
		if _, err := compileExprs(r); err != nil {
			t.Fatalf("compileExprs(%q): %v", r.Comment, err)
		}
	}
}

func assertInputRulesCompile(t *testing.T, plan *RulePlan) {
	t.Helper()
	for _, r := range plan.InputRules {
		if _, err := compileExprs(r); err != nil {
			t.Fatalf("compileExprs(%q): %v", r.Comment, err)
		}
	}
}

func TestBuildPlan_StrictDefaultHostInputDrop(t *testing.T) {
	t.Parallel()

	plan, err := BuildPlan(PolicySpec{
		Networks: []NetworkPolicy{{
			ID:         "net-strict",
			Name:       "strict",
			CIDR:       "10.89.50.0/24",
			BridgeName: "nxbr_strict",
			Isolation:  domain.NetworkIsolationStrict,
		}},
	})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	if len(plan.InputRules) != 2 {
		t.Fatalf("InputRules len = %d, want 2: %+v", len(plan.InputRules), plan.InputRules)
	}
	if r := plan.InputRules[0]; r.Comment != "allow-input-established-related" || !r.Established || r.Verdict != VerdictAccept {
		t.Fatalf("input[0] unexpected: %+v", r)
	}
	drop := plan.InputRules[1]
	if drop.Comment != "strict-deny-host-input:net-strict" || drop.InIface != "nxbr_strict" || drop.Verdict != VerdictDrop ||
		drop.Protocol != "" || drop.Port != 0 || drop.DstCIDR != "" {
		t.Fatalf("input[1] unexpected: %+v", drop)
	}
	for _, r := range plan.InputRules {
		if r.Port == 53 || r.Port == 67 || r.Verdict == VerdictAccept && !r.Established {
			t.Fatalf("strict must not implicitly accept host input: %+v", r)
		}
	}
	assertInputRulesCompile(t, plan)
}

func TestBuildPlan_StrictExplicitHostInputRules(t *testing.T) {
	t.Parallel()

	plan, err := BuildPlan(PolicySpec{
		Networks: []NetworkPolicy{
			{
				ID:         "net-other",
				Name:       "other",
				CIDR:       "10.89.51.0/24",
				BridgeName: "nxbr_other",
				Isolation:  domain.NetworkIsolationVPC,
			},
			{
				ID:         "net-strict",
				Name:       "strict",
				CIDR:       "10.89.50.0/24",
				BridgeName: "nxbr_strict",
				Isolation:  domain.NetworkIsolationStrict,
				FirewallRules: []domain.FirewallRule{
					{ID: "allow-gw-ssh", Direction: domain.FirewallDirectionEgress, Action: domain.FirewallActionAllow, Protocol: domain.FirewallProtocolTCP, Port: 22, CIDR: "10.89.50.1/32", Priority: 20},
					{ID: "deny-gw-all", Direction: domain.FirewallDirectionEgress, Action: domain.FirewallActionDeny, Protocol: "all", CIDR: "10.89.50.1/32", Priority: 30},
					{ID: "allow-dns", Direction: domain.FirewallDirectionEgress, Action: domain.FirewallActionAllow, Protocol: domain.FirewallProtocolUDP, Port: 53, CIDR: "10.89.50.1/32", Priority: 10},
					{ID: "wild-empty", Direction: domain.FirewallDirectionEgress, Action: domain.FirewallActionAllow, Protocol: domain.FirewallProtocolTCP, Port: 443, Priority: 1},
					{ID: "wild-zero", Direction: domain.FirewallDirectionEgress, Action: domain.FirewallActionAllow, Protocol: domain.FirewallProtocolTCP, Port: 443, CIDR: "0.0.0.0/0", Priority: 2},
					{ID: "target-net", Direction: domain.FirewallDirectionEgress, Action: domain.FirewallActionAllow, Protocol: domain.FirewallProtocolAny, TargetNetID: "other", Priority: 3},
					{ID: "ingress", Direction: domain.FirewallDirectionIngress, Action: domain.FirewallActionAllow, Protocol: domain.FirewallProtocolTCP, Port: 80, CIDR: "10.0.0.0/8", Priority: 4},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}

	var strictInput []CompiledRule
	for _, r := range plan.InputRules {
		if r.InIface == "nxbr_strict" || r.Established {
			strictInput = append(strictInput, r)
		}
	}
	wantComments := []string{
		"allow-input-established-related",
		"strict-host-rule:net-strict:allow-dns",
		"strict-host-rule:net-strict:allow-gw-ssh",
		"strict-host-rule:net-strict:deny-gw-all",
		"strict-deny-host-input:net-strict",
	}
	if len(strictInput) != len(wantComments) {
		t.Fatalf("strict input rules = %+v, want %v", strictInput, wantComments)
	}
	for i, want := range wantComments {
		if strictInput[i].Comment != want {
			t.Fatalf("input[%d].Comment = %q, want %q", i, strictInput[i].Comment, want)
		}
	}
	if r := strictInput[1]; r.Protocol != "udp" || r.Port != 53 || r.DstCIDR != "10.89.50.1/32" || r.Verdict != VerdictAccept {
		t.Fatalf("allow-dns projection unexpected: %+v", r)
	}
	if r := strictInput[3]; r.Protocol != "" || r.Port != 0 || r.Verdict != VerdictDrop {
		t.Fatalf("deny-gw-all projection unexpected (protocol all must compile as any): %+v", r)
	}
	for _, r := range plan.InputRules {
		for _, id := range []string{"wild-empty", "wild-zero", "target-net", "ingress"} {
			if strings.HasSuffix(r.Comment, ":"+id) {
				t.Fatalf("rule %s must not be projected onto input: %+v", id, r)
			}
		}
	}
	// The plain vpc network without deny rules contributes no input rules.
	for _, r := range plan.InputRules {
		if r.InIface == "nxbr_other" {
			t.Fatalf("vpc network without deny rules must not add input rules: %+v", r)
		}
	}
	assertInputRulesCompile(t, plan)
}

func TestBuildPlan_VPCHostDenyProjection(t *testing.T) {
	t.Parallel()

	noDeny, err := BuildPlan(PolicySpec{
		Networks: []NetworkPolicy{{
			ID:         "net-vpc",
			Name:       "vpc",
			CIDR:       "10.89.60.0/24",
			BridgeName: "nxbr_vpc",
			Isolation:  domain.NetworkIsolationVPC,
			FirewallRules: []domain.FirewallRule{
				{ID: "allow-gw", Direction: domain.FirewallDirectionEgress, Action: domain.FirewallActionAllow, Protocol: domain.FirewallProtocolTCP, Port: 22, CIDR: "10.89.60.1/32"},
				{ID: "deny-wild", Direction: domain.FirewallDirectionEgress, Action: domain.FirewallActionDeny, Protocol: domain.FirewallProtocolTCP, Port: 25, CIDR: "0.0.0.0/0"},
			},
		}},
	})
	if err != nil {
		t.Fatalf("BuildPlan(noDeny): %v", err)
	}
	if len(noDeny.InputRules) != 0 {
		t.Fatalf("vpc without host deny rules must leave input untouched: %+v", noDeny.InputRules)
	}

	plan, err := BuildPlan(PolicySpec{
		Networks: []NetworkPolicy{{
			ID:         "net-vpc",
			Name:       "vpc",
			CIDR:       "10.89.60.0/24",
			BridgeName: "nxbr_vpc",
			Isolation:  domain.NetworkIsolationVPC,
			FirewallRules: []domain.FirewallRule{
				{ID: "deny-gw", Direction: domain.FirewallDirectionEgress, Action: domain.FirewallActionDeny, Protocol: domain.FirewallProtocolAny, CIDR: "10.89.60.1/32", Priority: 20},
				{ID: "allow-gw-dns", Direction: domain.FirewallDirectionEgress, Action: domain.FirewallActionAllow, Protocol: domain.FirewallProtocolUDP, Port: 53, CIDR: "10.89.60.1/32", Priority: 10},
				{ID: "deny-wild", Direction: domain.FirewallDirectionEgress, Action: domain.FirewallActionDeny, Protocol: domain.FirewallProtocolTCP, Port: 25, Priority: 5},
			},
		}},
	})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	wantComments := []string{
		"allow-input-established-related",
		"vpc-host-rule:net-vpc:allow-gw-dns",
		"vpc-host-rule:net-vpc:deny-gw",
	}
	if len(plan.InputRules) != len(wantComments) {
		t.Fatalf("InputRules = %+v, want %v", plan.InputRules, wantComments)
	}
	for i, want := range wantComments {
		if plan.InputRules[i].Comment != want {
			t.Fatalf("input[%d].Comment = %q, want %q", i, plan.InputRules[i].Comment, want)
		}
	}
	if r := plan.InputRules[2]; r.InIface != "nxbr_vpc" || r.DstCIDR != "10.89.60.1/32" || r.Verdict != VerdictDrop {
		t.Fatalf("deny-gw projection unexpected: %+v", r)
	}
	for _, r := range plan.InputRules {
		if strings.Contains(r.Comment, "deny-host-input") {
			t.Fatalf("vpc must not add a default host input drop: %+v", r)
		}
	}
	assertInputRulesCompile(t, plan)
}

func TestBuildPlanMetadataBlockWithoutNetworks(t *testing.T) {
	plan, err := BuildPlan(PolicySpec{MetadataBlock: []string{"fd00:ec2::254", "169.254.169.254", "169.254.169.254"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.ForwardRules) != 2 {
		t.Fatalf("forward rules = %+v", plan.ForwardRules)
	}
	if r := plan.ForwardRules[0]; r.DstCIDR != "169.254.169.254/32" || r.Verdict != VerdictDrop || r.InIface != "" {
		t.Fatalf("ipv4 rule = %+v", r)
	}
	if r := plan.ForwardRules[1]; r.DstCIDR != "fd00:ec2::254/128" || r.Verdict != VerdictDrop {
		t.Fatalf("ipv6 rule = %+v", r)
	}
	if got := plan.MetadataBlockAddresses(); len(got) != 2 {
		t.Fatalf("addresses = %v", got)
	}
}

func TestBuildPlanMetadataBlockPrecedesNetworkRules(t *testing.T) {
	plan, err := BuildPlan(PolicySpec{
		MetadataBlock: []string{"169.254.169.254"},
		Networks:      []NetworkPolicy{{ID: "n1", CIDR: "10.10.0.0/24", BridgeName: "nxbr1", Isolation: domain.NetworkIsolationNone}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plan.ForwardRules[0].Comment, MetadataBlockCommentPrefix) {
		t.Fatalf("first forward rule = %+v", plan.ForwardRules[0])
	}
}

func TestBuildPlanMetadataBlockRejectsInvalid(t *testing.T) {
	if _, err := BuildPlan(PolicySpec{MetadataBlock: []string{"169.254.0.0/16"}}); err == nil {
		t.Fatal("want error for a prefix")
	}
}

func TestHelperEnforcerMetadataBlockKeptAcrossSyncs(t *testing.T) {
	var payloads []PolicySpec
	e := NewHelperEnforcer("nexus-nft")
	e.run = func(_ context.Context, payload []byte) error {
		var s PolicySpec
		if err := json.Unmarshal(payload, &s); err != nil {
			return err
		}
		payloads = append(payloads, s)
		return nil
	}
	ctx := context.Background()
	if err := e.SetMetadataBlock(ctx, domain.DefaultMetadataAddresses); err != nil {
		t.Fatal(err)
	}
	if err := e.SyncNetworks(ctx, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(payloads) != 2 {
		t.Fatalf("applies = %d", len(payloads))
	}
	for i, p := range payloads {
		if len(p.MetadataBlock) != 2 {
			t.Fatalf("apply %d lost the block: %+v", i, p)
		}
	}
	if got := e.MetadataBlock(); len(got) != 2 {
		t.Fatalf("MetadataBlock() = %v", got)
	}
}

func TestHelperEnforcerMetadataBlockRollsBackOnFailure(t *testing.T) {
	e := NewHelperEnforcer("nexus-nft")
	e.run = func(context.Context, []byte) error { return errors.New("boom") }
	if err := e.SetMetadataBlock(context.Background(), domain.DefaultMetadataAddresses); err == nil {
		t.Fatal("want error")
	}
	if got := e.MetadataBlock(); len(got) != 0 {
		t.Fatalf("block kept after failed apply: %v", got)
	}
}

func TestHelperEnforcerMetadataBlockNeedsHelper(t *testing.T) {
	if err := NewHelperEnforcer("").SetMetadataBlock(context.Background(), domain.DefaultMetadataAddresses); err == nil {
		t.Fatal("want error without helper")
	}
}
