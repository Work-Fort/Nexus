// SPDX-License-Identifier: Apache-2.0

package nftables

import (
	"context"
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
