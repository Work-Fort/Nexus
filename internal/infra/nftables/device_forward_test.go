// SPDX-License-Identifier: Apache-2.0

package nftables

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestBuildPlanDeviceForwardsWithoutNetworks(t *testing.T) {
	plan, err := BuildPlan(PolicySpec{DeviceForwards: []domain.RemoteDeviceForward{
		{LeaseID: "rdl_b", SrcIP: "10.88.0.7", DstIP: "10.88.0.1", DstPort: 40001},
		{LeaseID: "rdl_a", SrcIP: "10.88.0.5", DstIP: "10.88.0.1", DstPort: 40000},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.InputRules) != 4 {
		t.Fatalf("input rules = %+v", plan.InputRules)
	}
	allow, deny := plan.InputRules[0], plan.InputRules[1]
	if allow.Comment != "device-forward:rdl_a" || allow.SrcCIDR != "10.88.0.5/32" || allow.DstCIDR != "10.88.0.1/32" ||
		allow.Protocol != "tcp" || allow.Port != 40000 || allow.Verdict != VerdictAccept {
		t.Fatalf("allow = %+v", allow)
	}
	if deny.SrcCIDR != "" || deny.DstCIDR != "10.88.0.1/32" || deny.Port != 40000 || deny.Verdict != VerdictDrop {
		t.Fatalf("deny = %+v", deny)
	}
	if plan.InputRules[2].Comment != "device-forward:rdl_b" {
		t.Fatalf("not sorted by lease: %+v", plan.InputRules[2])
	}
}

func TestBuildPlanDeviceForwardsComeFirst(t *testing.T) {
	plan, err := BuildPlan(PolicySpec{
		Networks: []NetworkPolicy{{ID: "n1", Name: "sb", CIDR: "10.90.0.0/24", BridgeName: "nexus-sb", Isolation: domain.NetworkIsolationSandbox}},
		DeviceForwards: []domain.RemoteDeviceForward{
			{LeaseID: "rdl_a", SrcIP: "10.90.0.5", DstIP: "10.90.0.1", DstPort: 40000},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if plan.InputRules[0].Comment != "device-forward:rdl_a" || plan.InputRules[1].Comment != "device-forward-deny:rdl_a" {
		t.Fatalf("device rules must precede the sandbox's host input drop: %+v", plan.InputRules[:2])
	}
	last := plan.InputRules[len(plan.InputRules)-1]
	if last.Verdict != VerdictDrop || last.InIface != "nexus-sb" {
		t.Fatalf("sandbox drop not last: %+v", last)
	}
}

func TestBuildPlanRejectsBadDeviceForwards(t *testing.T) {
	for _, f := range []domain.RemoteDeviceForward{
		{LeaseID: "x", SrcIP: "nope", DstIP: "10.0.0.1", DstPort: 1},
		{LeaseID: "x", SrcIP: "10.0.0.2", DstIP: "::1", DstPort: 1},
		{LeaseID: "x", SrcIP: "10.0.0.2", DstIP: "10.0.0.1", DstPort: 0},
	} {
		if _, err := BuildPlan(PolicySpec{DeviceForwards: []domain.RemoteDeviceForward{f}}); err == nil {
			t.Fatalf("accepted %+v", f)
		}
	}
}

func TestHelperEnforcerKeepsNetworksAndForwardsTogether(t *testing.T) {
	e := NewHelperEnforcer("nexus-nft")
	var applied []PolicySpec
	var fail error
	e.run = func(_ context.Context, payload []byte) error {
		if fail != nil {
			return fail
		}
		var spec PolicySpec
		if err := json.Unmarshal(payload, &spec); err != nil {
			return err
		}
		if _, err := BuildPlan(spec); err != nil {
			return err
		}
		applied = append(applied, spec)
		return nil
	}
	ctx := context.Background()
	net1 := &domain.VirtualNetwork{ID: "n1", Name: "a", CIDR: "10.90.0.0/24", BridgeName: "nexus-a"}
	if err := e.SyncNetworks(ctx, []*domain.VirtualNetwork{net1}, nil, nil); err != nil {
		t.Fatal(err)
	}
	fwd := domain.RemoteDeviceForward{LeaseID: "rdl_1", SrcIP: "10.90.0.5", DstIP: "10.90.0.1", DstPort: 40000}
	if err := e.AllowRemoteDeviceForward(ctx, fwd); err != nil {
		t.Fatal(err)
	}
	last := applied[len(applied)-1]
	if len(last.Networks) != 1 || len(last.DeviceForwards) != 1 {
		t.Fatalf("allow lost state: %+v", last)
	}
	// A later network sync keeps the forward.
	if err := e.SyncNetworks(ctx, []*domain.VirtualNetwork{net1}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if last = applied[len(applied)-1]; len(last.DeviceForwards) != 1 {
		t.Fatalf("sync dropped the forward: %+v", last)
	}
	// A failed apply does not remember the forward.
	fail = errors.New("boom")
	if err := e.AllowRemoteDeviceForward(ctx, domain.RemoteDeviceForward{LeaseID: "rdl_2", SrcIP: "10.90.0.6", DstIP: "10.90.0.1", DstPort: 40001}); err == nil {
		t.Fatal("apply failure not reported")
	}
	fail = nil
	if err := e.RevokeRemoteDeviceForward(ctx, fwd); err != nil {
		t.Fatal(err)
	}
	if last = applied[len(applied)-1]; len(last.DeviceForwards) != 0 || len(last.Networks) != 1 {
		t.Fatalf("revoke: %+v", last)
	}
	n := len(applied)
	if err := e.RevokeRemoteDeviceForward(ctx, fwd); err != nil || len(applied) != n {
		t.Fatal("revoking an unknown forward must not reapply")
	}
}
