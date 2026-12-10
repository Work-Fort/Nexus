// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"errors"
	"testing"
)

type fakeVIPAnnouncer struct {
	assigns  []string
	garps    []string
	releases []string
}

func (f *fakeVIPAnnouncer) Assign(_ context.Context, iface, cidr string) error {
	f.assigns = append(f.assigns, iface+":"+cidr)
	return nil
}

func (f *fakeVIPAnnouncer) SendGARP(_ context.Context, iface, ip string) error {
	f.garps = append(f.garps, iface+":"+ip)
	return nil
}

func (f *fakeVIPAnnouncer) Release(_ context.Context, iface, cidr string) error {
	f.releases = append(f.releases, iface+":"+cidr)
	return nil
}

func TestVIPManager_VoterAcquireStepDownAndRefuseWitnessNonVoter(t *testing.T) {
	t.Parallel()
	ann := &fakeVIPAnnouncer{}
	mgr := &VIPManager{
		Role:      RoleVoter,
		Interface: "eth0",
		CIDR:      "10.0.0.50/24",
		Announcer: ann,
	}

	if err := mgr.OnLeadershipChange(context.Background(), true); err != nil {
		t.Fatalf("acquire VIP: %v", err)
	}
	if !mgr.Holding() || len(ann.assigns) != 1 || len(ann.garps) != 1 || ann.garps[0] != "eth0:10.0.0.50" {
		t.Fatalf("unexpected VIP acquire state: held=%v assigns=%v garps=%v", mgr.Holding(), ann.assigns, ann.garps)
	}

	if err := mgr.OnLeadershipChange(context.Background(), false); err != nil {
		t.Fatalf("release VIP: %v", err)
	}
	if mgr.Holding() || len(ann.releases) != 1 {
		t.Fatalf("expected VIP release, held=%v releases=%v", mgr.Holding(), ann.releases)
	}

	for _, role := range []NodeRole{RoleWitness, RoleNonVoter} {
		denied := &VIPManager{
			Role:      role,
			Interface: "eth0",
			CIDR:      "10.0.0.50/24",
			Announcer: ann,
		}
		if err := denied.OnLeadershipChange(context.Background(), true); !errors.Is(err, ErrIneligibleLeader) {
			t.Errorf("role %s VIP promote err = %v, want ErrIneligibleLeader", role, err)
		}
	}
}
