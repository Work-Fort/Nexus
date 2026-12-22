// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestIsBypassNetworkDriver(t *testing.T) {
	for _, d := range []string{"macvlan", "IPVLAN", " MacVlan "} {
		if !IsBypassNetworkDriver(d) {
			t.Errorf("%q: want bypass", d)
		}
	}
	for _, d := range []string{"", "bridge", "host", "macvtap0"} {
		if IsBypassNetworkDriver(d) {
			t.Errorf("%q: want not bypass", d)
		}
	}
}

func TestCheckNetworkDriverAllowed(t *testing.T) {
	if err := CheckNetworkDriverAllowed(false, "macvlan", "engine", "e"); err != nil {
		t.Fatalf("non-cloud node: %v", err)
	}
	if err := CheckNetworkDriverAllowed(true, "bridge", "engine", "e"); err != nil {
		t.Fatalf("bridge: %v", err)
	}
	err := CheckNetworkDriverAllowed(true, "IPVLAN", "engine", "web")
	if !errors.Is(err, ErrBypassNetworkOnCloudNode) || !errors.Is(err, ErrValidation) {
		t.Fatalf("want bypass+validation, got %v", err)
	}
	if !strings.Contains(err.Error(), `engine "web"`) || !strings.Contains(err.Error(), "ipvlan") {
		t.Fatalf("error does not name the workload: %v", err)
	}
}

type fakeBypassLister struct {
	nets []BypassNetwork
	err  error
}

func (f fakeBypassLister) BypassNetworks(context.Context) ([]BypassNetwork, error) {
	return f.nets, f.err
}

func TestCheckNoBypassNetworks(t *testing.T) {
	ctx := context.Background()
	if err := CheckNoBypassNetworks(ctx); err != nil {
		t.Fatalf("no listers: %v", err)
	}
	if err := CheckNoBypassNetworks(ctx, fakeBypassLister{}, nil); err != nil {
		t.Fatalf("empty: %v", err)
	}
	err := CheckNoBypassNetworks(ctx,
		fakeBypassLister{nets: []BypassNetwork{{Name: "mv0", Driver: "macvlan", Source: "netlink"}}},
		fakeBypassLister{nets: []BypassNetwork{{Name: "lan", Driver: "ipvlan", Source: "podman"}}},
	)
	if !errors.Is(err, ErrBypassNetworkOnCloudNode) || !errors.Is(err, ErrValidation) {
		t.Fatalf("want bypass+validation, got %v", err)
	}
	for _, want := range []string{`"mv0"`, `"lan"`, "macvlan", "ipvlan"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %s: %v", want, err)
		}
	}
	boom := errors.New("boom")
	if err := CheckNoBypassNetworks(ctx, fakeBypassLister{err: boom}); !errors.Is(err, boom) {
		t.Fatalf("want lister error, got %v", err)
	}
}
