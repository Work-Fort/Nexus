// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"errors"
	"testing"
)

func TestPlanPorts_ReuseAllocateFree(t *testing.T) {
	existing := []PublishedPort{{"a", "web", 30005}, {"gone", "web", 30000}, {"b", "web", 40000}}
	wanted := []PublishKey{{"a", "web"}, {"b", "web"}, {"c", "web"}}
	p := PlanPorts(30000, 30009, existing, wanted)
	got := map[PublishKey]int{}
	for _, x := range p.Ports {
		got[x.Key()] = x.HostPort
	}
	if got[PublishKey{"a", "web"}] != 30005 {
		t.Fatalf("a not kept: %+v", p)
	}
	// b's port is out of range: freed and reallocated; c gets the next free.
	if got[PublishKey{"b", "web"}] != 30000 || got[PublishKey{"c", "web"}] != 30001 {
		t.Fatalf("ports = %+v", got)
	}
	if len(p.Removed) != 2 || len(p.Added) != 2 || len(p.Full) != 0 {
		t.Fatalf("plan = %+v", p)
	}
}

func TestPlanPorts_Full(t *testing.T) {
	p := PlanPorts(30000, 30001, nil, []PublishKey{{"a", "x"}, {"b", "x"}, {"c", "x"}})
	if len(p.Ports) != 2 || len(p.Full) != 1 || p.Full[0] != (PublishKey{"c", "x"}) {
		t.Fatalf("plan = %+v", p)
	}
}

func TestPublishSettings_Validate(t *testing.T) {
	ok := PublishSettings{Addresses: []string{"192.0.2.10", "2001:db8::10"}, PortMin: 30000, PortMax: 30100, AllowedSources: []string{"198.51.100.0/24", "2001:db8:1::7"}}
	if err := ok.Validate("192.0.2.10:8377"); err != nil {
		t.Fatal(err)
	}
	if err := ok.Validate("[2001:db8::10]:8377"); err != nil {
		t.Fatal(err)
	}
	if err := (PublishSettings{}).Validate(""); err != nil {
		t.Fatalf("empty settings (off) must validate: %v", err)
	}
	bad := []struct {
		name string
		s    PublishSettings
		adv  string
	}{
		{"unspecified v4", PublishSettings{Addresses: []string{"0.0.0.0"}, PortMin: 1, PortMax: 2}, "0.0.0.0:1"},
		{"unspecified v6", PublishSettings{Addresses: []string{"::"}, PortMin: 1, PortMax: 2}, "[::]:1"},
		{"not an ip", PublishSettings{Addresses: []string{"eth0"}, PortMin: 1, PortMax: 2}, "192.0.2.10:1"},
		{"range", PublishSettings{Addresses: []string{"192.0.2.10"}, PortMin: 9, PortMax: 2}, "192.0.2.10:1"},
		{"source", PublishSettings{Addresses: []string{"192.0.2.10"}, PortMin: 1, PortMax: 2, AllowedSources: []string{"x"}}, "192.0.2.10:1"},
		{"advertised not published", ok, "192.0.2.11:8377"},
		{"no advertised", ok, ""},
	}
	for _, c := range bad {
		if err := c.s.Validate(c.adv); !errors.Is(err, ErrValidation) {
			t.Errorf("%s: err = %v", c.name, err)
		}
	}
}

func TestPublishable(t *testing.T) {
	cases := []struct {
		e    VMEndpoint
		want bool
	}{
		{VMEndpoint{Protocol: "http", Roles: []string{"metrics"}}, false},
		{VMEndpoint{Protocol: "http", Roles: []string{"metrics", "ui"}}, true},
		{VMEndpoint{Protocol: "http", Roles: []string{"preview"}}, false},
		{VMEndpoint{Protocol: "https", Roles: []string{"metrics", "preview"}}, false},
		{VMEndpoint{Protocol: "http", Roles: []string{"http", "preview"}}, true},
		{VMEndpoint{Protocol: "http"}, true},
		{VMEndpoint{Protocol: "tcp"}, true},
		{VMEndpoint{Protocol: "udp", Roles: []string{"ui"}}, false},
	}
	for _, c := range cases {
		if Publishable(c.e) != c.want {
			t.Errorf("Publishable(%+v) = %v", c.e, !c.want)
		}
	}
}
