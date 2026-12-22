// SPDX-License-Identifier: Apache-2.0

package brokernet

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"reflect"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestNetlinkListerReportsBypassLinks(t *testing.T) {
	attrs := func(n string) netlink.LinkAttrs { return netlink.LinkAttrs{Name: n} }
	l := &NetlinkLister{List: func() ([]netlink.Link, error) {
		return []netlink.Link{
			&netlink.Device{LinkAttrs: attrs("lo")},
			&netlink.Bridge{LinkAttrs: attrs("nexus0")},
			&netlink.Macvlan{LinkAttrs: attrs("mv0")},
			&netlink.Macvtap{Macvlan: netlink.Macvlan{LinkAttrs: attrs("mvt0")}},
			&netlink.IPVlan{LinkAttrs: attrs("ipv0")},
			&netlink.IPVtap{IPVlan: netlink.IPVlan{LinkAttrs: attrs("ipvt0")}},
			&netlink.Veth{LinkAttrs: attrs("veth0")},
		}, nil
	}}
	got, err := l.BypassNetworks(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []domain.BypassNetwork{
		{Name: "ipv0", Driver: "ipvlan", Source: SourceNetlink},
		{Name: "ipvt0", Driver: "ipvtap", Source: SourceNetlink},
		{Name: "mv0", Driver: "macvlan", Source: SourceNetlink},
		{Name: "mvt0", Driver: "macvtap", Source: SourceNetlink},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if err := domain.CheckNoBypassNetworks(context.Background(), l); !errors.Is(err, domain.ErrBypassNetworkOnCloudNode) {
		t.Fatalf("want broker refusal, got %v", err)
	}
}

func TestNetlinkListerError(t *testing.T) {
	boom := errors.New("boom")
	l := &NetlinkLister{List: func() ([]netlink.Link, error) { return nil, boom }}
	if _, err := l.BypassNetworks(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("want boom, got %v", err)
	}
}

func found(string) (string, error) { return "/usr/bin/podman", nil }

func TestPodmanListerFiltersDrivers(t *testing.T) {
	var gotArgs []string
	l := &PodmanLister{LookPath: found, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		gotArgs = append([]string{name}, args...)
		return []byte(`[{"name":"podman","driver":"bridge"},{"name":"lan","driver":"macvlan"},{"name":"l3","driver":"IPVLAN"}]`), nil
	}}
	got, err := l.BypassNetworks(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/usr/bin/podman", "network", "ls", "--format", "json"}; !reflect.DeepEqual(gotArgs, want) {
		t.Fatalf("args %v, want %v", gotArgs, want)
	}
	want := []domain.BypassNetwork{
		{Name: "l3", Driver: "ipvlan", Source: SourcePodman},
		{Name: "lan", Driver: "macvlan", Source: SourcePodman},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	m, err := l.BypassNetworkDrivers(context.Background())
	if err != nil || !reflect.DeepEqual(m, map[string]string{"l3": "ipvlan", "lan": "macvlan"}) {
		t.Fatalf("drivers %v, %v", m, err)
	}
}

func TestPodmanListerEmptyOutput(t *testing.T) {
	for _, out := range []string{"", "null", "[]"} {
		l := &PodmanLister{LookPath: found, Run: func(context.Context, string, ...string) ([]byte, error) { return []byte(out), nil }}
		got, err := l.BypassNetworks(context.Background())
		if err != nil || len(got) != 0 {
			t.Fatalf("%q: got %v, %v", out, got, err)
		}
	}
}

func TestPodmanListerMissingBinary(t *testing.T) {
	l := &PodmanLister{
		LookPath: func(string) (string, error) { return "", fmt.Errorf("lookup: %w", exec.ErrNotFound) },
		Run: func(context.Context, string, ...string) ([]byte, error) {
			t.Fatal("must not run")
			return nil, nil
		},
	}
	got, err := l.BypassNetworks(context.Background())
	if err != nil || got != nil {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestPodmanListerErrors(t *testing.T) {
	boom := errors.New("boom")
	l := &PodmanLister{LookPath: found, Run: func(context.Context, string, ...string) ([]byte, error) { return nil, boom }}
	if _, err := l.BypassNetworks(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("want boom, got %v", err)
	}
	l.Run = func(context.Context, string, ...string) ([]byte, error) { return []byte("{not json"), nil }
	if _, err := l.BypassNetworks(context.Background()); err == nil {
		t.Fatal("want parse error")
	}
}
