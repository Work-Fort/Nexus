// SPDX-License-Identifier: Apache-2.0

package remotedev

import (
	"context"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// fakeNetwork is a domain.Network that records setups and teardowns.
type fakeNetwork struct {
	domain.Network
	info      *domain.NetworkInfo
	err       error
	setup     []string
	teardowns []string
}

func (f *fakeNetwork) Setup(_ context.Context, id string, _ ...domain.SetupOpt) (*domain.NetworkInfo, error) {
	f.setup = append(f.setup, id)
	return f.info, f.err
}

func (f *fakeNetwork) Teardown(_ context.Context, id string) error {
	f.teardowns = append(f.teardowns, id)
	return nil
}

// Each attempt gets its own namespace under its own network id, released
// exactly once; a network without namespaces (networking off) or one that
// hands out the host's namespace fails closed and leaves nothing set up.
func TestNetworkAttemptAllocator(t *testing.T) {
	ok := &fakeNetwork{info: &domain.NetworkInfo{IP: "10.88.0.7", Gateway: "10.88.0.1", NetNSPath: "/run/netns/job-attempt-att-1"}}
	ip, gw, ns, release, err := (&NetworkAttemptAllocator{Net: ok}).AllocateAttempt(context.Background(), "job-1", "att-1")
	if err != nil || ip != "10.88.0.7" || gw != "10.88.0.1" || ns != "/run/netns/job-attempt-att-1" {
		t.Fatalf("allocate = %q %q %q %v", ip, gw, ns, err)
	}
	if len(ok.setup) != 1 || ok.setup[0] != AttemptNetworkID("att-1") {
		t.Fatalf("setup = %v", ok.setup)
	}
	release()
	release()
	if len(ok.teardowns) != 1 || ok.teardowns[0] != AttemptNetworkID("att-1") {
		t.Fatalf("teardowns = %v", ok.teardowns)
	}

	for name, n := range map[string]*fakeNetwork{
		"noop":     {info: &domain.NetworkInfo{}},
		"host ns":  {info: &domain.NetworkInfo{IP: "10.88.0.7", Gateway: "10.88.0.1", NetNSPath: "/proc/1/ns/net"}},
		"no ip":    {info: &domain.NetworkInfo{Gateway: "10.88.0.1", NetNSPath: "/run/netns/x"}},
		"cni down": {err: errors.New("cni down")},
	} {
		if _, _, _, _, err := (&NetworkAttemptAllocator{Net: n}).AllocateAttempt(context.Background(), "job-1", "att-1"); err == nil {
			t.Errorf("%s: allocated", name)
		}
		if n.err == nil && len(n.teardowns) != 1 {
			t.Errorf("%s: teardowns = %v", name, n.teardowns)
		}
	}
	if _, _, _, _, err := (*NetworkAttemptAllocator)(nil).AllocateAttempt(context.Background(), "job-1", "att-1"); err == nil {
		t.Error("nil allocator allocated")
	}
}

// Until the bridge host is wired the lazy preparer fails closed.
func TestLazyAttemptPreparerFailsClosedUnset(t *testing.T) {
	var l LazyAttemptPreparer
	if _, _, err := l.PrepareJobAttempt(context.Background(), "j", "a", "w"); !errors.Is(err, ErrBridgeJobIsolation) {
		t.Fatalf("unset: %v", err)
	}
	if ns := l.AttemptNetNS("j", "a"); ns != "" {
		t.Fatalf("unset netns = %q", ns)
	}
}

// A prepared attempt reports no namespace to join until it has a bridge to
// a device another node owns, and none once it ended.
func TestJobAttemptPreparerNetNSOnlyWithBridges(t *testing.T) {
	h, _, _, _ := newTestBridgeHost(t, "")
	var l LazyAttemptPreparer
	p := &JobAttemptPreparer{Host: h, Network: &fakeAttemptNet{}}
	l.Set(p)
	_, end, err := l.PrepareJobAttempt(context.Background(), "j", "a", "w")
	if err != nil {
		t.Fatal(err)
	}
	if ns := l.AttemptNetNS("j", "a"); ns != "" {
		t.Fatalf("netns without bridges = %q", ns)
	}
	if p.netns["j\x00a"] != "/run/netns/a" {
		t.Fatalf("recorded netns = %v", p.netns)
	}
	end("done")
	if len(p.netns) != 0 {
		t.Fatalf("netns kept after end: %v", p.netns)
	}
}
