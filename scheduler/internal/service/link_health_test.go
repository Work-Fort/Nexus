// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"errors"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/consensus"
	"github.com/Work-Fort/Nexus/internal/infra/transport"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// fakeRDMAMon answers ProbePorts with whatever ports (or error) the test sets.
type fakeRDMAMon struct {
	mu    sync.Mutex
	ports []rootdomain.RDMAPortInfo
	err   error
}

func (f *fakeRDMAMon) set(ports []rootdomain.RDMAPortInfo, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ports, f.err = ports, err
}

func (f *fakeRDMAMon) ProbePorts(context.Context) ([]rootdomain.RDMAPortInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]rootdomain.RDMAPortInfo(nil), f.ports...), f.err
}

func (*fakeRDMAMon) ProbeBandwidth(context.Context, string, string, time.Duration) (float64, error) {
	return 0, errors.New("not used")
}

func (*fakeRDMAMon) CheckLink(context.Context, rootdomain.RDMADeviceSelector, string, bool) (rootdomain.RDMALinkHealth, error) {
	return rootdomain.RDMALinkHealth{}, errors.New("not used")
}

func f64(v float64) *float64 { return &v }

// "node-a" is this machine; "laptop" is an ephemeral peer linked over one RDMA link.
func linkHealthPairs() []domain.ClusterPair {
	return []domain.ClusterPair{{Machines: [2]string{"node-a", "laptop"}, Links: []domain.ClusterLink{
		{Name: "rdma", Addresses: [2]string{"10.9.0.1", "10.9.0.2"}, RDMANodeGUIDs: [2]string{"aa:01", "cc:01"}, RDMAPCIAddrs: [2]string{"0000:c6:00.5", "0000:65:00.5"}, RDMAGbps: f64(40)},
		{Name: "lan", Addresses: [2]string{"192.0.2.1", "192.0.2.2"}, IPGbps: f64(2.5)},
	}}}
}

type linkHealthEnv struct {
	svc   *Service
	mon   *fakeRDMAMon
	clock *time.Time
}

func newLinkHealthEnv(t *testing.T, extra func(*Deps)) linkHealthEnv {
	t.Helper()
	mon := &fakeRDMAMon{}
	mon.set([]rootdomain.RDMAPortInfo{{IBDev: "usb4_rdma0", Port: 1, State: "PORT_ACTIVE", NodeGUID: "aa:01", PCIAddr: "0000:c6:00.5"}}, nil)
	clock := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	svc := newTestServicePhase62(t, func(d *Deps) {
		d.RDMAMon = mon
		d.Gossip = consensus.NewObservationalStore()
		d.LinkHealthInterval = 10 * time.Second
		if extra != nil {
			extra(d)
		}
	})
	svc.cfg.Policy.Cluster.Links = linkHealthPairs()
	svc.cfg.Now = func() time.Time { return clock }
	return linkHealthEnv{svc: svc, mon: mon, clock: &clock}
}

// publishPeer records an observation for the laptop as if it had arrived through gossip.
func (e linkHealthEnv) publishPeer(t *testing.T, obs domain.NodeRDMAObservation) {
	t.Helper()
	if err := e.svc.nodeCtrl.gossip.Set(domain.RDMALinkHealthKey(obs.Node), obs, obs.ObservedAt.UnixMilli(), obs.Node); err != nil {
		t.Fatal(err)
	}
}

func effectiveLink(t *testing.T, s *Service, name string) domain.ClusterLink {
	t.Helper()
	for _, p := range s.EffectiveClusterLinks(context.Background()) {
		for _, l := range p.Links {
			if l.Name == name {
				return l
			}
		}
	}
	t.Fatalf("no link %q", name)
	return domain.ClusterLink{}
}

func TestLinkHealth_PublishOverlayUndockRedock(t *testing.T) {
	e := newLinkHealthEnv(t, nil)
	ctx := context.Background()
	if _, err := e.svc.PublishRDMALinkHealth(ctx); err != nil {
		t.Fatal(err)
	}
	up := func(at time.Time, state string) domain.NodeRDMAObservation {
		return domain.NodeRDMAObservation{Node: "laptop", ObservedAt: at, Ports: []domain.RDMAPortHealth{{IBDev: "usb4_rdma0", NodeGUID: "cc:01", State: state}}}
	}
	e.publishPeer(t, up(*e.clock, "PORT_ACTIVE"))
	if l := effectiveLink(t, e.svc, "rdma"); l.Health != domain.LinkHealthHealthy || l.HealthSource != domain.LinkHealthFromLive {
		t.Fatalf("docked: %+v", l)
	}

	// undock: the laptop reports its port down
	*e.clock = e.clock.Add(time.Second)
	e.publishPeer(t, up(*e.clock, "PORT_DOWN"))
	if l := effectiveLink(t, e.svc, "rdma"); !l.IsDown() {
		t.Fatalf("undocked: %+v", l)
	}
	// the configuration itself is untouched
	if h := e.svc.cfg.Policy.Cluster.Links[0].Links[0].Health; h != "" {
		t.Fatalf("configured health rewritten to %q", h)
	}

	// redock
	*e.clock = e.clock.Add(time.Second)
	e.publishPeer(t, up(*e.clock, "PORT_ACTIVE"))
	if l := effectiveLink(t, e.svc, "rdma"); l.Health != domain.LinkHealthHealthy {
		t.Fatalf("redocked: %+v", l)
	}

	// the laptop goes quiet: after 4 intervals its links count as down
	*e.clock = e.clock.Add(41 * time.Second)
	if _, err := e.svc.PublishRDMALinkHealth(ctx); err != nil {
		t.Fatal(err)
	}
	if l := effectiveLink(t, e.svc, "rdma"); !l.IsDown() {
		t.Fatalf("stale laptop: %+v", l)
	}

	// this node's own probe fails: published, and its RDMA links go down
	*e.clock = e.clock.Add(time.Second)
	e.mon.set(nil, errors.New("ibv_devinfo: no devices"))
	e.publishPeer(t, up(*e.clock, "PORT_ACTIVE"))
	if _, err := e.svc.PublishRDMALinkHealth(ctx); err == nil {
		t.Fatal("probe error not returned")
	}
	if obs := e.svc.RDMAObservations()["node-a"]; obs.Error == "" {
		t.Fatalf("failed probe not published: %+v", obs)
	}
	if l := effectiveLink(t, e.svc, "rdma"); !l.IsDown() {
		t.Fatalf("own probe failed: %+v", l)
	}

	st := e.svc.NodeStatus(ctx)
	if len(st.ClusterLinks) != 1 || st.ClusterLinks[0].Total == nil || len(st.RDMAObservations) != 2 {
		t.Fatalf("node status links = %+v, observations = %+v", st.ClusterLinks, st.RDMAObservations)
	}
}

func TestLinkHealth_ExchangeGossipWithPeer(t *testing.T) {
	peerStore := consensus.NewObservationalStore()
	peerObs := domain.NodeRDMAObservation{Node: "laptop", ObservedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Ports: []domain.RDMAPortHealth{{NodeGUID: "cc:01", State: "PORT_DOWN"}}}
	if err := peerStore.Set(domain.RDMALinkHealthKey("laptop"), peerObs, peerObs.ObservedAt.UnixMilli(), "laptop"); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(peerStore.Handler())
	defer srv.Close()

	e := newLinkHealthEnv(t, func(d *Deps) {
		d.PeerURLs = map[string]string{"laptop": srv.URL + "/", "gone": "http://127.0.0.1:1"}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	e.svc.LinkHealthRound(ctx)

	if obs, ok := e.svc.RDMAObservations()["laptop"]; !ok || obs.Ports[0].State != "PORT_DOWN" {
		t.Fatalf("peer observation not merged: %+v", e.svc.RDMAObservations())
	}
	if _, ok := rdmaObservations(peerStore)["node-a"]; !ok {
		t.Fatal("own observation not pushed to the peer")
	}
	if l := effectiveLink(t, e.svc, "rdma"); !l.IsDown() {
		t.Fatalf("link with peer port down: %+v", l)
	}
}

// An undocked laptop's primary (USB4) URL is dead: gossip still reaches it over its fallback
// URL through the endpoint pool, and a consensus-only peer (absent from peers.list) is reached too.
func TestLinkHealth_ExchangeGossipFailsOverToFallback(t *testing.T) {
	peerStore := consensus.NewObservationalStore()
	peerObs := domain.NodeRDMAObservation{Node: "laptop", ObservedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Ports: []domain.RDMAPortHealth{{NodeGUID: "cc:01", State: "PORT_DOWN"}}}
	if err := peerStore.Set(domain.RDMALinkHealthKey("laptop"), peerObs, peerObs.ObservedAt.UnixMilli(), "laptop"); err != nil {
		t.Fatal(err)
	}
	fallback := httptest.NewServer(peerStore.Handler())
	defer fallback.Close()
	witnessStore := consensus.NewObservationalStore()
	witness := httptest.NewServer(witnessStore.Handler())
	defer witness.Close()

	dead := "http://127.0.0.1:1"
	pool := transport.NewEndpointPool(map[string][]string{
		"laptop":  {dead, fallback.URL},
		"witness": {witness.URL},
	}, transport.WithProbeTimeout(time.Second))
	e := newLinkHealthEnv(t, func(d *Deps) {
		d.PeerURLs = map[string]string{"laptop": dead}
		d.PeerPool = pool
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := e.svc.PublishRDMALinkHealth(ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.svc.ExchangeGossip(ctx); n != 2 {
		t.Fatalf("reached %d peers, want 2", n)
	}
	if obs, ok := e.svc.RDMAObservations()["laptop"]; !ok || obs.Ports[0].State != "PORT_DOWN" {
		t.Fatalf("laptop observation not merged over the fallback URL: %+v", e.svc.RDMAObservations())
	}
	if _, ok := rdmaObservations(peerStore)["node-a"]; !ok {
		t.Fatal("own observation not pushed over the fallback URL")
	}
	if _, ok := rdmaObservations(witnessStore)["node-a"]; !ok {
		t.Fatal("consensus-only peer not gossiped with")
	}
}

// recordingLauncher records the rank specs of a gang start.
type recordingLauncher struct {
	mu    sync.Mutex
	specs map[string]rootdomain.WorkloadSpec
}

type recordedHandle struct {
	rank int
	id   string
}

func (h recordedHandle) Rank() int  { return h.rank }
func (h recordedHandle) ID() string { return h.id }
func (recordedHandle) Wait(ctx context.Context) (rootdomain.ExitRecord, error) {
	<-ctx.Done()
	return rootdomain.ExitRecord{}, ctx.Err()
}

func (*recordingLauncher) CheckMemory(context.Context, string, int) error { return nil }
func (l *recordingLauncher) StartRank(_ context.Context, machine string, spec rootdomain.WorkloadSpec) (GangRankHandle, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.specs[machine] = spec
	return recordedHandle{id: spec.ID}, nil
}
func (*recordingLauncher) TeardownRank(context.Context, string, string) error { return nil }

func gangInventories() map[string]rootdomain.HostInventory {
	inv := func(path, ibdev, guid, pci string) rootdomain.HostInventory {
		return rootdomain.HostInventory{Devices: map[rootdomain.DeviceClass][]rootdomain.HostDevice{
			rootdomain.DeviceClassGPU: {{Path: "/dev/kfd", Class: rootdomain.DeviceClassGPU, Shared: true}},
			rootdomain.DeviceClassRDMA: {
				{Path: "/dev/infiniband/uverbs9", Class: rootdomain.DeviceClassRDMA, Shared: true, IBDev: "usb4_rdma9", NodeGUID: "ff:ff", PCIAddr: "0000:99:00.0"},
				{Path: path, Class: rootdomain.DeviceClassRDMA, Shared: true, IBDev: ibdev, NodeGUID: guid, PCIAddr: pci},
			},
		}}
	}
	return map[string]rootdomain.HostInventory{
		"node-a": inv("/dev/infiniband/uverbs1", "usb4_rdma1", "aa:01", "0000:c6:00.5"),
		"laptop": inv("/dev/infiniband/uverbs0", "usb4_rdma0", "cc:01", "0000:65:00.5"),
	}
}

func TestStartRDMAGang_AutoWiresTransportFromLiveLinks(t *testing.T) {
	launcher := &recordingLauncher{specs: map[string]rootdomain.WorkloadSpec{}}
	e := newLinkHealthEnv(t, func(d *Deps) {
		d.RDMAGang = &RDMAGangCoordinator{Launcher: launcher, TokenGen: func() (string, error) { return "tok", nil }}
	})
	ctx := context.Background()
	if _, err := e.svc.PublishRDMALinkHealth(ctx); err != nil {
		t.Fatal(err)
	}
	e.publishPeer(t, domain.NodeRDMAObservation{Node: "laptop", ObservedAt: *e.clock, Ports: []domain.RDMAPortHealth{{NodeGUID: "cc:01", State: "PORT_ACTIVE"}}})

	spec := domain.RDMAGangSpec{ID: "tp2", Image: "img", WorldSize: 2, ModelPath: "m.gguf", Ranks: []domain.RDMARankAssignment{
		{Rank: 0, Machine: "node-a", MemoryClaimGiB: 8},
		{Rank: 1, Machine: "laptop", MemoryClaimGiB: 8},
	}}
	active, err := e.svc.StartRDMAGang(ctx, spec, gangInventories())
	if err != nil {
		t.Fatal(err)
	}
	if active.ServeURL != "http://10.9.0.1:8080" {
		t.Fatalf("serve URL = %q", active.ServeURL)
	}
	r1, _ := active.Spec.RankAssignment(1)
	if r1.LinkAddress != "10.9.0.2" || r1.RDMANodeGUID != "cc:01" {
		t.Fatalf("rank 1 = %+v", r1)
	}
	if devs := launcher.specs["laptop"].Devices; devs[len(devs)-1].HostPath != "/dev/infiniband/uverbs0" {
		t.Fatalf("laptop rank devices = %+v, want the link's uverbs0", devs)
	}
	if devs := launcher.specs["node-a"].Devices; devs[len(devs)-1].HostPath != "/dev/infiniband/uverbs1" {
		t.Fatalf("head rank devices = %+v, want the link's uverbs1", devs)
	}
	if err := e.svc.StopRDMAGang(ctx, "tp2"); err != nil {
		t.Fatal(err)
	}

	// undock: the gang cannot be auto-wired, and nothing is started
	*e.clock = e.clock.Add(time.Second)
	e.publishPeer(t, domain.NodeRDMAObservation{Node: "laptop", ObservedAt: *e.clock, Ports: []domain.RDMAPortHealth{{NodeGUID: "cc:01", State: "PORT_DOWN"}}})
	launcher.specs = map[string]rootdomain.WorkloadSpec{}
	if _, err := e.svc.StartRDMAGang(ctx, spec, gangInventories()); !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("undocked gang start err = %v", err)
	}
	if len(launcher.specs) != 0 {
		t.Fatalf("ranks started over a down link: %+v", launcher.specs)
	}

	// explicit overrides still work regardless of live state
	explicit := spec
	explicit.ID = "tp2-explicit"
	explicit.Ranks = []domain.RDMARankAssignment{
		{Rank: 0, Machine: "node-a", MemoryClaimGiB: 8, LinkAddress: "10.9.0.1", RDMANodeGUID: "aa:01"},
		{Rank: 1, Machine: "laptop", MemoryClaimGiB: 8, LinkAddress: "10.9.0.2", RDMAPCIAddr: "0000:65:00.5"},
	}
	if _, err := e.svc.StartRDMAGang(ctx, explicit, gangInventories()); err != nil {
		t.Fatalf("explicit gang: %v", err)
	}
}
