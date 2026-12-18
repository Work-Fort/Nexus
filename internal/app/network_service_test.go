// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

type fakeNetStore struct {
	mu   sync.Mutex
	nets map[string]*domain.VirtualNetwork
	vms  *mockStore
}

func newFakeNetStore(vms *mockStore) *fakeNetStore {
	return &fakeNetStore{
		nets: make(map[string]*domain.VirtualNetwork),
		vms:  vms,
	}
}

func (f *fakeNetStore) CreateNetwork(_ context.Context, n *domain.VirtualNetwork) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ex := range f.nets {
		if ex.Name == n.Name {
			return domain.ErrAlreadyExists
		}
	}
	cp := *n
	f.nets[n.ID] = &cp
	return nil
}

func (f *fakeNetStore) GetNetwork(_ context.Context, id string) (*domain.VirtualNetwork, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.nets[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *n
	return &cp, nil
}

func (f *fakeNetStore) GetNetworkByName(_ context.Context, name string) (*domain.VirtualNetwork, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range f.nets {
		if n.Name == name {
			cp := *n
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (f *fakeNetStore) ResolveNetwork(_ context.Context, ref string) (*domain.VirtualNetwork, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if n, ok := f.nets[ref]; ok {
		cp := *n
		return &cp, nil
	}
	for _, n := range f.nets {
		if n.Name == ref {
			cp := *n
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (f *fakeNetStore) ListNetworks(_ context.Context) ([]*domain.VirtualNetwork, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*domain.VirtualNetwork, 0, len(f.nets))
	for _, n := range f.nets {
		cp := *n
		out = append(out, &cp)
	}
	return out, nil
}

func (f *fakeNetStore) UpdateNetworkPolicy(_ context.Context, id string, iso domain.NetworkIsolationMode, vpnExpose bool, rules []domain.FirewallRule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.nets[id]
	if !ok {
		return domain.ErrNotFound
	}
	n.Isolation = iso
	n.VPNExpose = vpnExpose
	n.FirewallRules = append([]domain.FirewallRule(nil), rules...)
	return nil
}

func (f *fakeNetStore) DeleteNetwork(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.nets[id]; !ok {
		return domain.ErrNotFound
	}
	delete(f.nets, id)
	return nil
}

func (f *fakeNetStore) CountVMsInNetwork(ctx context.Context, networkID string) (int, error) {
	vms, err := f.vms.List(ctx, domain.VMFilter{})
	if err != nil {
		return 0, err
	}
	count := 0
	for _, vm := range vms {
		if vm.NetworkID == networkID {
			count++
		}
	}
	return count, nil
}

type fakeNetworkDriver struct {
	mu             sync.Mutex
	lastCfg        domain.SetupConfig
	teardown       []string
	deletedBridges []string
}

func (d *fakeNetworkDriver) Setup(_ context.Context, id string, opts ...domain.SetupOpt) (*domain.NetworkInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var cfg domain.SetupConfig
	for _, o := range opts {
		o(&cfg)
	}
	d.lastCfg = cfg
	return &domain.NetworkInfo{IP: "10.89.1.10", Gateway: "10.89.1.1", NetNSPath: "/tmp/netns/" + id}, nil
}
func (d *fakeNetworkDriver) Teardown(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.teardown = append(d.teardown, id)
	return nil
}
func (d *fakeNetworkDriver) DeleteBridge(_ context.Context, bridgeName, subnet string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.deletedBridges = append(d.deletedBridges, bridgeName+"|"+subnet)
	return nil
}
func (d *fakeNetworkDriver) ResetNetwork(context.Context) error                 { return nil }
func (d *fakeNetworkDriver) EnsureForwarding(_ context.Context, _ string) error { return nil }
func (d *fakeNetworkDriver) ConfigChanged() bool                                { return false }
func (d *fakeNetworkDriver) SaveConfigHash() error                              { return nil }

type fakeFirewall struct {
	syncCalls int
	lastNets  int
	lastVPNs  []string
	err       error
}

func (f *fakeFirewall) SyncNetworks(_ context.Context, nets []*domain.VirtualNetwork, _ []*domain.VM, vpns []string) error {
	f.syncCalls++
	f.lastNets = len(nets)
	f.lastVPNs = append([]string(nil), vpns...)
	return f.err
}
func (f *fakeFirewall) Teardown(context.Context) error { return nil }

type fakeVPN struct {
	advertised []string
	withdrawn  []string
}

func (v *fakeVPN) Name() string { return "tailscale" }
func (v *fakeVPN) Status(context.Context) (*domain.VPNStatus, error) {
	return &domain.VPNStatus{Provider: "tailscale", Connected: true, Interface: "tailscale0", NodeIP: "100.64.0.1"}, nil
}
func (v *fakeVPN) AdvertiseRoutes(_ context.Context, cidrs []string) error {
	v.advertised = append(v.advertised, cidrs...)
	return nil
}
func (v *fakeVPN) WithdrawRoutes(_ context.Context, cidrs []string) error {
	v.withdrawn = append(v.withdrawn, cidrs...)
	return nil
}
func (v *fakeVPN) Interfaces(context.Context) ([]string, error) {
	return []string{"tailscale0"}, nil
}

func TestVMService_VirtualNetworksAndVPN(t *testing.T) {
	ctx := context.Background()
	vmStore := newMockStore()
	netStore := newFakeNetStore(vmStore)
	netDriver := &fakeNetworkDriver{}
	fw := &fakeFirewall{}
	vpnProv := &fakeVPN{}
	dnsMgr := newMockDNS()

	svc := app.NewVMService(vmStore, newMockRuntime(), netDriver,
		app.WithNetworkStore(netStore),
		app.WithFirewall(fw),
		app.WithVPN(vpnProv),
		app.WithDNS(dnsMgr),
	)

	n1, err := svc.CreateNetwork(ctx, domain.CreateNetworkParams{
		Name:      "alpha",
		CIDR:      "10.89.1.0/24",
		VPNExpose: true,
		FirewallRules: []domain.FirewallRule{
			{Direction: domain.FirewallDirectionIngress, Action: domain.FirewallActionAllow, Protocol: domain.FirewallProtocolTCP, Port: 443, CIDR: "100.64.0.0/10", Priority: 10},
		},
	})
	if err != nil {
		t.Fatalf("CreateNetwork(alpha): %v", err)
	}
	if n1.Gateway != "10.89.1.1" || n1.Isolation != domain.NetworkIsolationVPC {
		t.Fatalf("unexpected network: %+v", n1)
	}
	if !slices.Equal(vpnProv.advertised, []string{"10.89.1.0/24"}) {
		t.Fatalf("advertised routes = %v", vpnProv.advertised)
	}
	if fw.syncCalls != 1 || fw.lastNets != 1 || !slices.Equal(fw.lastVPNs, []string{"tailscale0"}) {
		t.Fatalf("unexpected firewall state: %+v", fw)
	}

	// Overlapping CIDR must be rejected.
	if _, err := svc.CreateNetwork(ctx, domain.CreateNetworkParams{
		Name: "overlap",
		CIDR: "10.89.1.128/25",
	}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("overlapping CIDR err = %v, want ErrValidation", err)
	}

	// Create VM attached to network alpha by name.
	vm, err := svc.CreateVM(ctx, domain.CreateVMParams{
		Name:      "app-1",
		NetworkID: "alpha",
	})
	if err != nil {
		t.Fatalf("CreateVM in VPC: %v", err)
	}
	if vm.NetworkID != n1.ID {
		t.Fatalf("vm.NetworkID = %q, want %q", vm.NetworkID, n1.ID)
	}
	if netDriver.lastCfg.BridgeName != n1.BridgeName || netDriver.lastCfg.Subnet != n1.CIDR {
		t.Fatalf("Setup opts = %+v, want bridge=%s subnet=%s", netDriver.lastCfg, n1.BridgeName, n1.CIDR)
	}

	// Deleting a network with attached VM must return ErrNetworkInUse.
	if err := svc.DeleteNetwork(ctx, n1.ID); !errors.Is(err, domain.ErrNetworkInUse) {
		t.Fatalf("DeleteNetwork while in use err = %v, want ErrNetworkInUse", err)
	}

	// Flipping VPNExpose off should withdraw routes and reconcile firewall.
	updated, err := svc.UpdateNetworkPolicy(ctx, "alpha", domain.UpdateNetworkPolicyParams{
		Isolation: domain.NetworkIsolationStrict,
		VPNExpose: false,
	})
	if err != nil {
		t.Fatalf("UpdateNetworkPolicy: %v", err)
	}
	if updated.Isolation != domain.NetworkIsolationStrict || updated.VPNExpose {
		t.Fatalf("unexpected updated policy: %+v", updated)
	}
	if !slices.Equal(vpnProv.withdrawn, []string{"10.89.1.0/24"}) {
		t.Fatalf("withdrawn routes = %v", vpnProv.withdrawn)
	}

	// Check VPNStatus delegation.
	st, err := svc.VPNStatus(ctx)
	if err != nil || !st.Connected || st.Provider != "tailscale" {
		t.Fatalf("VPNStatus = (%+v, %v)", st, err)
	}

	// Delete VM then delete network.
	if err := svc.DeleteVM(ctx, vm.ID); err != nil {
		t.Fatalf("DeleteVM: %v", err)
	}
	if err := svc.DeleteNetwork(ctx, n1.ID); err != nil {
		t.Fatalf("DeleteNetwork: %v", err)
	}
	if want := []string{n1.BridgeName + "|" + n1.CIDR}; !slices.Equal(netDriver.deletedBridges, want) {
		t.Fatalf("deletedBridges = %v, want %v", netDriver.deletedBridges, want)
	}
	if want := []string{n1.Gateway}; !slices.Equal(dnsMgr.removedGateways, want) {
		t.Fatalf("removedGateways = %v, want %v", dnsMgr.removedGateways, want)
	}
}

func TestVMService_NetworkFirewallProtocolNormalization(t *testing.T) {
	ctx := context.Background()
	vmStore := newMockStore()
	netStore := newFakeNetStore(vmStore)
	svc := app.NewVMService(vmStore, newMockRuntime(), &fakeNetworkDriver{},
		app.WithNetworkStore(netStore),
		app.WithFirewall(&fakeFirewall{}),
	)

	n, err := svc.CreateNetwork(ctx, domain.CreateNetworkParams{
		Name: "proto",
		CIDR: "10.89.7.0/24",
		FirewallRules: []domain.FirewallRule{
			{Direction: domain.FirewallDirectionEgress, Action: domain.FirewallActionDeny, Protocol: "all", CIDR: "10.89.7.1/32"},
			{Direction: domain.FirewallDirectionEgress, Action: domain.FirewallActionDeny, Protocol: " ALL ", CIDR: "10.89.7.2/32"},
			{Direction: domain.FirewallDirectionEgress, Action: domain.FirewallActionAllow, Protocol: "", CIDR: "10.89.7.3/32"},
			{Direction: domain.FirewallDirectionEgress, Action: domain.FirewallActionAllow, Protocol: "TCP", Port: 22, CIDR: "10.89.7.4/32"},
		},
	})
	if err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	want := []domain.FirewallProtocol{domain.FirewallProtocolAny, domain.FirewallProtocolAny, domain.FirewallProtocolAny, domain.FirewallProtocolTCP}
	for i, r := range n.FirewallRules {
		if r.Protocol != want[i] {
			t.Fatalf("rule %d protocol = %q, want %q", i, r.Protocol, want[i])
		}
	}

	_, err = svc.CreateNetwork(ctx, domain.CreateNetworkParams{
		Name: "badproto",
		CIDR: "10.89.8.0/24",
		FirewallRules: []domain.FirewallRule{
			{Direction: domain.FirewallDirectionEgress, Action: domain.FirewallActionDeny, Protocol: "sctp"},
		},
	})
	if !errors.Is(err, domain.ErrValidation) || !strings.Contains(err.Error(), "must be any, tcp, udp, or icmp") {
		t.Fatalf("invalid protocol err = %v, want ErrValidation listing allowed values", err)
	}
}

type countingNetSyncer struct {
	fakeClusterSyncer
	networkSyncs int
}

func (c *countingNetSyncer) SyncNetwork(_ context.Context, _ *domain.VirtualNetwork) error {
	c.networkSyncs++
	return nil
}

const nftDiag = "nexus-nft: apply: flush inet nexus nftables table: netlink receive: recvmsg: no buffer space available"

func TestVMService_CreateNetworkReconcileFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	vmStore := newMockStore()
	netStore := newFakeNetStore(vmStore)
	fw := &fakeFirewall{err: errors.New(nftDiag)}
	vpnProv := &fakeVPN{}
	syncer := &countingNetSyncer{}
	svc := app.NewVMService(vmStore, newMockRuntime(), &fakeNetworkDriver{},
		app.WithNetworkStore(netStore),
		app.WithFirewall(fw),
		app.WithVPN(vpnProv),
	)
	svc.SetClusterSync(syncer, "node-a")

	n, err := svc.CreateNetwork(ctx, domain.CreateNetworkParams{
		Name:      "alpha",
		CIDR:      "10.89.1.0/24",
		VPNExpose: true,
	})
	if n != nil {
		t.Fatalf("CreateNetwork returned network %+v on failure", n)
	}
	if !errors.Is(err, domain.ErrRuntimeFailed) {
		t.Fatalf("CreateNetwork err = %v, want ErrRuntimeFailed", err)
	}
	if !strings.Contains(err.Error(), nftDiag) || !strings.Contains(err.Error(), "reconcile firewall") {
		t.Fatalf("CreateNetwork err = %q, want underlying diagnostic preserved", err)
	}
	if nets, _ := netStore.ListNetworks(ctx); len(nets) != 0 {
		t.Fatalf("network left in store after rollback: %+v", nets)
	}
	if !slices.Equal(vpnProv.advertised, []string{"10.89.1.0/24"}) || !slices.Equal(vpnProv.withdrawn, []string{"10.89.1.0/24"}) {
		t.Fatalf("vpn advertised=%v withdrawn=%v, want route advertised then withdrawn", vpnProv.advertised, vpnProv.withdrawn)
	}
	if syncer.networkSyncs != 0 {
		t.Fatalf("cluster network syncs = %d, want 0", syncer.networkSyncs)
	}

	// The same name and CIDR must be reusable once the firewall recovers.
	fw.err = nil
	if _, err := svc.CreateNetwork(ctx, domain.CreateNetworkParams{Name: "alpha", CIDR: "10.89.1.0/24"}); err != nil {
		t.Fatalf("CreateNetwork after recovery: %v", err)
	}
	if syncer.networkSyncs != 1 {
		t.Fatalf("cluster network syncs = %d, want 1", syncer.networkSyncs)
	}
}

func TestVMService_UpdateNetworkPolicyReconcileFailureRestores(t *testing.T) {
	ctx := context.Background()
	vmStore := newMockStore()
	netStore := newFakeNetStore(vmStore)
	fw := &fakeFirewall{}
	vpnProv := &fakeVPN{}
	syncer := &countingNetSyncer{}
	svc := app.NewVMService(vmStore, newMockRuntime(), &fakeNetworkDriver{},
		app.WithNetworkStore(netStore),
		app.WithFirewall(fw),
		app.WithVPN(vpnProv),
	)
	svc.SetClusterSync(syncer, "node-a")

	origRules := []domain.FirewallRule{
		{ID: "keep", Direction: domain.FirewallDirectionIngress, Action: domain.FirewallActionAllow, Protocol: domain.FirewallProtocolTCP, Port: 443, CIDR: "100.64.0.0/10"},
	}
	exposed, err := svc.CreateNetwork(ctx, domain.CreateNetworkParams{
		Name: "exposed", CIDR: "10.89.1.0/24", VPNExpose: true, FirewallRules: origRules,
	})
	if err != nil {
		t.Fatalf("CreateNetwork(exposed): %v", err)
	}
	private, err := svc.CreateNetwork(ctx, domain.CreateNetworkParams{
		Name: "private", CIDR: "10.89.2.0/24",
	})
	if err != nil {
		t.Fatalf("CreateNetwork(private): %v", err)
	}
	vpnProv.advertised, vpnProv.withdrawn = nil, nil
	syncsBefore := syncer.networkSyncs

	fw.err = errors.New(nftDiag)

	// Un-exposing must be reverted by re-advertising.
	_, err = svc.UpdateNetworkPolicy(ctx, exposed.ID, domain.UpdateNetworkPolicyParams{
		Isolation: domain.NetworkIsolationStrict,
		VPNExpose: false,
		FirewallRules: []domain.FirewallRule{
			{Direction: domain.FirewallDirectionEgress, Action: domain.FirewallActionDeny, Protocol: domain.FirewallProtocolAny, CIDR: "10.0.0.0/8"},
		},
	})
	if !errors.Is(err, domain.ErrRuntimeFailed) || !strings.Contains(err.Error(), nftDiag) {
		t.Fatalf("UpdateNetworkPolicy err = %v, want ErrRuntimeFailed with diagnostic", err)
	}
	got, _ := netStore.GetNetwork(ctx, exposed.ID)
	if got.Isolation != domain.NetworkIsolationVPC || !got.VPNExpose || len(got.FirewallRules) != 1 || got.FirewallRules[0].ID != "keep" {
		t.Fatalf("policy not restored: %+v", got)
	}
	if !slices.Equal(vpnProv.withdrawn, []string{"10.89.1.0/24"}) || !slices.Equal(vpnProv.advertised, []string{"10.89.1.0/24"}) {
		t.Fatalf("vpn withdrawn=%v advertised=%v, want withdraw then re-advertise", vpnProv.withdrawn, vpnProv.advertised)
	}

	// Exposing must be reverted by withdrawing.
	vpnProv.advertised, vpnProv.withdrawn = nil, nil
	_, err = svc.UpdateNetworkPolicy(ctx, private.ID, domain.UpdateNetworkPolicyParams{
		Isolation: domain.NetworkIsolationStrict,
		VPNExpose: true,
	})
	if !errors.Is(err, domain.ErrRuntimeFailed) || !strings.Contains(err.Error(), nftDiag) {
		t.Fatalf("UpdateNetworkPolicy err = %v, want ErrRuntimeFailed with diagnostic", err)
	}
	got, _ = netStore.GetNetwork(ctx, private.ID)
	if got.Isolation != domain.NetworkIsolationVPC || got.VPNExpose || len(got.FirewallRules) != 0 {
		t.Fatalf("policy not restored: %+v", got)
	}
	if !slices.Equal(vpnProv.advertised, []string{"10.89.2.0/24"}) || !slices.Equal(vpnProv.withdrawn, []string{"10.89.2.0/24"}) {
		t.Fatalf("vpn advertised=%v withdrawn=%v, want advertise then withdraw", vpnProv.advertised, vpnProv.withdrawn)
	}

	if syncer.networkSyncs != syncsBefore {
		t.Fatalf("cluster network syncs = %d, want %d (no sync on failure)", syncer.networkSyncs, syncsBefore)
	}
}
