// SPDX-License-Identifier: Apache-2.0

package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
)

type httpMockNetStore struct {
	mu   sync.Mutex
	nets map[string]*domain.VirtualNetwork
}

func (m *httpMockNetStore) CreateNetwork(_ context.Context, n *domain.VirtualNetwork) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *n
	m.nets[n.ID] = &cp
	return nil
}

func (m *httpMockNetStore) GetNetwork(_ context.Context, id string) (*domain.VirtualNetwork, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nets[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *n
	return &cp, nil
}

func (m *httpMockNetStore) GetNetworkByName(_ context.Context, name string) (*domain.VirtualNetwork, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, n := range m.nets {
		if n.Name == name {
			cp := *n
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (m *httpMockNetStore) ResolveNetwork(_ context.Context, ref string) (*domain.VirtualNetwork, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n, ok := m.nets[ref]; ok {
		cp := *n
		return &cp, nil
	}
	for _, n := range m.nets {
		if n.Name == ref {
			cp := *n
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (m *httpMockNetStore) ListNetworks(_ context.Context) ([]*domain.VirtualNetwork, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*domain.VirtualNetwork, 0, len(m.nets))
	for _, n := range m.nets {
		cp := *n
		out = append(out, &cp)
	}
	return out, nil
}

func (m *httpMockNetStore) UpdateNetworkPolicy(_ context.Context, id string, iso domain.NetworkIsolationMode, vpnExpose bool, rules []domain.FirewallRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nets[id]
	if !ok {
		return domain.ErrNotFound
	}
	n.Isolation = iso
	n.VPNExpose = vpnExpose
	n.FirewallRules = append([]domain.FirewallRule(nil), rules...)
	return nil
}

func (m *httpMockNetStore) DeleteNetwork(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nets[id]; !ok {
		return domain.ErrNotFound
	}
	delete(m.nets, id)
	return nil
}

func (m *httpMockNetStore) CountVMsInNetwork(context.Context, string) (int, error) { return 0, nil }

type httpMockVPN struct{}

func (httpMockVPN) Name() string { return "tailscale" }
func (httpMockVPN) Status(context.Context) (*domain.VPNStatus, error) {
	return &domain.VPNStatus{Provider: "tailscale", Connected: true, Interface: "tailscale0", NodeIP: "100.64.0.7"}, nil
}
func (httpMockVPN) AdvertiseRoutes(context.Context, []string) error { return nil }
func (httpMockVPN) WithdrawRoutes(context.Context, []string) error  { return nil }
func (httpMockVPN) Interfaces(context.Context) ([]string, error)    { return []string{"tailscale0"}, nil }

func TestVirtualNetworkAndVPNEndpoints(t *testing.T) {
	store := newMockStore()
	netStore := &httpMockNetStore{nets: make(map[string]*domain.VirtualNetwork)}
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithNetworkStore(netStore),
		app.WithVPN(httpMockVPN{}),
	)
	health := app.NewHealthService()
	health.Start(context.Background())
	mux := http.NewServeMux()
	httpapi.RegisterVMRoutes(mux, svc, health)

	rec := doRequest(mux, http.MethodPost, "/v1/networks", map[string]any{
		"name":       "vpc-test",
		"cidr":       "10.89.10.0/24",
		"vpn_expose": true,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/networks = %d: %s", rec.Code, rec.Body.String())
	}

	var created struct {
		ID        string `json:"id"`
		Gateway   string `json:"gateway"`
		Isolation string `json:"isolation"`
		VPNExpose bool   `json:"vpn_expose"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Gateway != "10.89.10.1" || created.Isolation != "vpc" || !created.VPNExpose {
		t.Fatalf("unexpected created network response: %+v", created)
	}

	listRec := doRequest(mux, http.MethodGet, "/v1/networks", nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/networks = %d", listRec.Code)
	}

	policyRec := doRequest(mux, http.MethodPut, "/v1/networks/"+created.ID+"/policy", map[string]any{
		"isolation":  "strict",
		"vpn_expose": false,
		"firewall_rules": []map[string]any{
			{"direction": "ingress", "action": "allow", "protocol": "tcp", "port": 443, "priority": 10},
		},
	})
	if policyRec.Code != http.StatusOK {
		t.Fatalf("PUT /v1/networks/{id}/policy = %d: %s", policyRec.Code, policyRec.Body.String())
	}

	vpnRec := doRequest(mux, http.MethodGet, "/v1/vpn/status", nil)
	if vpnRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/vpn/status = %d: %s", vpnRec.Code, vpnRec.Body.String())
	}
	var vst domain.VPNStatus
	if err := json.Unmarshal(vpnRec.Body.Bytes(), &vst); err != nil || !vst.Connected || vst.Provider != "tailscale" {
		t.Fatalf("GET /v1/vpn/status body = %+v, err = %v", vst, err)
	}

	delRec := doRequest(mux, http.MethodDelete, "/v1/networks/"+created.ID, nil)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /v1/networks/{id} = %d: %s", delRec.Code, delRec.Body.String())
	}
}
