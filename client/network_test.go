// SPDX-License-Identifier: Apache-2.0
package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientNetworkAndVPN(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/networks":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(VirtualNetwork{ID: "net-1", Name: "alpha", CIDR: "10.89.1.0/24", Isolation: "vpc"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/networks":
			_ = json.NewEncoder(w).Encode([]VirtualNetwork{{ID: "net-1", Name: "alpha", CIDR: "10.89.1.0/24"}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/networks/alpha":
			_ = json.NewEncoder(w).Encode(VirtualNetwork{ID: "net-1", Name: "alpha", CIDR: "10.89.1.0/24"})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/networks/alpha/policy":
			_ = json.NewEncoder(w).Encode(VirtualNetwork{ID: "net-1", Name: "alpha", Isolation: "strict", VPNExpose: true})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/networks/alpha":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vpn/status":
			_ = json.NewEncoder(w).Encode(VPNStatus{Provider: "tailscale", Connected: true, Interface: "tailscale0"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := New(srv.URL)
	ctx := context.Background()

	n, err := c.CreateNetwork(ctx, CreateNetworkParams{Name: "alpha", CIDR: "10.89.1.0/24"})
	if err != nil || n.ID != "net-1" {
		t.Fatalf("CreateNetwork = (%+v, %v)", n, err)
	}
	nets, err := c.ListNetworks(ctx)
	if err != nil || len(nets) != 1 {
		t.Fatalf("ListNetworks = (%+v, %v)", nets, err)
	}
	got, err := c.GetNetwork(ctx, "alpha")
	if err != nil || got.Name != "alpha" {
		t.Fatalf("GetNetwork = (%+v, %v)", got, err)
	}
	updated, err := c.UpdateNetworkPolicy(ctx, "alpha", UpdateNetworkPolicyParams{Isolation: "strict", VPNExpose: true})
	if err != nil || updated.Isolation != "strict" || !updated.VPNExpose {
		t.Fatalf("UpdateNetworkPolicy = (%+v, %v)", updated, err)
	}
	vst, err := c.VPNStatus(ctx)
	if err != nil || !vst.Connected || vst.Provider != "tailscale" {
		t.Fatalf("VPNStatus = (%+v, %v)", vst, err)
	}
	if err := c.DeleteNetwork(ctx, "alpha"); err != nil {
		t.Fatalf("DeleteNetwork: %v", err)
	}
}
