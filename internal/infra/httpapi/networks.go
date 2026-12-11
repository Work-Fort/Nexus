// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
)

type CreateNetworkInput struct {
	Body struct {
		Name          string                `json:"name" minLength:"1" doc:"Virtual network name"`
		CIDR          string                `json:"cidr" minLength:"1" doc:"IPv4 CIDR block (e.g. 10.89.1.0/24)"`
		BridgeName    string                `json:"bridge_name,omitempty" doc:"Optional Linux bridge name (<= 15 chars)"`
		Isolation     string                `json:"isolation,omitempty" doc:"Isolation mode (none, vpc, strict, sandbox)" default:"vpc"`
		VPNExpose     bool                  `json:"vpn_expose,omitempty" doc:"Expose network CIDR over configured VPN"`
		FirewallRules []domain.FirewallRule `json:"firewall_rules,omitempty" doc:"Ordered firewall allow/deny policy rules"`
	}
}

type NetworkPathInput struct {
	ID string `path:"id" doc:"Virtual network ID or name"`
}

type UpdateNetworkPolicyInput struct {
	ID   string `path:"id" doc:"Virtual network ID or name"`
	Body struct {
		Isolation     string                `json:"isolation,omitempty" doc:"Isolation mode (none, vpc, strict, sandbox)"`
		VPNExpose     bool                  `json:"vpn_expose,omitempty" doc:"Expose network CIDR over configured VPN"`
		FirewallRules []domain.FirewallRule `json:"firewall_rules,omitempty" doc:"Firewall allow/deny policy rules"`
	}
}

type networkResponse struct {
	ID            string                `json:"id" doc:"Network ID"`
	NodeID        string                `json:"node_id,omitempty" doc:"Owning cluster node ID"`
	Name          string                `json:"name" doc:"Network name"`
	CIDR          string                `json:"cidr" doc:"IPv4 CIDR block"`
	Gateway       string                `json:"gateway" doc:"Gateway IP"`
	BridgeName    string                `json:"bridge_name" doc:"Bridge interface name"`
	Isolation     string                `json:"isolation" doc:"Isolation mode"`
	VPNExpose     bool                  `json:"vpn_expose" doc:"Whether CIDR is exposed over VPN"`
	FirewallRules []domain.FirewallRule `json:"firewall_rules" doc:"Configured firewall rules"`
	CreatedAt     string                `json:"created_at" doc:"Creation timestamp"`
}

type NetworkOutput struct {
	Body networkResponse
}

type NetworkListOutput struct {
	Body []networkResponse
}

type VPNStatusOutput struct {
	Body domain.VPNStatus
}

func networkToResponse(n *domain.VirtualNetwork) networkResponse {
	rules := n.FirewallRules
	if rules == nil {
		rules = []domain.FirewallRule{}
	}
	return networkResponse{
		ID:            n.ID,
		NodeID:        n.NodeID,
		Name:          n.Name,
		CIDR:          n.CIDR,
		Gateway:       n.Gateway,
		BridgeName:    n.BridgeName,
		Isolation:     string(n.Isolation),
		VPNExpose:     n.VPNExpose,
		FirewallRules: rules,
		CreatedAt:     n.CreatedAt.UTC().Format(timeFormatJSON),
	}
}

func registerVirtualNetworkRoutes(api huma.API, svc *app.VMService) {
	huma.Register(api, huma.Operation{
		OperationID:   "create-network",
		Method:        http.MethodPost,
		Path:          "/v1/networks",
		Summary:       "Create a virtual network / VPC",
		DefaultStatus: http.StatusCreated,
		Tags:          []string{"Network"},
	}, func(ctx context.Context, input *CreateNetworkInput) (*NetworkOutput, error) {
		n, err := svc.CreateNetwork(ctx, domain.CreateNetworkParams{
			Name:          input.Body.Name,
			CIDR:          input.Body.CIDR,
			BridgeName:    input.Body.BridgeName,
			Isolation:     domain.NetworkIsolationMode(input.Body.Isolation),
			VPNExpose:     input.Body.VPNExpose,
			FirewallRules: input.Body.FirewallRules,
		})
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &NetworkOutput{Body: networkToResponse(n)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "list-networks",
		Method:      http.MethodGet,
		Path:        "/v1/networks",
		Summary:     "List virtual networks",
		Tags:        []string{"Network"},
	}, func(ctx context.Context, _ *struct{}) (*NetworkListOutput, error) {
		nets, err := svc.ListNetworks(ctx)
		if err != nil {
			return nil, mapDomainError(err)
		}
		out := make([]networkResponse, 0, len(nets))
		for _, n := range nets {
			out = append(out, networkToResponse(n))
		}
		return &NetworkListOutput{Body: out}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "get-network",
		Method:      http.MethodGet,
		Path:        "/v1/networks/{id}",
		Summary:     "Get virtual network details",
		Tags:        []string{"Network"},
	}, func(ctx context.Context, input *NetworkPathInput) (*NetworkOutput, error) {
		n, err := svc.GetNetwork(ctx, input.ID)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &NetworkOutput{Body: networkToResponse(n)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "update-network-policy",
		Method:      http.MethodPut,
		Path:        "/v1/networks/{id}/policy",
		Summary:     "Update virtual network isolation, VPN exposure, and firewall rules",
		Tags:        []string{"Network"},
	}, func(ctx context.Context, input *UpdateNetworkPolicyInput) (*NetworkOutput, error) {
		n, err := svc.UpdateNetworkPolicy(ctx, input.ID, domain.UpdateNetworkPolicyParams{
			Isolation:     domain.NetworkIsolationMode(input.Body.Isolation),
			VPNExpose:     input.Body.VPNExpose,
			FirewallRules: input.Body.FirewallRules,
		})
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &NetworkOutput{Body: networkToResponse(n)}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "delete-network",
		Method:        http.MethodDelete,
		Path:          "/v1/networks/{id}",
		Summary:       "Delete a virtual network",
		DefaultStatus: http.StatusNoContent,
		Tags:          []string{"Network"},
	}, func(ctx context.Context, input *NetworkPathInput) (*struct{}, error) {
		if err := svc.DeleteNetwork(ctx, input.ID); err != nil {
			return nil, mapDomainError(err)
		}
		return nil, nil
	})

	huma.Register(api, huma.Operation{
		OperationID: "vpn-status",
		Method:      http.MethodGet,
		Path:        "/v1/vpn/status",
		Summary:     "Get configured VPN provider status and advertised routes",
		Tags:        []string{"Network"},
	}, func(ctx context.Context, _ *struct{}) (*VPNStatusOutput, error) {
		st, err := svc.VPNStatus(ctx)
		if err != nil {
			return nil, mapDomainError(err)
		}
		return &VPNStatusOutput{Body: *st}, nil
	})
}
