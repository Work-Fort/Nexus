// SPDX-License-Identifier: Apache-2.0
package client

import (
	"context"
	"net/http"
	"net/url"
)

// FirewallRule represents a single allow/deny policy rule attached to a VirtualNetwork.
type FirewallRule struct {
	ID          string `json:"id,omitempty"`
	Direction   string `json:"direction"`
	Action      string `json:"action"`
	Protocol    string `json:"protocol"`
	Port        int    `json:"port,omitempty"`
	PortEnd     int    `json:"port_end,omitempty"`
	CIDR        string `json:"cidr,omitempty"`
	TargetNetID string `json:"target_net_id,omitempty"`
	Priority    int    `json:"priority,omitempty"`
	Description string `json:"description,omitempty"`
}

// VirtualNetwork represents an isolated virtual network / VPC managed by Nexus.
type VirtualNetwork struct {
	ID            string         `json:"id"`
	NodeID        string         `json:"node_id,omitempty"`
	Name          string         `json:"name"`
	CIDR          string         `json:"cidr"`
	Gateway       string         `json:"gateway"`
	BridgeName    string         `json:"bridge_name"`
	Isolation     string         `json:"isolation"`
	VPNExpose     bool           `json:"vpn_expose"`
	FirewallRules []FirewallRule `json:"firewall_rules"`
	CreatedAt     string         `json:"created_at"`
}

// CreateNetworkParams holds parameters for creating a VirtualNetwork.
type CreateNetworkParams struct {
	Name          string         `json:"name"`
	CIDR          string         `json:"cidr"`
	BridgeName    string         `json:"bridge_name,omitempty"`
	Isolation     string         `json:"isolation,omitempty"`
	VPNExpose     bool           `json:"vpn_expose,omitempty"`
	FirewallRules []FirewallRule `json:"firewall_rules,omitempty"`
}

// UpdateNetworkPolicyParams updates isolation, VPN exposure, and firewall rules for a VirtualNetwork.
type UpdateNetworkPolicyParams struct {
	Isolation     string         `json:"isolation,omitempty"`
	VPNExpose     bool           `json:"vpn_expose,omitempty"`
	FirewallRules []FirewallRule `json:"firewall_rules,omitempty"`
}

// VPNStatus describes the health and advertised routes of the configured VPN provider.
type VPNStatus struct {
	Provider         string   `json:"provider"`
	Connected        bool     `json:"connected"`
	Interface        string   `json:"interface,omitempty"`
	NodeIP           string   `json:"node_ip,omitempty"`
	AdvertisedRoutes []string `json:"advertised_routes,omitempty"`
	Detail           string   `json:"detail,omitempty"`
}

// ResetNetwork resets the default network bridge and CNI state.
func (c *Client) ResetNetwork(ctx context.Context) error {
	return c.postExpectStatus(ctx, "/v1/network/reset", nil, http.StatusOK)
}

// CreateNetwork creates a new virtual network / VPC.
func (c *Client) CreateNetwork(ctx context.Context, params CreateNetworkParams) (*VirtualNetwork, error) {
	resp, err := c.post(ctx, "/v1/networks", params)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusCreated); err != nil {
		return nil, err
	}
	return decodeJSON[VirtualNetwork](resp)
}

// ListNetworks lists all virtual networks.
func (c *Client) ListNetworks(ctx context.Context) ([]VirtualNetwork, error) {
	resp, err := c.get(ctx, "/v1/networks")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	out, err := decodeJSON[[]VirtualNetwork](resp)
	if err != nil {
		return nil, err
	}
	return *out, nil
}

// GetNetwork retrieves a virtual network by ID or name.
func (c *Client) GetNetwork(ctx context.Context, ref string) (*VirtualNetwork, error) {
	resp, err := c.get(ctx, "/v1/networks/"+url.PathEscape(ref))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VirtualNetwork](resp)
}

// UpdateNetworkPolicy updates isolation, VPN exposure, and firewall rules for a virtual network.
func (c *Client) UpdateNetworkPolicy(ctx context.Context, ref string, params UpdateNetworkPolicyParams) (*VirtualNetwork, error) {
	resp, err := c.put(ctx, "/v1/networks/"+url.PathEscape(ref)+"/policy", params)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VirtualNetwork](resp)
}

// DeleteNetwork deletes a virtual network by ID or name.
func (c *Client) DeleteNetwork(ctx context.Context, ref string) error {
	resp, err := c.del(ctx, "/v1/networks/"+url.PathEscape(ref))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return handleResponse(resp, http.StatusNoContent)
}

// VPNStatus returns the configured VPN provider status.
func (c *Client) VPNStatus(ctx context.Context) (*VPNStatus, error) {
	resp, err := c.get(ctx, "/v1/vpn/status")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := handleResponse(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return decodeJSON[VPNStatus](resp)
}
