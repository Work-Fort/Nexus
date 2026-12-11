// SPDX-License-Identifier: Apache-2.0

// Package localapi implements a dependency-free Go client for the tailscaled
// Unix domain socket LocalAPI (compatible with Tailscale and self-hosted Headscale).
package localapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// DefaultSocketPath is the standard Linux tailscaled control socket path.
const DefaultSocketPath = "/run/tailscale/tailscaled.sock"

const localAPIHost = "http://local-tailscaled.sock"

// StatusResponse captures the subset of tailscaled `/localapi/v0/status` fields needed by Nexus.
type StatusResponse struct {
	BackendState   string   `json:"BackendState"`
	TailscaleIPs   []string `json:"TailscaleIPs,omitempty"`
	CurrentTailnet *struct {
		Name            string `json:"Name,omitempty"`
		MagicDNSSuffix  string `json:"MagicDNSSuffix,omitempty"`
		MagicDNSEnabled bool   `json:"MagicDNSEnabled,omitempty"`
	} `json:"CurrentTailnet,omitempty"`
	Self *struct {
		HostName     string   `json:"HostName,omitempty"`
		DNSName      string   `json:"DNSName,omitempty"`
		TailscaleIPs []string `json:"TailscaleIPs,omitempty"`
	} `json:"Self,omitempty"`
}

// Prefs captures the tailscaled `/localapi/v0/prefs` fields relevant to subnet routing.
type Prefs struct {
	ControlURL      string   `json:"ControlURL,omitempty"`
	AdvertiseRoutes []string `json:"AdvertiseRoutes,omitempty"`
}

// VPNStatus matches Nexus's external `VPNStatus` JSON contract.
type VPNStatus struct {
	Provider         string   `json:"provider"`
	Connected        bool     `json:"connected"`
	Interface        string   `json:"interface,omitempty"`
	NodeIP           string   `json:"node_ip,omitempty"`
	AdvertisedRoutes []string `json:"advertised_routes,omitempty"`
	Detail           string   `json:"detail,omitempty"`
}

// Client talks to tailscaled over its LocalAPI Unix socket.
type Client struct {
	socketPath string
	httpClient *http.Client
}

// New creates a LocalAPI client targeting socketPath (defaulting to DefaultSocketPath).
func New(socketPath string) *Client {
	if strings.TrimSpace(socketPath) == "" {
		socketPath = DefaultSocketPath
	}
	dialer := &net.Dialer{}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}
	return &Client{
		socketPath: socketPath,
		httpClient: &http.Client{Transport: tr},
	}
}

// Status queries `/localapi/v0/status`.
func (c *Client) Status(ctx context.Context) (*StatusResponse, error) {
	var st StatusResponse
	if err := c.doJSON(ctx, http.MethodGet, "/localapi/v0/status", nil, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// GetPrefs queries `/localapi/v0/prefs`.
func (c *Client) GetPrefs(ctx context.Context) (*Prefs, error) {
	var prefs Prefs
	if err := c.doJSON(ctx, http.MethodGet, "/localapi/v0/prefs", nil, &prefs); err != nil {
		return nil, err
	}
	return &prefs, nil
}

// AdvertiseRoutes idempotently merges cidrs into tailscaled's AdvertiseRoutes preference,
// preserving any pre-existing unrelated routes.
func (c *Client) AdvertiseRoutes(ctx context.Context, cidrs []string) error {
	normalized, err := normalizeCIDRs(cidrs)
	if err != nil {
		return err
	}
	if len(normalized) == 0 {
		return nil
	}
	prefs, err := c.GetPrefs(ctx)
	if err != nil {
		return err
	}
	merged := mergeUniqueRoutes(prefs.AdvertiseRoutes, normalized)
	return c.patchAdvertiseRoutes(ctx, merged)
}

// WithdrawRoutes removes cidrs from tailscaled's AdvertiseRoutes preference while preserving
// any unrelated routes.
func (c *Client) WithdrawRoutes(ctx context.Context, cidrs []string) error {
	normalized, err := normalizeCIDRs(cidrs)
	if err != nil {
		return err
	}
	if len(normalized) == 0 {
		return nil
	}
	prefs, err := c.GetPrefs(ctx)
	if err != nil {
		return err
	}
	filtered := removeRoutes(prefs.AdvertiseRoutes, normalized)
	return c.patchAdvertiseRoutes(ctx, filtered)
}

func (c *Client) patchAdvertiseRoutes(ctx context.Context, routes []string) error {
	if routes == nil {
		routes = []string{}
	}
	payload := struct {
		AdvertiseRoutes    []string `json:"AdvertiseRoutes"`
		AdvertiseRoutesSet bool     `json:"AdvertiseRoutesSet"`
	}{
		AdvertiseRoutes:    routes,
		AdvertiseRoutesSet: true,
	}
	return c.doJSON(ctx, http.MethodPatch, "/localapi/v0/prefs", payload, nil)
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody, dst any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, localAPIHost+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("localapi %s %s (%s): %w", method, path, c.socketPath, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("localapi %s %s returned %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if dst != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("decode %s response: %w", path, err)
		}
	}
	return nil
}

// DetectInterface returns the configured override interface if set, otherwise searches sysfs
// for an active tailscale* tunnel interface (falling back to "tailscale0").
func DetectInterface(override string) string {
	if strings.TrimSpace(override) != "" {
		return strings.TrimSpace(override)
	}
	entries, err := os.ReadDir("/sys/class/net")
	if err == nil {
		var candidates []string
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "tailscale") {
				candidates = append(candidates, e.Name())
			}
		}
		if len(candidates) > 0 {
			slices.Sort(candidates)
			return candidates[0]
		}
	}
	return "tailscale0"
}

func normalizeCIDRs(cidrs []string) ([]string, error) {
	out := make([]string, 0, len(cidrs))
	seen := make(map[string]struct{}, len(cidrs))
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid cidr %q: %w", raw, err)
		}
		canon := p.Masked().String()
		if _, ok := seen[canon]; !ok {
			seen[canon] = struct{}{}
			out = append(out, canon)
		}
	}
	return out, nil
}

func mergeUniqueRoutes(existing, additions []string) []string {
	out := make([]string, 0, len(existing)+len(additions))
	seen := make(map[string]struct{}, len(existing)+len(additions))
	for _, r := range existing {
		r = canonicalRoute(r)
		if r == "" {
			continue
		}
		if _, ok := seen[r]; !ok {
			seen[r] = struct{}{}
			out = append(out, r)
		}
	}
	for _, r := range additions {
		if _, ok := seen[r]; !ok {
			seen[r] = struct{}{}
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out
}

func removeRoutes(existing, removals []string) []string {
	drop := make(map[string]struct{}, len(removals))
	for _, r := range removals {
		drop[r] = struct{}{}
	}
	out := make([]string, 0, len(existing))
	for _, r := range existing {
		canon := canonicalRoute(r)
		if canon == "" {
			continue
		}
		if _, ok := drop[canon]; !ok {
			out = append(out, canon)
		}
	}
	slices.Sort(out)
	return out
}

func canonicalRoute(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if p, err := netip.ParsePrefix(raw); err == nil {
		return p.Masked().String()
	}
	return raw
}
