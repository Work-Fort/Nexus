// SPDX-License-Identifier: Apache-2.0

// nexus-vpn-tailscale is the Tailscale / self-hosted Headscale VPN provider
// helper binary for Nexus. It talks to tailscaled's LocalAPI Unix socket.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/vpn-tailscale/internal/localapi"
)

// Version is set at build time via ldflags.
var Version = "dev"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "nexus-vpn-tailscale: subcommand required (status|interfaces|advertise|withdraw|version)\n")
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client := localapi.New(os.Getenv("NEXUS_VPN_SOCKET"))
	ifaceOverride := os.Getenv("NEXUS_VPN_INTERFACE")

	if err := run(ctx, client, ifaceOverride, os.Args[1], os.Args[2:], os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "nexus-vpn-tailscale: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, client *localapi.Client, ifaceOverride, subcmd string, args []string, stdout *os.File) error {
	switch subcmd {
	case "version":
		_, err := fmt.Fprintln(stdout, Version)
		return err
	case "interfaces":
		iface := localapi.DetectInterface(ifaceOverride)
		return json.NewEncoder(stdout).Encode([]string{iface})
	case "status":
		iface := localapi.DetectInterface(ifaceOverride)
		st, err := client.Status(ctx)
		if err != nil {
			out := localapi.VPNStatus{
				Provider:  "tailscale",
				Connected: false,
				Interface: iface,
				Detail:    err.Error(),
			}
			return json.NewEncoder(stdout).Encode(out)
		}
		prefs, prefErr := client.GetPrefs(ctx)
		var routes []string
		if prefErr == nil && prefs != nil {
			routes = prefs.AdvertiseRoutes
		}
		nodeIP := ""
		if len(st.TailscaleIPs) > 0 {
			nodeIP = st.TailscaleIPs[0]
		} else if st.Self != nil && len(st.Self.TailscaleIPs) > 0 {
			nodeIP = st.Self.TailscaleIPs[0]
		}
		detail := "backend=" + st.BackendState
		if prefs != nil && strings.TrimSpace(prefs.ControlURL) != "" {
			detail += " control_url=" + prefs.ControlURL
		}
		out := localapi.VPNStatus{
			Provider:         "tailscale",
			Connected:        st.BackendState == "Running",
			Interface:        iface,
			NodeIP:           nodeIP,
			AdvertisedRoutes: routes,
			Detail:           detail,
		}
		return json.NewEncoder(stdout).Encode(out)
	case "advertise":
		return client.AdvertiseRoutes(ctx, args)
	case "withdraw":
		return client.WithdrawRoutes(ctx, args)
	default:
		return fmt.Errorf("unknown subcommand %q", subcmd)
	}
}
