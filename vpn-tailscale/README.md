# nexus-virt-tailscale

Generic Tailscale and self-hosted Headscale VPN provider plugin for Nexus.

## Overview

`nexus-vpn-tailscale` communicates with `tailscaled` over its Unix domain socket
LocalAPI (`/run/tailscale/tailscaled.sock` by default) to:

- Report tunnel health, node tailnet IP, active tunnel interface, and advertised subnet routes (`status`)
- Discover the tailnet tunnel interface (`interfaces`)
- Dynamically advertise or withdraw VPC CIDRs managed by Nexus while preserving unrelated host routes (`advertise`, `withdraw`)

When a VirtualNetwork has `vpn_expose: true`, Nexus configures `nexus-nft` to permit
forwarding between the VPC bridge and the tailnet interface without double-NATting
subnet traffic, and triggers `nexus-vpn-tailscale advertise <cidr>`.

## Configuration

In Nexus configuration (`~/.config/nexus/config.yaml`) or daemon flags:

```yaml
vpn-provider: tailscale
# Optional overrides:
# vpn-helper: /usr/lib/nexus/nexus-vpn-tailscale
# vpn-socket: /run/tailscale/tailscaled.sock
# vpn-interface: tailscale0
# vpn-control-url: https://headscale.example.com
```
