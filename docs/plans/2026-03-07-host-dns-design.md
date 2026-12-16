# Host DNS Resolution for `.nexus`

## Goal

Enable the host to resolve VMs by name via configurable DNS domains.
Split DNS — only configured domains (default `.nexus`) route to CoreDNS,
all other DNS is unaffected. Supports multiple domains so users can add
vanity TLDs (e.g. `.work-fort`) alongside the internal `.nexus` default.

## Architecture

CoreDNS dual-binds the configured zones to a loopback address
(`127.0.0.100`) for host resolution and the bridge gateway IP for VM
resolution. The daemon registers split DNS routing with systemd-resolved
via D-Bus so the host's stub resolver knows to send queries for all
configured domains to `127.0.0.100`.

```
Host app (curl myvm.nexus)
  → 127.0.0.53 (systemd-resolved stub)
  → routing domain ~nexus → 127.0.0.100 (CoreDNS, configured zones only)
  → hosts file lookup → 172.16.0.x

Host app (curl myvm.work-fort)
  → 127.0.0.53 (systemd-resolved stub)
  → routing domain ~work-fort → 127.0.0.100 (CoreDNS, same hosts file)
  → hosts file lookup → 172.16.0.x

VM (nslookup anything)
  → 172.16.0.1 (CoreDNS, gateway)
  → configured zones OR catch-all forwarder → upstream DNS
```

## Multiple Domain Support

The daemon accepts a list of DNS domains via `--dns-domains` (default
`nexus`). The first domain is the primary. `nexus` is always included —
if the user specifies `--dns-domains work-fort`, the effective list is
`[nexus, work-fort]`.

Each VM gets aliases in the hosts file for every configured domain:

```
172.16.0.2 myvm.nexus myvm.work-fort myvm
```

CoreDNS serves a combined zone matching all configured domains:

```
nexus work-fort {
    bind 127.0.0.100 172.16.0.1
    hosts /path/to/hosts { reload 2s; fallthrough }
    log
}
```

The resolved D-Bus registration includes all domains as routing-only:

```
SetLinkDomains(ifindex, [
    {"nexus", routing_only=true},
    {"work-fort", routing_only=true},
])
```

VM resolv.conf search path includes all domains:

```
search nexus work-fort
```

## Loopback Address: `127.0.0.100`

The entire `127.0.0.0/8` range is valid loopback on Linux. Known occupied
addresses:

| Address      | Owner                              |
|--------------|------------------------------------|
| `127.0.0.1`  | localhost                          |
| `127.0.0.11` | Docker embedded DNS                |
| `127.0.0.53` | systemd-resolved full stub         |
| `127.0.0.54` | systemd-resolved proxy stub (v250+)|
| `127.0.1.1`  | Debian/Ubuntu hostname convention  |

`127.0.0.100` is unoccupied, visually distinct, and easy to remember.

## CoreDNS Configuration

The configured zones bind to both the loopback and gateway. The catch-all
forwarder binds only to the gateway — the host never uses CoreDNS for
queries outside the configured domains.

**Single domain (default):**

```
nexus {
    bind 127.0.0.100 172.16.0.1
    hosts /var/lib/nexus/dns/hosts {
        reload 2s
        fallthrough
    }
    log
}

. {
    bind 172.16.0.1
    forward . 1.1.1.1 8.8.8.8
    log
}
```

**Multiple domains:**

```
nexus work-fort {
    bind 127.0.0.100 172.16.0.1
    hosts /var/lib/nexus/dns/hosts {
        reload 2s
        fallthrough
    }
    log
}

. {
    bind 172.16.0.1
    forward . 1.1.1.1 8.8.8.8
    log
}
```

Non-configured-domain queries from the host to `127.0.0.100` get REFUSED
by CoreDNS. systemd-resolved handles this correctly — it falls back to
the normal upstream DNS servers.

## Split DNS Registration via D-Bus

The daemon registers split DNS with systemd-resolved directly, using
`github.com/godbus/dbus/v5`. This works on any systemd-based distro
regardless of whether the system uses systemd-networkd (Arch, Ubuntu
Server) or NetworkManager (Ubuntu Desktop, Fedora Workstation).

### The link

The registration is on a dummy link that only Nexus uses, `nexus-dns`
(`internal/infra/dnslink`). resolved ignores the DNS settings of a link without a
carrier, and the VM bridge has none while no running VM is on it; it doesn't even
exist before the first VM is started. A dummy link is always up. resolved also
ignores a link without an address of global scope, so it gets `192.0.2.53/32`,
from a range reserved for documentation.

`nexus-cni-exec setup-dns-link` and `remove-dns-link` create and remove it. They
take no arguments, reuse and repair a link left over from a crash, and refuse a
link with that name that isn't a dummy link.

### Registration (on startup, before the first health check)

1. `nexus-cni-exec setup-dns-link`
2. `SetLinkDNS(ifindex, [{AF_INET, 127.0.0.100}])`
3. `SetLinkDomains(ifindex, [{"nexus", true}, {"work-fort", true}, ...])`
4. `SetLinkDefaultRoute(ifindex, false)`
5. Wait until the link's `ScopesMask` has the DNS scope, so resolved uses it

### Teardown (on shutdown, after the health checks have stopped)

1. `nexus-cni-exec remove-dns-link`; resolved drops the registration with the link
2. Only if that fails: `RevertLink(ifindex)`

### Failure handling

Best-effort. If any D-Bus call fails (resolved not running, polkit
denied) or the link can't be created, the daemon logs a warning and continues,
and the `resolved-dns` health check is unhealthy and tries again. VM networking is unaffected — only host-side name resolution is
unavailable.

### Self-healing on crash

If the daemon crashes, the link and its registration stay. The next start
reuses the link and registers again.

## Polkit Rule

The D-Bus calls to `org.freedesktop.resolve1` require polkit
authorization. The package (AUR, .deb) ships a rule file:

```
/etc/polkit-1/rules.d/49-nexus-resolved.rules
```

It allows local active users and members of the `nexus` group the actions of the
four calls the daemon makes (`SetLinkDNS`, `SetLinkDomains`,
`SetLinkDefaultRoute` and `RevertLink`), by exact ID. The group is for a daemon
that runs without a login session. It is allowed only on `nexus-dns`, which needs
systemd 256 or newer: older versions don't pass the interface to polkit. See `dist/49-nexus-resolved.rules`.

## New Code

### `internal/infra/resolved/` package

Small package wrapping the D-Bus calls:

- `Ops.Register()` — sets up the link, then calls SetLinkDNS + SetLinkDomains +
  SetLinkDefaultRoute
- `Ops.IsRegistered()` — reports whether resolved uses the registration
- `Ops.Unregister()` — removes the link
- Uses `github.com/godbus/dbus/v5`

### `dns.Config` changes

Two new fields:

- `LoopbackIP string` — default `"127.0.0.100"`
- `Domains []string` — default `["nexus"]`

`writeCorefile()` uses all domains as the zone name(s) and adds the
loopback IP to the bind directive. The catch-all `.` block remains
gateway-only.

`writeHostsFile()` generates aliases for each domain:
`IP name.domain1 name.domain2 ... name`

`GenerateResolvConf()` uses the domain list as the search path.

### `cmd/daemon.go` changes

`registerHostDNS` registers before the health checks start, and unregisters on
shutdown after they have stopped.

### Configuration

- `--dns-loopback` (default `127.0.0.100`, env `NEXUS_DNS_LOOPBACK`)
- `--dns-domains` (default `nexus`, env `NEXUS_DNS_DOMAINS`) — comma-
  separated list. `nexus` is always included even if not specified.

## New Dependency

`github.com/godbus/dbus/v5` — well-maintained, used by systemd's own Go
bindings, Tailscale, Podman, and many other projects.

## Platform Support

| Platform           | Network manager    | Works? |
|--------------------|--------------------|--------|
| Arch Linux         | systemd-networkd   | Yes    |
| Ubuntu Server      | systemd-networkd   | Yes    |
| Ubuntu Desktop     | NetworkManager     | Yes    |
| Fedora Workstation | NetworkManager     | Yes    |
| Fedora Server      | systemd-networkd   | Yes    |

All platforms use systemd-resolved. The D-Bus API is the same regardless
of which network manager is active — this is the approach recommended by
the systemd project for VPN-like daemons.

## Testing

- **Unit test:** Verify `writeCorefile()` generates correct dual-bind
  config with loopback IP, single and multiple domains.
- **Unit test:** Verify `writeHostsFile()` generates aliases for all
  configured domains.
- **Unit test for resolved package:** Mock D-Bus connection, verify
  correct method calls with domain list.
- **E2E:** Difficult to test host DNS in CI (needs resolved + real
  bridge). The Corefile generation and CoreDNS loopback binding can be
  tested. Resolved registration is best-effort and tested via unit tests.
