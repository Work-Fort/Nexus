# nexus-virt-amdgpu-clocks

Standalone privileged helper plugin for AMD GPU clock pinning with Nexus (`gpu_clocks.driver: external`).

It has zero external dependencies (Go standard library only) and compiles to a single static binary. All sysfs writes are strictly allowlisted (`power_dpm_force_performance_level` and `pp_dpm_{sclk,mclk,fclk,socclk}`), symlink-confined to the selected `/sys/bus/pci/devices/<pci>` directory, and journal-audited to syslog (`nexus-amdgpu-clocks`) before and after every write.

## Installation (Arch Linux AUR)

```bash
paru -S nexus-virt-amdgpu-clocks
```

The package installs the binary to `/usr/lib/nexus/nexus-amdgpu-clocks`.

## Sudoers configuration

Create `/etc/sudoers.d/nexus-amdgpu-clocks` with `visudo -f` (mode `0440`, owned by `root:root`), replacing `<nexus-user>` with the user running the Nexus daemon:

```
<nexus-user> ALL=(root) NOPASSWD: /usr/lib/nexus/nexus-amdgpu-clocks
Defaults!/usr/lib/nexus/nexus-amdgpu-clocks !setenv, env_reset
```

## Nexus configuration

Configure Nexus to use the external GPU clocks plugin in `~/.config/nexus/config.yaml`:

```yaml
scheduler:
  gpu_clocks:
    driver: external
    settle_seconds: 2
    verify_seconds: 10
    external:
      helper: /usr/lib/nexus/nexus-amdgpu-clocks
      device: ""            # optional PCI address (e.g. 0000:03:00.0)
      sudo: sudo
      fixed_domains: []     # e.g. [sclk, mclk] for read-only APU domains
```

## Building from source

From the repository root:

```bash
./.mise/tasks/amdgpu-clocks/ci
sudo install -D -o root -g root -m 0755 amdgpu-clocks/build/nexus-amdgpu-clocks /usr/local/libexec/nexus-amdgpu-clocks
```
