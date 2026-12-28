# AF_VSOCK namespace isolation proof harness (Option 2)

Proof only. Nothing here changes the runtime: the default
`io.containerd.kata.v2` handler, placement and routing are unchanged, and the
daemon does not import `internal/infra/vsockproof`. The harness never writes
the host root netns's `child_ns_mode` or `g2h_fallback`; it snapshots them
before and after every run and fails if they changed.

## What it does

- **Child namespace (`CreateLocalChild`).** On a locked OS thread that is
  thrown away afterwards: `unshare(CLONE_NEWNET)` makes a disposable netns P,
  `local` is written to P's `child_ns_mode`, a second `unshare` makes the
  child C. Inside C it sets `g2h_fallback` to 0 and checks `ns_mode` is
  `local`, that loopback is the only interface and that there are no
  non-loopback IPv4/IPv6 routes. C is bind-mounted under one confined root
  (`/run/nexus/netns/vsockproof/<generation>`), opened through
  `internal/helperroots` (`helperroots.NetNS`, `openat2` with
  `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`), so a root outside the Nexus-owned
  netns directories or reached through a symlink is refused. The generation
  must be a plain lower-case identifier, never a path.
- **Listener hand-off.** With `--listen`, C gets an `AF_VSOCK` listener on
  `VMADDR_CID_HOST` with a kernel-chosen port (>= 1024). The privileged
  `child` command passes C's netns fd and the listener fd to the unprivileged
  parent over `SCM_RIGHTS`. `selftest` then checks the listener accepts a
  connection from inside C and refuses one from the host root netns. The
  parent needs no capability: the `sock_diag` dump, the namespace
  verification and the dial from inside C are requests to the privileged
  helper over the control socket; the parent only dials from its own netns.
- **Cleanup.** `Child.Close` closes the listener first, then the netns fd,
  then removes the bind mount. `reconcile` removes mounts under the root that
  belong to no live generation (crash recovery).
- **Proof-only shim (`shim-wrap`).** Installed as the binary of a separate
  proof handler (`io.containerd.kata-vsock-proof.v2`), never as
  `io.containerd.kata.v2`. It verifies C (`ns_mode` local, `g2h_fallback` 0,
  no uplinks), joins C with `setns` and execs runtime-rs's
  `containerd-shim-kata-v2`, optionally under `strace -f` tracing
  `open,openat,openat2,socket,setns,unshare,clone,clone3`. All
  containerd/Kata/virtiofsd control sockets are filesystem Unix sockets, so
  they keep working from inside C.
- **Kata/QEMU checks.** `verify-trace --ns C --log LOG [PID...]` requires
  that the traced root started in C (recorded by `shim-wrap` in `LOG.netns`),
  that a process in its clone tree opened `/dev/vhost-vsock` and created an
  `AF_VSOCK` socket, and that no traced process called
  `setns`/`unshare`/`clone` with `CLONE_NEWNET`; with PIDs it also runs the
  inherited-fd check below. `verify-host` checks QEMU holds `kvm-vm` and at
  least one `kvm-vcpu` fd, reports the guest kernel release and SHA-256 (not
  its host path), checks virtiofsd's effective exports, and checks captured
  guest `ip link`/`ip route` output is loopback-only with no routes (a
  missing capture refuses). `verify-proc` checks each shim and QEMU pid is in C, holds no
  vsock socket that only the host root's `sock_diag` dump knows (inherited
  global fd), and that C has 0 vsock listeners (offline) or exactly the Nexus
  listener (inference).
- **Fail closed.** A missing `child_ns_mode`, `ns_mode != local` or
  `g2h_fallback != 0` refuses.

## Running

Unit tests run in CI without KVM or a vsock-netns kernel:

```sh
go test ./internal/infra/vsockproof/
```

The live namespace proof (negative cases 1–3 at the socket level and
cleanup) needs root, `vsock_loopback` and a kernel with vsock netns support:

```sh
sudo NEXUS_VSOCK_PROOF_LIVE=1 go test -run TestLive -count=1 ./internal/infra/vsockproof/
nexus-vsock-proof preflight
nexus-vsock-proof selftest --mode inference -- sudo nexus-vsock-proof child
```

The guest-level proof (late host listener, two guests with the same
`guest-cid` in C1 and C2, cancel and CID reuse in C3 with crash cleanup, and
guest access to Kata control) is `kata-proof`, run as root on a KVM host with
Kata runtime-rs, QEMU, containerd and the proof handler installed. It uses
harmless ephemeral containers and a built-in local HTTP stub, no
credentials. See `nexus-vsock-proof kata-proof -h` for flags.
