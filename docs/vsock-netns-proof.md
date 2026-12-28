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
  parent over `SCM_RIGHTS`. The control channel is a `SOCK_SEQPACKET` Unix
  socket in a fresh 0700 temporary directory (`child --control PATH`): default
  `sudo` (`closefrom=3`) strips an inherited fd 3, so no `setcap` grant or
  `sudo -C 4` is needed. One connection is accepted, from root or the caller's
  uid, then the socket is removed (`selftest --control-fd` keeps the old fd 3
  path). The socket is also bound to the run: `selftest` generates a random
  128-bit token and writes it as the first line of the helper's stdin (never
  argv, so it stays out of `/proc/<pid>/cmdline` and survives default
  `sudo`); `child` must echo it, with the generation, in its hello, and
  `selftest` refuses a peer whose token or generation differs. `selftest` then checks the listener accepts a
  connection from inside C and refuses one from the host root netns. The
  parent needs no capability: the `sock_diag` dump, the namespace
  verification and the dial from inside C are requests to the privileged
  helper over the control socket; the parent only dials from its own netns.
- **Cleanup.** `Child.Close` closes the listener first, then the netns fd,
  then removes the bind mount. `reconcile` removes mounts under the root that
  belong to no live generation (crash recovery).
  `kata-proof` and `qemu-same-cid` also verify that after C1's mid-stream
  cancel, and after the simulated crash reconciliation, no shim, QEMU,
  virtiofsd, `strace` tracer or helper process is left: none may remain in
  C1's netns or name the sandbox id on its command line.
- **Proof-only shim (`shim-wrap`).** Installed as the binary of a separate
  proof handler (`io.containerd.kata-vsock-proof.v2`), never as
  `io.containerd.kata.v2`. It verifies C (`ns_mode` local, `g2h_fallback` 0,
  no uplinks), joins C with `setns` and execs runtime-rs's
  `containerd-shim-kata-v2`, optionally under `strace -D -f` tracing
  `open,openat,openat2,socket,setns,unshare,clone,clone3`. For containerd's
  `shim start` under `--strace-log`, the shim's stdout goes to a local pipe:
  shim-wrap waits for `start` to exit (bounded by a timeout; under
  `strace -D` the foreground process is `shim start` itself), fails closed and
  kills its process group if `start` exits non-zero (even after printing an
  address), and only on a clean exit 0 forwards the single socket address to
  its own stdout, closes it and exits 0. A daemonized shim holding the pipe
  does not block this, so containerd gets EOF
  and proceeds to CreateTask/QEMU while strace stays attached to the
  daemonized shim and records both the shim's `socket(AF_VSOCK)` and QEMU's
  `openat("/dev/vhost-vsock")`. The start process's stderr goes to
  `LOG.stderr`. All
  containerd/Kata/virtiofsd control sockets are filesystem Unix sockets, so
  they keep working from inside C.
- **Kata/QEMU checks.** `verify-trace --ns C --log LOG [PID...]` requires
  that the traced root started in C (recorded by `shim-wrap` in `LOG.netns`),
  that a process in its clone tree opened `/dev/vhost-vsock` and created an
  `AF_VSOCK` socket, and that no traced process called
  `setns`/`unshare`/`clone` with `CLONE_NEWNET`; with PIDs it also runs the
  inherited-fd check below. `verify-host` checks QEMU holds `kvm-vm` and at
  least one `kvm-vcpu` fd, reports the guest kernel release and SHA-256 (not
  its host path), checks virtiofsd with its own sandboxing intact (see
  below), and checks captured
  guest `ip link`/`ip route` output is loopback-only with no routes (a
  missing capture refuses). `verify-proc` checks each shim and QEMU pid is in C, holds no
  vsock socket that only the host root's `sock_diag` dump knows (inherited
  global fd), and that C has 0 vsock listeners (offline) or exactly the Nexus
  listener (inference).
- **virtiofsd (`VerifyVirtiofsExports`, also `verify-proc --virtiofsd-pid N
  --export DIR[:ro]`).** virtiofsd keeps its private netns and `pivot_root`
  sandbox. The check requires its netns to differ from the host root's, zero
  `AF_VSOCK` fds (every socket fd must be a known unix/netlink socket), the
  `--shared-dir`/`source=` set to equal the expected set, exactly one `/`
  mount whose filesystem root (mountinfo column 4, translated through
  `/proc/1/mountinfo` to device + root, never a suffix match) is an expected
  export (and `ro` where `:ro` is given), and every nested mount at or beneath
  an expected export (only `proc` on `/proc` is exempt). Any other export
  path, suffix spoof or writable mount outside the sandbox dir fails closed.
  Nested mounts of a different filesystem are refused unless listed with
  `--nested-mount POINT=overlay:SNAPSHOTDIR` (repeatable, on `verify-proc` and
  `verify-host`), which a real Kata sandbox needs for its container rootfs:
  `--nested-mount /passthrough/<id>/rootfs=overlay:/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots`.
  `POINT` is the exact mount point inside virtiofsd's namespace, and each entry
  must match exactly one mount there: an overlay whose `lowerdir`, `upperdir`
  and `workdir` are all beneath `SNAPSHOTDIR`. A listed mount may be writable;
  a listed but absent one refuses. Only `overlay` is accepted. Relative or
  escaped layer paths (containerd uses relative `lowerdir`s when the option
  string would exceed a page) refuse.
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

The guest-level proof is `kata-proof`, run as root on a KVM host with Kata
runtime-rs, QEMU, containerd and the proof handler installed. It uses harmless
ephemeral containers, a built-in local HTTP stub, no credentials, and an image
pinned by digest (`--image name@sha256:...`; mutable tags such as `:latest`
are refused). See `nexus-vsock-proof kata-proof -h` for flags. Cases:

- **Kata runtime-rs cases** (late host listener offline/inference,
  concurrent distinct-CID cross-child refusal, mid-stream cancel, stale-port
  refusal, crash reconcile, guest control). Kata allocates random 32-bit
  CIDs; the cases record the exact CIDs it assigned and never fail on them.
- **guest-control** also probes the guest-local Kata control boundary
  connect-only (`--guest-connect`, default `socat -u OPEN:/dev/null`, which
  writes nothing) to `(2, 1024)`, `(1, 1024)` and `(<guest CID>, 1024)`, and
  fails if any connect succeeds; it reports the guest's `AF_VSOCK` sockets
  (`--guest-diag`).
- **qemu-same-cid** is the deterministic same-CID proof. The driver launches
  `--qemu` (default `/opt/kata/bin/qemu-system-x86_64`) KVM microVMs itself
  with Kata's kernel (`--qemu-kernel`), a probe initramfs (`--qemu-initrd`),
  no network or disk, and one fixed `--guest-cid` (default 4242). Each runs in
  its own child from `CreateLocalChild`, with the listener passed over
  `SCM_RIGHTS`, and is admitted with the same checks as `verify-proc` and
  `verify-host` (in C, holds `/dev/vhost-vsock` and KVM, no foreign vsock fd,
  only the Nexus listener). C1 and C2 run at once with the same CID; each
  guest reaches only its own stub, never the other's listener or a late
  host-root listener. C1 is cancelled mid-stream (listener closed
  synchronously, then QEMU exits and releases the CID), and C3 reuses the
  exact CID while C2 still holds it: the stale C1 port is unreachable and C3
  reaches only its own stub.

  Probe initramfs contract: `/init` reads `nexus.probe=P1,P2,...` from the
  kernel command line, connects to CID 2 on each port in order (one HTTP
  request line), writes `nexus-probe port=P rc=R` per port and then
  `nexus-probe-done` to the serial console, then idles. For example, with a
  static `socat` built with vsock support:

  ```sh
  #!/bin/sh
  mount -t proc proc /proc
  for p in $(sed -n 's/.*nexus.probe=\([0-9,]*\).*/\1/p' /proc/cmdline | tr , ' '); do
    printf 'GET /v1 HTTP/1.1\r\n\r\n' | timeout 60 socat - VSOCK-CONNECT:2:$p >/dev/null 2>&1
    echo "nexus-probe port=$p rc=$?" >/dev/ttyS0
  done
  echo nexus-probe-done >/dev/ttyS0
  exec sleep 3600
  ```
