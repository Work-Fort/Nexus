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
  (`/run/nexus/vsockproof/netns/<generation>`); the generation must be a plain
  lower-case identifier, never a path.
- **Listener hand-off.** With `--listen`, C gets an `AF_VSOCK` listener on
  `VMADDR_CID_HOST` with a kernel-chosen port (>= 1024). The privileged
  `child` command passes C's netns fd and the listener fd to the unprivileged
  parent over `SCM_RIGHTS`. `selftest` then checks the listener accepts a
  connection from inside C and refuses one from the host root netns.
- **Cleanup.** `Child.Close` closes the listener first, then the netns fd,
  then removes the bind mount. `reconcile` removes mounts under the root that
  belong to no live generation (crash recovery).
- **Kata/QEMU checks.** `exec-in-child` joins C and execs a command (run the
  Kata runtime-rs proof command under `strace -f`). `verify-trace` proves from
  that log that the process that opened `/dev/vhost-vsock` ran in a tree
  started inside C that never called `setns`/`unshare`/`clone` with
  `CLONE_NEWNET`. `verify-proc` checks each shim and QEMU pid is in C, holds no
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

The guest-level proof (two guests with the same `guest-cid` in C1 and C2,
cancel and CID reuse in C3, late host listener) uses `child`,
`exec-in-child`, `verify-trace` and `verify-proc` on a KVM host with Kata
runtime-rs and QEMU installed.
