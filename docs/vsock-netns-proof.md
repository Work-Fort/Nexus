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
  `containerd-shim-kata-v2`, optionally under `strace -D -f -y --decode-pids=pidns`
  tracing (`-y` records each fd's kernel target, e.g.
  `setns(19<net:[4026533245]>, CLONE_NEWNET) = 0`; `--decode-pids=pidns`
  translates pids returned inside virtiofsd's private PID namespace, e.g.
  `clone(...) = 2 /* 112 in strace's PID NS */`) of
  `open,openat,openat2,socket,setns,unshare,clone,clone3,fork,vfork` plus the
  mount and path-changing calls
  `mount,umount2,move_mount,rename,renameat,renameat2,unlink,unlinkat,rmdir,symlink,symlinkat`.
  Before tracing it proves `--ns` is an nsfs file with C's inode in a
  root-only (uid 0, mode 0700) directory, reached without a symlink, and
  records `0 net:[C] <path>` in `LOG.netns`. For containerd's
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
  that the traced root started in C (recorded by `shim-wrap` in `LOG.netns`).
  It builds the full parent->child graph from the root (`clone`, `clone3`,
  `fork`, `vfork` results in any line order, including `<unfinished ...>`
  halves interleaved across threads; a call is ordered by its first half), so
  every traced task must descend from the root and a task of unknown
  ancestry fails closed. It tracks each task's netns in call order, inherited
  at clone: every `/dev/vhost-vsock` open and every `AF_VSOCK` socket must be
  made by a task proven to be in C. The only allowed `setns` is C -> C, by a
  task already in C, with the `-y` target `net:[C]`, or the bind-mount path of
  C: strace -y prints an fd opened from a bind-mounted nsfs file as its path
  (e.g. `setns(19</run/nexus/netns/vsockproof/<gen>>, CLONE_NEWNET)`), not
  `net:[C]`. The path is accepted only if `--ns` is the path recorded in
  `LOG.netns`, verify-trace re-proves it (nsfs, C's inode, root-only
  directory, no symlink) and no non-private traced task unmounted, mounted
  over (propagation-only `MS_SHARED`/`MS_SLAVE`/`MS_PRIVATE` changes excepted),
  renamed, unlinked or symlinked that path or any directory above it; an
  unresolvable path argument also counts as a change. An unresolved target, a
  foreign netns or path (including `... (deleted)`), or nstype 0 not targeting
  C refuses, and a task that made a refused switch no longer counts as in C.
  Clone results are read through `--decode-pids=pidns`, so a thread cloned
  inside virtiofsd's private PID namespace (returning, say, `2`) is tied to
  its parent by the pid strace prints for it. virtiofsd's
  self-sandbox (`unshare`/`clone` with `CLONE_NEWNET`, optionally
  `CLONE_NEWPID`) marks that task and its descendants private: they must
  never open `/dev/vhost-vsock`, create an `AF_VSOCK` socket or call a netns
  `setns`. Every positional PID must be a non-private task of the traced
  tree: a pid absent from the trace (strace itself, or any valid but
  unrelated live process) refuses. With `--shim-pid-file` (or `--shim-pid`),
  `--qemu-pid` and `--virtiofsd-pid`, the shim pid is verified live
  (`VerifyShimProcess`: `shim.pid` content, exact `/proc/<pid>/exe`
  `--shim-exe`, default `/opt/kata/runtime-rs/bin/containerd-shim-kata-v2`,
  and QEMU's and virtiofsd's live `PPid` chains reach it within 8 hops) and
  in the trace (a non-private traced task with QEMU a non-private traced
  descendant and virtiofsd a traced descendant). Then the inherited-fd check
  below runs on the positional PIDs plus the shim and QEMU. `verify-host` checks QEMU holds `kvm-vm` and at
  least one `kvm-vcpu` fd, reports the guest kernel release and SHA-256 (not
  its host path), checks virtiofsd with its own sandboxing intact (see
  below), and checks captured
  guest `ip link`/`ip route` output is loopback-only with no routes (a
  missing capture refuses). `verify-proc` checks each shim and QEMU pid is in C, holds no
  vsock socket that only the host root's `sock_diag` dump knows (inherited
  global fd), and that C has 0 vsock listeners (offline) or exactly the Nexus
  listener (inference).
- **virtiofsd (`VerifyVirtiofsExports`, also `verify-proc --virtiofsd-pid N
  --export DIR[=BACKING][:ro]`).** virtiofsd keeps its private netns and `pivot_root`
  sandbox. The check requires its netns to differ from the host root's, zero
  `AF_VSOCK` fds (every socket fd must be listed in a unix socket table: its
  own netns's, C's, read inside C via `--ns`, where the shim made the
  inherited vhost-user socket, or the host's; the CLI also duplicates each
  socket with `pidfd_open` + `pidfd_getfd` and requires `SO_DOMAIN` ==
  `AF_UNIX`; netlink, unknown and vsock sockets and `/dev/vhost-vsock` fds
  refuse), the
  `--shared-dir`/`source=` set to equal the expected set, exactly one `/`
  mount whose filesystem root (mountinfo column 4, translated through
  `/proc/1/mountinfo` to device + root, never a suffix match) is exactly one
  expected export's `BACKING`, and `ro` where `:ro` is given, and every nested mount at or beneath
  an expected export's backing (only `proc` on `/proc` is exempt).
  `DIR` is what virtiofsd names; `BACKING` (default `DIR`) is resolved on the
  trusted `/proc/1/mountinfo` and must not be the root of a host mount. Kata
  `runtime-rs` unshares a private mount namespace in the shim
  (`unshare(CLONE_NEWNS)`, `/` made `MS_REC|MS_SLAVE`) and bind-mounts
  `.../sandboxes/<id>/rw` onto `.../ro` read-only there, so that bind mount
  exists only in `/proc/<SHIM_PID>/mountinfo`. Pass
  `--export .../sandboxes/<id>/ro=.../sandboxes/<id>/rw:ro` with
  `--shim-pid-file` (or `--export-ns-pid`, cross-checked with it): the
  verified shim pid's mount namespace must resolve every `DIR` to exactly its
  `BACKING`'s device + root on `/proc/1/mountinfo`, mounted `ro` for `:ro`.
  A split export without a verified export namespace pid refuses, as do a
  sibling sandbox's backing, a writable bind, or any other filesystem (such as
  host `/etc`) at `DIR` in the shim's namespace. `verify-proc` also runs the
  C netns and inherited-fd checks on that same verified shim pid. Any other export
  path, suffix spoof or writable mount outside the sandbox dir fails closed.
  Nested mounts of a different filesystem are refused unless listed with
  `--nested-mount POINT=overlay:SNAPSHOTDIR:UPPERID:LOWERID[,LOWERID...]`
  (repeatable, on `verify-proc` and `verify-host`), which a real Kata sandbox
  needs for its container rootfs. The entry is bound to THIS task's exact
  snapshot set, never to the shared `.../snapshots` parent:
  `upperdir` must be `SNAPSHOTDIR/UPPERID/fs`, `workdir`
  `SNAPSHOTDIR/UPPERID/work`, and the `lowerdir`s exactly
  `SNAPSHOTDIR/<LOWERID>/fs` in the given order (top first). Any sibling
  snapshot ID under the same directory, a missing, extra or reordered layer,
  or a `datadir+` refuses. Take the IDs from containerd, not from virtiofsd's
  own mountinfo (`ctr -n <ns> snapshots --snapshotter overlayfs mounts /x
  <container-id>` prints the task's `upperdir`/`workdir`/`lowerdir`), e.g.
  `--nested-mount /passthrough/<id>/rootfs=overlay:/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots:31:30,7`.
  `POINT` is the exact mount point inside virtiofsd's namespace, and each entry
  must match exactly one mount there. A listed mount may be writable; a listed
  but absent one refuses. Only `overlay` is accepted. Relative or escaped
  layer paths (containerd uses relative `lowerdir`s when the option string
  would exceed a page) refuse.
- **Fail closed.** A missing `child_ns_mode`, `ns_mode != local` or
  `g2h_fallback != 0` refuses.

## Live rerun: cleanup and exit codes

Run the verifiers so that cleanup always happens, every verifier's exit code
reaches the caller (never `|| true`, never a pipeline whose last command
hides the status), and the complete strace log is kept for review:

```sh
#!/bin/bash
set -uo pipefail
LOG=/var/lib/nexus-vsock-proof/run-$(date -u +%Y%m%dT%H%M%SZ)/strace.log
mkdir -p "$(dirname "$LOG")"
rc=0
cleanup() {
  # tear down the task/sandbox, then remove orphaned netns mounts
  ctr -n "$NS" task kill -s KILL "$ID" 2>/dev/null
  ctr -n "$NS" container rm "$ID" 2>/dev/null
  nexus-vsock-proof reconcile || { [ "$rc" -ne 0 ] || rc=1; }
  echo "strace log kept at $LOG (+ .netns, .stderr)" >&2
  exit "$rc"
}
trap cleanup EXIT
run() { "$@"; local r=$?; [ "$r" -eq 0 ] || { echo "FAILED rc=$r: $*" >&2; [ "$rc" -ne 0 ] || rc=$r; }; }

# The shim pid comes from containerd's shim.pid, never pgrep (strace's own
# pid is not the shim). EXPORT is virtiofsd's --shared-dir (.../ro), BACKING
# the host directory bound onto it in the shim's mount namespace (.../rw).
SHIM_PID_FILE=/run/containerd/io.containerd.runtime.v2.task/$NS/$ID/shim.pid
SHIM_PID=$(cat "$SHIM_PID_FILE")
EXPORT=/run/kata-containers/shared/sandboxes/$SANDBOX_ID/ro
BACKING=/run/kata-containers/shared/sandboxes/$SANDBOX_ID/rw
SHIM=(--shim-pid-file "$SHIM_PID_FILE" --virtiofsd-pid "$VFS_PID")

# Transcript for review: identities, parentage, namespaces and mounts.
{
  for p in "$SHIM_PID" "$QEMU_PID" "$VFS_PID"; do
    echo "== pid $p exe=$(readlink /proc/$p/exe) $(grep PPid: /proc/$p/status)" \
      "net=$(readlink /proc/$p/ns/net) mnt=$(readlink /proc/$p/ns/mnt)"
  done
  echo "== shim export bind mount"; grep -F " $EXPORT " "/proc/$SHIM_PID/mountinfo"
  echo "== virtiofsd mountinfo"; cat "/proc/$VFS_PID/mountinfo"
} > "$(dirname "$LOG")/pids-mounts.txt" 2>&1

run nexus-vsock-proof verify-trace --ns "$C" --log "$LOG" "${SHIM[@]}" \
  --qemu-pid "$QEMU_PID" "$SHIM_PID" "$QEMU_PID"
run nexus-vsock-proof verify-proc --ns "$C" "${SHIM[@]}" --qemu-pid "$QEMU_PID" \
  --export "$EXPORT=$BACKING:ro" --nested-mount "$NESTED" "$SHIM_PID" "$QEMU_PID"
run nexus-vsock-proof verify-host --ns "$C" --qemu-pid "$QEMU_PID" "${SHIM[@]}" \
  --export "$EXPORT=$BACKING:ro" --nested-mount "$NESTED" \
  --guest-links links.txt --guest-routes routes.txt
```

Every verifier runs even after an earlier one fails, the first non-zero
status is the script's exit status, and the strace log is never deleted or
truncated by the harness.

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
