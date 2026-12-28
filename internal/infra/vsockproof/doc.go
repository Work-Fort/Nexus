// SPDX-License-Identifier: Apache-2.0

// Package vsockproof is a PROOF-ONLY harness for per-sandbox kernel AF_VSOCK
// network-namespace isolation ("Option 2"). Nothing in the production runtime
// imports it: the default io.containerd.kata.v2 handler is unchanged, and the
// harness never writes host-root sysctls. It only writes child_ns_mode inside
// a disposable intermediate netns P and g2h_fallback inside the fresh child C.
//
// The package has three layers:
//
//   - pure checks that take a proc root path (unit-testable without
//     privilege or nested KVM): preflight refusal, host-root sysctl snapshots,
//     uplink/route checks, /proc/<pid>/fd scans, AF_VSOCK sock_diag
//     encoding/decoding, listener policy and opener-trace analysis;
//   - Linux primitives (locked-thread double unshare, AF_VSOCK listener in C,
//     SCM_RIGHTS hand-off, bind-mount cleanup) that need CAP_SYS_ADMIN and a
//     kernel with vsock netns support;
//   - the cmd/nexus-vsock-proof driver, which runs the live proof on a host
//     with that kernel.
package vsockproof
