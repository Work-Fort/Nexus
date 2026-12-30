// SPDX-License-Identifier: Apache-2.0

// Package isolatedproto is the contract between the unprivileged daemon and the two setcap
// helpers of isolated Kata sandboxes, nexus-isolated-netns and nexus-isolated-verify. Every
// operation names a sandbox generation, from which the helpers derive the container id, the
// namespace path and the shim themselves: no message carries a pid to inspect, a path to open
// or a command to run.
package isolatedproto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"

	"github.com/Work-Fort/Nexus/internal/infra/procident"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// Helper binaries.
const (
	NetNSHelper  = "nexus-isolated-netns"
	VerifyHelper = "nexus-isolated-verify"
)

// Fixed host facts of the isolated runtime.
const (
	// KataShimExe is the executable the wrapped handler execs once it joined the child netns; a
	// live shim running anything else fails verification.
	KataShimExe = "/opt/kata/runtime-rs/bin/containerd-shim-kata-v2"
	// KataSharedDir holds each sandbox's virtiofs share: rw on the host, bound read-only to ro in
	// the shim's own mount namespace.
	KataSharedDir = "/run/kata-containers/shared/sandboxes"
	// SnapshotDir holds the layers of containerd's overlayfs snapshotter. The rootfs of an
	// isolated sandbox can be verified only there.
	SnapshotDir = "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots"
	// OutputDirName is the output directory in a generation's scratch directory.
	OutputDirName = "out"
)

// Isolation profiles named in a LiveRequest.
const (
	ProfileOffline   = "KATA_OFFLINE"
	ProfileInference = "KATA_INFERENCE"
)

// OutputFD is the descriptor verify-live inherits the generation's open output directory as.
const OutputFD = 3

// MaxMessage bounds every request and response.
const MaxMessage = 8 << 20

// ErrRefused marks a request a helper does not accept.
var ErrRefused = errors.New("isolated helper: refused")

var (
	generationRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	namespaceRE  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,74}[A-Za-z0-9])?$`)
)

// ValidSandboxGeneration reports whether gen is a plain sandbox generation.
func ValidSandboxGeneration(gen string) bool { return generationRE.MatchString(gen) }

// ValidNamespace reports whether ns can be a containerd namespace.
func ValidNamespace(ns string) bool { return namespaceRE.MatchString(ns) }

// ContainerID is the containerd id (and snapshot key) of a generation.
func ContainerID(gen string) string { return "nexus-iso-" + gen }

// VirtiofsExports is the one read-only split export of a sandbox (its id is the container's).
func VirtiofsExports(containerID string) []string {
	base := filepath.Join(KataSharedDir, containerID)
	return []string{base + "/ro=" + base + "/rw:ro"}
}

// NetNSInfo is the response of create.
type NetNSInfo struct {
	Generation string `json:"generation"`
	Path       string `json:"path"`
	Inode      uint64 `json:"inode"`
}

// GateMount is the response of gate.
type GateMount struct {
	Generation string `json:"generation"`
	Path       string `json:"path"`
}

// RootfsLayers are the snapshot ids of a container's overlay rootfs, from containerd's own
// metadata.
type RootfsLayers struct {
	Upper  string   `json:"upper"`  // holds upperdir and workdir
	Lowers []string `json:"lowers"` // top first
}

// List is the response of list.
type List struct {
	Generations []string `json:"generations"`
}

// Listener describes the one listener listen passes over SCM_RIGHTS.
type Listener struct {
	Generation string `json:"generation"`
	Port       uint32 `json:"port"`
	Inode      uint64 `json:"inode"`
	NSInode    uint64 `json:"ns_inode"`
}

// Inspection is the response of inspect: the vsock and unix sockets of a generation's child
// netns, and the host root's vsock sockets and sysctls.
type Inspection struct {
	Generation  string                   `json:"generation"`
	NSInode     uint64                   `json:"ns_inode"`
	ChildVsock  []vsockproof.VsockSocket `json:"child_vsock"`
	ChildUnix   []byte                   `json:"child_unix"` // /proc/net/unix
	HostVsock   []vsockproof.VsockSocket `json:"host_vsock"`
	HostSysctls vsockproof.HostSnapshot  `json:"host_sysctls"`
}

// LiveRequest is what verify-live must find. The exe and exports are expectations the helper
// compares with the values it derives itself, never paths it opens. The output directory is
// not named either: the caller passes it open, as fd OutputFD.
type LiveRequest struct {
	Generation            string   `json:"generation"`
	Namespace             string   `json:"namespace"`
	ExpectedProfile       string   `json:"expected_profile"`
	ExpectedNSInode       uint64   `json:"expected_ns_inode"`
	ExpectedShimExe       string   `json:"expected_shim_exe"`
	ExpectedExports       []string `json:"expected_exports"`
	ExpectedInferencePort uint32   `json:"expected_inference_port,omitempty"`
	ExpectedListenerInode uint64   `json:"expected_listener_inode,omitempty"`
	ConfiguredVMM         string   `json:"configured_vmm"`
	GuestReport           string   `json:"guest_report"`
	// Rootfs names the layers beneath SnapshotDir; ids only, never paths.
	Rootfs     RootfsLayers `json:"rootfs"`
	HostKernel string       `json:"host_kernel"`
	// ChildVsock and ChildUnix come from inspect: this helper cannot enter the child netns.
	ChildVsock []vsockproof.VsockSocket `json:"child_vsock"`
	ChildUnix  []byte                   `json:"child_unix"`
}

// TeardownRequest is what verify-teardown must find gone.
type TeardownRequest struct {
	Generation         string              `json:"generation"`
	Namespace          string              `json:"namespace"`
	ExpectedProcs      []procident.ProcRef `json:"expected_procs"`
	ExpectedScratchDir string              `json:"expected_scratch_dir"`
}

// TeardownResult is the response of verify-teardown.
type TeardownResult struct {
	Generation string `json:"generation"`
	Verified   bool   `json:"verified"`
}

// Decode strictly decodes one bounded JSON object: unknown fields and trailing data are refused.
func Decode(r io.Reader, v any) error {
	b, err := io.ReadAll(io.LimitReader(r, MaxMessage+1))
	if err != nil {
		return err
	}
	if len(b) > MaxMessage {
		return fmt.Errorf("%w: message larger than %d bytes", ErrRefused, MaxMessage)
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data", ErrRefused)
	}
	return nil
}

// Encode writes v as one JSON object, refusing one a reader would not accept.
func Encode(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) >= MaxMessage {
		return fmt.Errorf("%w: message larger than %d bytes", ErrRefused, MaxMessage)
	}
	_, err = w.Write(append(b, '\n'))
	return err
}
