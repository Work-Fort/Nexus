// SPDX-License-Identifier: Apache-2.0

package cni

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/containernetworking/cni/libcni"
)

func TestBuildBridgeConfJSONAndNetMeta(t *testing.T) {
	dir := t.TempDir()
	raw := buildBridgeConfJSON("nexus-nxv1", "nxv1", "10.89.1.0/24", dir)
	cl, err := libcni.ConfListFromBytes([]byte(raw))
	if err != nil {
		t.Fatalf("ConfListFromBytes: %v", err)
	}
	if cl.Name != "nexus-nxv1" || len(cl.Plugins) != 2 {
		t.Fatalf("unexpected conflist: name=%q plugins=%d", cl.Name, len(cl.Plugins))
	}
	if !cl.Plugins[1].Network.Capabilities["ips"] {
		t.Fatalf("bridge plugin capabilities[ips] = false, want true (capabilities=%v)", cl.Plugins[1].Network.Capabilities)
	}

	b, s, ok := parseNetMeta("nxv1\n10.89.1.0/24\n")
	if !ok || b != "nxv1" || s != "10.89.1.0/24" {
		t.Fatalf("parseNetMeta valid = (%q, %q, %v)", b, s, ok)
	}
	if _, _, ok := parseNetMeta("incomplete"); ok {
		t.Fatal("expected parseNetMeta to reject single line")
	}

	// Verify getOrCreateConfList caches per bridge+subnet without invoking real plugins
	// when fallback setup-forwarding fails cleanly on missing binary.
	fakeExec := filepath.Join(dir, "fake-cni-exec")
	if err := os.WriteFile(fakeExec, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	defaultCL, err := libcni.ConfListFromBytes([]byte(buildBridgeConfJSON("nexus", "nexus0", "10.88.0.0/16", dir)))
	if err != nil {
		t.Fatal(err)
	}
	net := &Network{
		confList:      defaultCL,
		bridgeName:    "nexus0",
		defaultSubnet: "10.88.0.0/16",
		cniExecBin:    fakeExec,
		ipamDataDir:   dir,
		netConfLists:  make(map[string]*libcni.NetworkConfigList),
	}

	gotDefault, err := net.getOrCreateConfList("", "")
	if err != nil || gotDefault != defaultCL {
		t.Fatalf("getOrCreateConfList default = (%v, %v)", gotDefault, err)
	}
	gotCustom, err := net.getOrCreateConfList("nxv-team1", "10.89.2.0/24")
	if err != nil {
		t.Fatalf("getOrCreateConfList custom: %v", err)
	}
	if gotCustom == defaultCL || !strings.HasSuffix(gotCustom.Name, "nxv-team1") {
		t.Fatalf("unexpected custom conflist: %+v", gotCustom)
	}
	gotCached, err := net.getOrCreateConfList("nxv-team1", "10.89.2.0/24")
	if err != nil || gotCached != gotCustom {
		t.Fatalf("expected cached conflist pointer match")
	}
	if _, err := net.getOrCreateConfList("too-long-bridge-name-exceeding", "10.89.3.0/24"); err == nil {
		t.Fatal("expected validation error for oversized bridge name")
	}
}

func TestDeleteBridge(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "cni-exec.log")
	missingFlag := filepath.Join(dir, "missing")
	fakeExec := filepath.Join(dir, "fake-cni-exec")
	script := `#!/bin/sh
printf '%s %s\n' "$1" "$2" >> "` + logPath + `"
if [ "$1" = "delete-bridge" ] && [ -f "` + missingFlag + `" ]; then
  echo "nexus-cni-exec: lookup link $2: Link not found" >&2
  exit 1
fi
exit 0
`
	if err := os.WriteFile(fakeExec, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	ipamDir := filepath.Join(dir, "ipam")
	perBridgeIPAM := filepath.Join(ipamDir, "nxv-team1")
	if err := os.MkdirAll(perBridgeIPAM, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(perBridgeIPAM, "last_reserved_ip.0"), []byte("10.89.2.2"), 0600); err != nil {
		t.Fatal(err)
	}

	cl, err := libcni.ConfListFromBytes([]byte(buildBridgeConfJSON("nexus-nxv-team1", "nxv-team1", "10.89.2.0/24", perBridgeIPAM)))
	if err != nil {
		t.Fatal(err)
	}

	net := &Network{
		bridgeName:    "nexus0",
		defaultSubnet: "10.88.0.0/16",
		cniExecBin:    fakeExec,
		ipamDataDir:   ipamDir,
		netConfLists: map[string]*libcni.NetworkConfigList{
			"nxv-team1|10.89.2.0/24": cl,
		},
	}

	// Default bridge and invalid bridge names must be rejected.
	if err := net.DeleteBridge(context.Background(), "nexus0", "10.88.0.0/16"); err == nil {
		t.Fatal("expected error deleting default bridge")
	}
	if err := net.DeleteBridge(context.Background(), "../bad", "10.89.2.0/24"); err == nil {
		t.Fatal("expected error for invalid bridge name")
	}

	// Deleting a custom bridge clears conflist cache, calls delete-bridge + remove-forwarding, and removes per-bridge IPAM dir.
	if err := net.DeleteBridge(context.Background(), "nxv-team1", "10.89.2.0/24"); err != nil {
		t.Fatalf("DeleteBridge: %v", err)
	}
	if len(net.netConfLists) != 0 {
		t.Fatalf("expected conflist cache evicted, got %v", net.netConfLists)
	}
	if _, err := os.Stat(perBridgeIPAM); !os.IsNotExist(err) {
		t.Fatalf("expected per-bridge ipam dir removed, stat err=%v", err)
	}
	if _, err := os.Stat(ipamDir); err != nil {
		t.Fatalf("expected parent ipam dir preserved: %v", err)
	}

	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := string(logged)
	if !strings.Contains(lines, "delete-bridge nxv-team1\n") || !strings.Contains(lines, "remove-forwarding nxv-team1\n") {
		t.Fatalf("unexpected cni-exec calls:\n%s", lines)
	}

	// Missing link on kernel is treated as idempotent success.
	if err := os.WriteFile(missingFlag, []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := net.DeleteBridge(context.Background(), "nxv-team1", "10.89.2.0/24"); err != nil {
		t.Fatalf("idempotent DeleteBridge on missing link: %v", err)
	}
}

func TestResetNetworkClearsConfListCache(t *testing.T) {
	dir := t.TempDir()
	fakeExec := filepath.Join(dir, "fake-cni-exec")
	if err := os.WriteFile(fakeExec, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	ipamDir := filepath.Join(dir, "ipam")
	cacheDir := filepath.Join(dir, "cache")
	if err := os.MkdirAll(ipamDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		t.Fatal(err)
	}
	cl, err := libcni.ConfListFromBytes([]byte(buildBridgeConfJSON("nexus-nxv-team1", "nxv-team1", "10.89.2.0/24", ipamDir)))
	if err != nil {
		t.Fatal(err)
	}
	net := &Network{
		bridgeName:    "nexus0",
		defaultSubnet: "10.88.0.0/16",
		cniExecBin:    fakeExec,
		ipamDataDir:   ipamDir,
		cacheDir:      cacheDir,
		netConfLists: map[string]*libcni.NetworkConfigList{
			"nxv-team1|10.89.2.0/24": cl,
		},
	}

	if err := net.ResetNetwork(context.Background()); err != nil {
		t.Fatalf("ResetNetwork: %v", err)
	}
	if len(net.netConfLists) != 0 {
		t.Fatalf("expected netConfLists cleared after ResetNetwork, got %v", net.netConfLists)
	}
}

func TestEnsureForwardingAndPreserveOnClose(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "cni-exec.log")
	fakeExec := filepath.Join(dir, "fake-cni-exec")
	script := `#!/bin/sh
printf '%s %s\n' "$1" "$2" >> "` + logPath + `"
exit 0
`
	if err := os.WriteFile(fakeExec, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	net := &Network{
		bridgeName: "nexus0",
		cniExecBin: fakeExec,
	}

	if err := net.EnsureForwarding(context.Background(), "nxv-custom1"); err != nil {
		t.Fatalf("EnsureForwarding: %v", err)
	}
	if err := net.EnsureForwarding(context.Background(), "../bad"); err == nil {
		t.Fatal("expected validation error for invalid bridge name")
	}

	// PreserveOnClose skips teardown-forwarding during Close().
	net.SetPreserveOnClose(true)
	if err := net.Close(); err != nil {
		t.Fatalf("Close preserved: %v", err)
	}

	// Without preserveOnClose, Close invokes teardown-forwarding.
	net.SetPreserveOnClose(false)
	if err := net.Close(); err != nil {
		t.Fatalf("Close normal: %v", err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.TrimSpace(string(raw))
	want := "setup-forwarding nxv-custom1\nteardown-forwarding nexus0"
	if lines != want {
		t.Fatalf("cni-exec log = %q, want %q", lines, want)
	}
}
