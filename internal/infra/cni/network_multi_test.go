// SPDX-License-Identifier: Apache-2.0

package cni

import (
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
