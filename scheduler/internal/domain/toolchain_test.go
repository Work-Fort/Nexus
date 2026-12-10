// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"strings"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

func TestToolchainHashTagPinAndContainerfile(t *testing.T) {
	t.Parallel()
	in := ToolchainInputs{
		BaseImage: "archlinux:base-devel",
		Registry:  "registry.cluster.local:5000",
		RepoSlug:  "WorkFort/Nexus",
		MiseToml:  []byte("[tools]\ngo = \"1.27.4\"\n"),
		MiseLock:  []byte("go 1.27.4\n"),
	}

	h1 := ToolchainImageHash(in)
	h2 := ToolchainImageHash(in)
	if h1 == "" || h1 != h2 || len(h1) != 64 {
		t.Fatalf("unstable hash: %q vs %q", h1, h2)
	}

	in2 := in
	in2.MiseLock = []byte("go 1.27.5\n")
	if ToolchainImageHash(in2) == h1 {
		t.Fatal("lockfile edit must change toolchain image hash")
	}

	tag := ToolchainImageTag(in)
	if !strings.HasPrefix(tag, "registry.cluster.local:5000/workfort-nexus-toolchain:") || len(tag) != len("registry.cluster.local:5000/workfort-nexus-toolchain:")+16 {
		t.Errorf("unexpected tag %q", tag)
	}

	validDigest := strings.Repeat("a", 64)
	pinned, err := ToolchainPinnedRef(in, "sha256:"+validDigest)
	if err != nil {
		t.Fatalf("ToolchainPinnedRef: %v", err)
	}
	if pinned != "registry.cluster.local:5000/workfort-nexus-toolchain@sha256:"+validDigest {
		t.Errorf("pinned ref = %q", pinned)
	}

	if _, err := ToolchainPinnedRef(in, "bad-digest"); !errors.Is(err, rootdomain.ErrValidation) {
		t.Errorf("bad digest err = %v, want ErrValidation", err)
	}

	cf := RenderToolchainContainerfile(in)
	if !strings.Contains(cf, "FROM archlinux:base-devel") || !strings.Contains(cf, "WORKDIR /work") || !strings.Contains(cf, "mise install --yes") {
		t.Errorf("unexpected generated Containerfile:\n%s", cf)
	}

	custom := ToolchainInputs{Containerfile: []byte("FROM scratch\nCOPY bin /bin\n")}
	if RenderToolchainContainerfile(custom) != "FROM scratch\nCOPY bin /bin\n" {
		t.Error("expected custom Containerfile to pass through verbatim")
	}
}
