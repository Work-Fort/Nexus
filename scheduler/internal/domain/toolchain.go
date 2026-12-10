// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// ToolchainInputs holds the reproducible inputs defining a repository's build toolchain image.
type ToolchainInputs struct {
	BaseImage     string `json:"base_image,omitempty"`
	Registry      string `json:"registry,omitempty"`
	RepoSlug      string `json:"repo_slug"`
	MiseToml      []byte `json:"mise_toml,omitempty"`
	MiseLock      []byte `json:"mise_lock,omitempty"`
	Containerfile []byte `json:"containerfile,omitempty"`
}

// ToolchainImageHash returns the deterministic SHA-256 hex digest over length-prefixed
// BaseImage, MiseToml, MiseLock, and Containerfile.
func ToolchainImageHash(in ToolchainInputs) string {
	h := sha256.New()
	writePart := func(b []byte) {
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(b)
	}
	writePart([]byte(strings.TrimSpace(in.BaseImage)))
	writePart(in.MiseToml)
	writePart(in.MiseLock)
	writePart(in.Containerfile)
	return hex.EncodeToString(h.Sum(nil))
}

var repoSlugCleanRE = regexp.MustCompile(`[^a-z0-9._-]+`)

func toolchainRepoName(in ToolchainInputs) string {
	slug := strings.ToLower(strings.TrimSpace(in.RepoSlug))
	slug = strings.Trim(repoSlugCleanRE.ReplaceAllString(slug, "-"), "-.")
	if slug == "" {
		slug = "nexus-repo"
	}
	name := slug + "-toolchain"
	if reg := strings.TrimSuffix(strings.TrimSpace(in.Registry), "/"); reg != "" {
		return reg + "/" + name
	}
	return name
}

// ToolchainImageTag returns the content-hashed tag `<registry>/<repo>-toolchain:<hash[:16]>`.
func ToolchainImageTag(in ToolchainInputs) string {
	sum := ToolchainImageHash(in)
	return toolchainRepoName(in) + ":" + sum[:16]
}

// ToolchainPinnedRef returns `<registry>/<repo>-toolchain@sha256:<digest>` for refresh-then-pin workflows.
func ToolchainPinnedRef(in ToolchainInputs, digest string) (string, error) {
	d := strings.TrimPrefix(strings.TrimSpace(digest), "sha256:")
	ref := toolchainRepoName(in) + "@sha256:" + d
	if err := rootdomain.ValidateDigestRef(ref); err != nil {
		return "", err
	}
	return ref, nil
}

// RenderToolchainContainerfile returns the repository's custom Containerfile when supplied,
// or generates a deterministic Containerfile installing tools from mise.toml and mise.lock
// with a fixed /work working directory.
func RenderToolchainContainerfile(in ToolchainInputs) string {
	if len(in.Containerfile) > 0 {
		return string(in.Containerfile)
	}
	base := strings.TrimSpace(in.BaseImage)
	if base == "" {
		base = "ghcr.io/jdxcode/mise:latest"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "FROM %s\n", base)
	b.WriteString("WORKDIR /work\n")
	if len(in.MiseToml) > 0 {
		b.WriteString("COPY mise.toml /etc/nexus-toolchain/mise.toml\n")
	}
	if len(in.MiseLock) > 0 {
		b.WriteString("COPY mise.lock /etc/nexus-toolchain/mise.lock\n")
	}
	b.WriteString("ENV MISE_TRUSTED_CONFIG_PATHS=/etc/nexus-toolchain:/src:/work\n")
	if len(in.MiseToml) > 0 || len(in.MiseLock) > 0 {
		b.WriteString("RUN cd /etc/nexus-toolchain && mise install --yes\n")
	}
	return b.String()
}
