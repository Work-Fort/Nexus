#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#MISE description="Build all binaries (debug): nexus with the scheduler's web page embedded and the helpers"
#MISE depends=["build:deps", "scheduler:build:web"]
set -euo pipefail

GIT_SHORT_SHA=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")

echo "Building debug binaries..."
# -tags ui embeds the unified scheduler/web Vite build (built by scheduler:build:web).
go build -tags ui -ldflags="-X github.com/Work-Fort/Nexus/cmd.Version=dev-$GIT_SHORT_SHA" -o build/nexus .
go build -o build/nexus-netns ./cmd/nexus-netns/
go build -o build/nexus-cni-exec ./cmd/nexus-cni-exec/
go build -o build/nexus-quota ./cmd/nexus-quota/
go build -o build/nexus-secrets ./cmd/nexus-secrets/
# The isolated gate runs inside the guest: static, no cgo.
CGO_ENABLED=0 go build -o build/nexus-isolated-gate ./cmd/nexus-isolated-gate/
go build -o build/nexus-isolated-netns ./cmd/nexus-isolated-netns/
go build -o build/nexus-isolated-verify ./cmd/nexus-isolated-verify/
CGO_ENABLED=0 go build -o build/containerd-shim-kata-isolated-v2 ./cmd/containerd-shim-kata-isolated-v2/
go build -o build/nexus-btrfs ./cmd/nexus-btrfs/
go build -o build/nexus-dns ./cmd/nexus-dns/
go build -o build/nexus-vmm-kill ./cmd/nexus-vmm-kill/
go build -o build/nexus-vm-logger ./cmd/nexus-vm-logger/
go build -o build/nexus-witness ./witness
go build -o build/nexus-dtlto-distributor ./cmd/nexus-dtlto-distributor/
CGO_ENABLED=0 go build -o build/nexus-stager ./cmd/nexus-stager/
echo "✓ Debug build complete"
