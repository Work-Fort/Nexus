#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#MISE description="Build all binaries (debug): nexus with the scheduler's web page embedded, nexus-amdgpu-clocks, nexusctl and the helpers"
#MISE depends=["build:deps", "scheduler:build:web"]
set -euo pipefail

GIT_SHORT_SHA=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")

echo "Building debug binaries..."
# -tags ui embeds both web pages: the scheduler's (scheduler:build:web) and the VM
# service's (web/dist; built only by build:release, empty here).
go build -tags ui -ldflags="-X github.com/Work-Fort/Nexus/cmd.Version=dev-$GIT_SHORT_SHA" -o build/nexus .
go build -ldflags="-X main.Version=dev-$GIT_SHORT_SHA" -o build/nexusctl ./cmd/nexusctl/
go build -o build/nexus-netns ./cmd/nexus-netns/
go build -o build/nexus-cni-exec ./cmd/nexus-cni-exec/
go build -o build/nexus-quota ./cmd/nexus-quota/
go build -o build/nexus-btrfs ./cmd/nexus-btrfs/
go build -o build/nexus-dns ./cmd/nexus-dns/
go build -o build/nexus-witness ./cmd/nexus-witness/
go build -o build/nexus-dtlto-distributor ./cmd/nexus-dtlto-distributor/
# the root helper for GPU clocks is static even here: it must not depend on any shared library
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o build/nexus-amdgpu-clocks ./scheduler/cmd/nexus-amdgpu-clocks/
echo "✓ Debug build complete"
