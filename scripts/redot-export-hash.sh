#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Prints the content-hash tag of the example Redot web export image: a hash of everything
# the image is built from (the recipe, the entry script and the helper's sources and
# modules). Same inputs, same tag. Run from the repository root. Shared by
# `mise run build:redot-export-image` and the release workflow so the two never drift.
set -euo pipefail

{
  find images/redot-export pkg/webbundle cmd/nexus-webbundle -type f -not -name '*_test.go' -not -path '*/testdata/*' | LC_ALL=C sort
  echo go.mod
  echo go.sum
} | xargs sha256sum | sha256sum | cut -c1-16
