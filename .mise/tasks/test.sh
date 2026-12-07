#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#MISE description="Run all tests"
set -euo pipefail

echo "Running all tests..."
go test ./...
echo "✓ All tests passed"
