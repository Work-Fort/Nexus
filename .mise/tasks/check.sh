#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#MISE description="Vet and lint"
set -euo pipefail

echo "Checking Go formatting..."
unformatted=$(find . -name "*.go" -not -path "./vendor/*" -exec gofmt -l {} +)
if [ -n "$unformatted" ]; then
  echo "Unformatted Go files (run 'mise run fmt'):"
  echo "$unformatted"
  exit 1
fi
echo "✓ Formatting clean"

echo "Running go vet..."
go vet ./...
echo "✓ Vet passed"

echo "Running golangci-lint..."
golangci-lint run ./...
echo "✓ Lint passed"
