#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#MISE description="Vet, cross-compile and lint"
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
# The smoke test sits behind a build tag; vet it so it keeps compiling.
go vet -tags cloudsmoke ./internal/infra/cloud/...
echo "✓ Vet passed"

echo "Cross-compiling the shipped binaries for linux/arm64..."
"$(dirname "$0")/check/cross" arm64

echo "Checking that routes served to other services have Proto types..."
# Fails on a route in internal/infra/httpapi or scheduler/internal/infra/httpapi
# that internal/servicecalls doesn't list (typed, a known gap, or UI/CLI only).
go test -count=1 -run 'TestServiceRoutesHaveTypes|TestTypedRoutesNameRealMessages' ./internal/servicecalls/
go test -count=1 -run 'TestTypedRequestsMatchHandlerSchemas' ./internal/infra/httpapi/
echo "✓ Service routes typed"

echo "Running golangci-lint..."
golangci-lint run ./...
echo "✓ Lint passed"
