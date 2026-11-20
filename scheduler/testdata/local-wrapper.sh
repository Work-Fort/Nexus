#!/usr/bin/env bash
# Test stand-in for the SSH wrapper: same calling convention ('script' as the one argument, fed
# to "bash -s"), but it runs locally with a scratch HOME and stub systemctl/journalctl/podman.
printf '%s\n' "$1" | env HOME="$NEXUS_FAKE_HOME" PATH="$(dirname "$(readlink -f "$0")")/stubs:$PATH" bash -s
