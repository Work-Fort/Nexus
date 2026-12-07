#!/usr/bin/env bash
# Test stand-in for an SSH wrapper whose far side has fish as the login shell: the one
# argument is handed to fish, as sshd hands a command to the account's login shell.
exec env HOME="$NEXUS_FAKE_HOME" PATH="$(dirname "$(readlink -f "$0")")/stubs:$PATH" fish --no-config -c "$1"
