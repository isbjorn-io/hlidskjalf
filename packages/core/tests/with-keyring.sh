#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Runs a command in a private D-Bus session with its own, empty GNOME Keyring.
# Needs dbus-run-session and gnome-keyring-daemon.
set -eu
HOME=$(mktemp -d)
XDG_RUNTIME_DIR=$HOME/run
mkdir -m 700 "$XDG_RUNTIME_DIR"
unset XDG_DATA_HOME XDG_CONFIG_HOME || true
export HOME XDG_RUNTIME_DIR HLID_TEST_KEYRING=1
exec dbus-run-session -- sh -euc '
    printf test | gnome-keyring-daemon --unlock --components=secrets >/dev/null
    "$@"
' sh "$@"
