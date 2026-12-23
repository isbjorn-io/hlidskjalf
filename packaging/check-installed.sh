#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Checks an installed package on a fresh system: the app starts, and it finds its own Ansible
# and Trivy and the ssh of the system. Run as any user; containers are fine.
set -eu
PREFIX=/usr/lib/hlidskjalf
# Containers run as root, where the web engine refuses to start with its sandbox.
export QT_QPA_PLATFORM=offscreen QTWEBENGINE_DISABLE_SANDBOX=1

hlid --version
# Loads everything, including the web engine, and fails if a library is missing.
"$PREFIX/bin/python3" -I -c "import hlidskjalf.window, hlidskjalf.terminal, hlidskjalf.reports"
# Still running after some seconds means it started.
status=0
timeout 15 hlid >/tmp/hlid-start.log 2>&1 || status=$?
if [ "$status" -ne 124 ]; then
    cat /tmp/hlid-start.log
    echo "hlid ended with $status instead of running." >&2
    exit 1
fi
"$PREFIX/bin/python3" -I -c "
from hlidskjalf_core.programs import find
for name in ('trivy', 'ansible-playbook', 'ansible-inventory', 'ssh'):
    found = find(name)
    print(name, found)
    assert found, name
assert find('trivy').startswith('$PREFIX/'), 'not the bundled Trivy'
"
"$PREFIX/bin/trivy" --version | head -n 1
"$PREFIX/bin/ansible" localhost -m ping -c local 2>/dev/null | grep -q SUCCESS
echo "Ansible runs."
