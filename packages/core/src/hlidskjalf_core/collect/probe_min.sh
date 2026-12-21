#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Identity-only probe.
#
# Runs where probe.py cannot: hosts without a Python 3.6+ interpreter
# — RHEL/CentOS 7, appliances, minimal images. Those are the most interesting
# hosts in a neglected fleet, so they must appear in the report as findings,
# not as gaps. This emits the same envelope with probe_mode "identity_only":
# identity filled as far as POSIX tools reach, every other block unsupported.
#
# POSIX sh only, no bashisms, read-only, writes nothing anywhere.
# Even here the package list is included: old systems need the CVE matching most.

set -u

SCHEMA_VERSION=1
PROBE_VERSION="0.1.0"

HOST=""
while [ $# -gt 0 ]; do
    case "$1" in
        --host) HOST="${2:-}"; shift 2 ;;
        --host=*) HOST="${1#--host=}"; shift ;;
        *) shift ;;
    esac
done
[ -n "$HOST" ] || HOST="$(uname -n 2>/dev/null || echo unknown)"

START="$(date +%s 2>/dev/null || echo 0)"

# JSON string escaping. Control characters are dropped rather than encoded:
# nothing read here legitimately contains them, and a stray one would produce
# a document the parser rejects wholesale.
js() {
    printf '%s' "${1:-}" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/[[:cntrl:]]//g'
}

osr() {
    [ -r /etc/os-release ] || return 0
    sed -n "s/^$1=//p" /etc/os-release 2>/dev/null | head -n 1 |
        sed -e 's/^"//' -e 's/"$//'
}

# Truncated sha256, matching the probe: sha256:<16 hex>. The raw machine-id is
# never emitted — it is a stable host identifier and the report only needs to
# compare hosts, not to know it.
hash16() {
    _h=""
    if command -v sha256sum >/dev/null 2>&1; then
        _h="$(printf '%s' "${1:-}" | sha256sum 2>/dev/null | cut -c1-16)"
    elif command -v openssl >/dev/null 2>&1; then
        _h="$(printf '%s' "${1:-}" | openssl dgst -sha256 2>/dev/null |
              sed 's/^.*= *//' | cut -c1-16)"
    fi
    [ -n "$_h" ] && printf 'sha256:%s' "$_h"
}

OS_ID="$(osr ID)"
OS_LIKE="$(osr ID_LIKE)"
case " $OS_ID $OS_LIKE " in
    *" debian "*|*" ubuntu "*) FAMILY="debian" ;;
    *" rhel "*|*" fedora "*|*" centos "*) FAMILY="rhel" ;;
    *" suse "*|*" sles "*|*" opensuse "*) FAMILY="suse" ;;
    *) FAMILY="other" ;;
esac

# ID_LIKE is a space-separated list; render it as a JSON array.
LIKE_JSON=""
for _w in $OS_LIKE; do
    [ -n "$LIKE_JSON" ] && LIKE_JSON="$LIKE_JSON, "
    LIKE_JSON="$LIKE_JSON\"$(js "$_w")\""
done

UPTIME="$(cut -d. -f1 /proc/uptime 2>/dev/null || echo 0)"
case "$UPTIME" in ''|*[!0-9]*) UPTIME=0 ;; esac

NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo "1970-01-01T00:00:00Z")"
BOOTED=""
if [ "$START" -gt 0 ] && [ "$UPTIME" -gt 0 ]; then
    BOOTED="$(date -u -d "@$((START - UPTIME))" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || true)"
fi

MACHINE_ID=""
[ -r /etc/machine-id ] && MACHINE_ID="$(hash16 "$(cat /etc/machine-id 2>/dev/null)")"
BOOT_ID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)"

REASON="identity_only mode: no python3 interpreter found"

emit_unsupported() {
    printf '    "%s": { "status": "unsupported", "reason": "%s" }' "$1" "$(js "$REASON")"
}

printf '{\n'
printf '  "schema_version": %s,\n' "$SCHEMA_VERSION"
printf '  "probe_version": "%s",\n' "$(js "$PROBE_VERSION")"
printf '  "probe_mode": "identity_only",\n'
printf '  "host": "%s",\n' "$(js "$HOST")"
printf '  "collected_at": "%s",\n' "$NOW"
printf '  "duration_ms": %s,\n' "$(( ($(date +%s 2>/dev/null || echo "$START") - START) * 1000 ))"
printf '  "budget": { "total_deadline_s": 120, "exceeded": false },\n'
printf '  "probes": {\n'

printf '    "identity": {\n'
printf '      "status": "ok",\n'
printf '      "data": {\n'
printf '        "hostname": "%s",\n' "$(js "$(uname -n 2>/dev/null || echo unknown)")"
printf '        "os": {\n'
printf '          "id": "%s",\n' "$(js "$OS_ID")"
printf '          "id_like": [%s],\n' "$LIKE_JSON"
printf '          "family": "%s",\n' "$(js "$FAMILY")"
printf '          "version_id": "%s",\n' "$(js "$(osr VERSION_ID)")"
printf '          "codename": "%s",\n' "$(js "$(osr VERSION_CODENAME)")"
printf '          "pretty_name": "%s"\n' "$(js "$(osr PRETTY_NAME)")"
printf '        },\n'
printf '        "kernel": {\n'
printf '          "release": "%s",\n' "$(js "$(uname -r 2>/dev/null)")"
printf '          "version": "%s",\n' "$(js "$(uname -v 2>/dev/null)")"
printf '          "arch": "%s"\n' "$(js "$(uname -m 2>/dev/null)")"
printf '        },\n'
[ -n "$MACHINE_ID" ] && printf '        "machine_id_hash": "%s",\n' "$(js "$MACHINE_ID")"
[ -n "$BOOT_ID" ] && printf '        "boot_id": "%s",\n' "$(js "$BOOT_ID")"
[ -n "$BOOTED" ] && printf '        "booted_at": "%s",\n' "$BOOTED"
printf '        "uptime_seconds": %s,\n' "$UPTIME"
# No lifecycle resolution here: the built-in EOL table is not part of
# this script. lifecycle.py fills it in — which
# is the whole reason resolution lives there and not in the probe.
printf '        "lifecycle": { "status": "unknown", "source": "none" }\n'
printf '      }\n'
printf '    },\n'

for _block in reboot packages update_automation services filesystems memory \
              load disk_health sshd sudo accounts listening_sockets firewall \
              mac world_writable certs time_sync dns containers backup modules logs; do
    emit_unsupported "$_block"
    [ "$_block" = "logs" ] || printf ','
    printf '\n'
done

printf '  },\n'

# Same formats as in probe.py.
printf '  "package_list": {\n'
RPM_FORMAT='%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SOURCERPM}|(none)|%{VENDOR}\n'
if ! command -v gzip >/dev/null 2>&1 || ! command -v base64 >/dev/null 2>&1; then
    printf '    "error": "gzip or base64 is missing"\n'
elif [ "$FAMILY" = debian ] && [ -r /var/lib/dpkg/status ]; then
    printf '    "format": "dpkg-status",\n    "gzip": "'
    gzip -c /var/lib/dpkg/status | base64 | tr -d '\n'
    printf '"\n'
elif command -v rpm >/dev/null 2>&1; then
    printf '    "format": "rpm-list",\n    "gzip": "'
    rpm -qa --qf "$RPM_FORMAT" 2>/dev/null | gzip -c | base64 | tr -d '\n'
    printf '"\n'
else
    printf '    "error": "neither dpkg nor rpm found"\n'
fi
printf '  }\n'
printf '}\n'
