#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only
# Renews the pinned versions with checksums, for every Python version a package is built for:
# 3.12 (Ubuntu 24.04), 3.13 (Debian 13) and 3.14 (Fedora 43 and 44). Any Python 3.11 or later
# can run it. Test the packages again afterwards.
# With --keep the versions stay as they are and only checksums are added.
set -euo pipefail
cd "$(dirname "$0")"

PYTHONS=(3.12 3.13 3.14)
# The oldest C library among the systems: Ubuntu 24.04 has glibc 2.39.
GLIBC=39

platforms=(--platform linux_x86_64 --platform manylinux2014_x86_64)
for minor in $(seq 17 "$GLIBC"); do
    platforms+=(--platform "manylinux_2_${minor}_x86_64")
done

keep=()
if [ "${1:-}" = "--keep" ]; then
    keep=(-c "$(mktemp)")
fi

lock() {
    local target="$1"; shift
    local reports=()
    if [ ${#keep[@]} -gt 0 ]; then
        sed -n 's/^\([^#][^ ]*\) .*/\1/p' "$target" >"${keep[1]}"
    fi
    for python in "${PYTHONS[@]}"; do
        local report
        report="$(mktemp)"
        reports+=("$report")
        python3 -I -m pip install --quiet --disable-pip-version-check --dry-run \
            --ignore-installed --only-binary :all: --implementation cp \
            --python-version "$python" --abi "cp${python/./}" --abi abi3 --abi none \
            "${platforms[@]}" ${keep[@]+"${keep[@]}"} --report "$report" "$@"
    done
    python3 -I - "$target" "${PYTHONS[*]}" "${reports[@]}" <<'EOF'
import json, sys

target, pythons, *reports = sys.argv[1:]
versions, hashes = {}, {}
for report in reports:
    with open(report) as file:
        for entry in json.load(file)["install"]:
            name, version = entry["metadata"]["name"], entry["metadata"]["version"]
            if versions.setdefault(name, version) != version:
                sys.exit(f"{name}: {versions[name]} for one Python, {version} for another")
            checksum = entry["download_info"]["archive_info"]["hashes"]["sha256"]
            hashes.setdefault(name, []).append(checksum)
lines = [f"# Written by lock.sh. For x86_64, glibc 2.39 or later and Python {pythons}."]
for name in sorted(versions, key=str.lower):
    checks = " ".join(f"--hash=sha256:{h}" for h in dict.fromkeys(hashes[name]))
    lines.append(f"{name}=={versions[name]} {checks}")
with open(target + ".new", "w") as file:
    file.write("\n".join(lines) + "\n")
EOF
    mv "$target.new" "$target"
    rm -f "${reports[@]}"
}

mapfile -t needed < <(python3 -I -c '
import tomllib

for name in ("core", "app"):
    with open(f"../packages/{name}/pyproject.toml", "rb") as file:
        for entry in tomllib.load(file)["project"]["dependencies"]:
            if not entry.startswith("hlidskjalf"):
                print(entry)
')
ansible="$(grep '^ansible-core==' ../requirements-dev.txt)"
lock requirements.txt "${needed[@]}" "$ansible"
lock requirements-build.txt "hatchling>=1.27"
