#!/bin/bash
# Renews the pinned versions with checksums. Run it with the Python the package is meant for,
# then test the package again.
set -euo pipefail
cd "$(dirname "$0")"

lock() {
    local target="$1"; shift
    python3 -I -m pip install --quiet --disable-pip-version-check --dry-run --ignore-installed \
        --only-binary :all: --report - "$@" | python3 -I -c '
import json, sys

print("# Written by lock.sh. For x86_64 and Python %d.%d." % sys.version_info[:2])
packages = [(entry["metadata"], entry["download_info"]) for entry in json.load(sys.stdin)["install"]]
for meta, download in sorted(packages, key=lambda entry: entry[0]["name"].lower()):
    checksum = download["archive_info"]["hashes"]["sha256"]
    print("%s==%s --hash=sha256:%s" % (meta["name"], meta["version"], checksum))
' >"$target.new"
    mv "$target.new" "$target"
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
