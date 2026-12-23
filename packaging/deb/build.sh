#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only
# Builds the DEB into dist/. Needs Debian or Ubuntu with the Python version the package is
# meant for, and the libraries in libraries.txt, so that their packages can be named:
#   apt-get install python3-venv binutils curl git $(cat packaging/deb/libraries.txt)
set -euo pipefail
cd "$(dirname "$0")/../.."
. packaging/payload.sh

# Debian keeps licence texts and the copyright file below /usr/share/doc.
doc="$root/usr/share/doc/hlidskjalf"
mkdir -p "$(dirname "$doc")"
mv "$licenses" "$doc"
rmdir "$(dirname "$licenses")"
cp packaging/deb/copyright "$doc/copyright"

# Each library by the package that holds it on this system. With /usr merged, the package
# database may know a file below /lib or below /usr/lib.
owner_of() {
    local found
    for candidate in "$1" "$(readlink -f "$1")"; do
        for variant in "$candidate" "${candidate#/usr}" "/usr$candidate"; do
            if found="$(dpkg -S "$variant" 2>/dev/null)"; then
                echo "${found%%: *}"
                return
            fi
        done
    done
}

packages=()
missing=()
while read -r library; do
    path="$(ldconfig -p | awk -v name="$library" '$1 == name && /x86-64/ {print $NF; exit}')"
    owner=""
    if [ -n "$path" ]; then
        owner="$(owner_of "$path")"
    fi
    if [ -z "$owner" ]; then
        missing+=("$library")
    else
        packages+=("${owner%%:*}")  # without the architecture
    fi
done <"$work/libraries"
if [ ${#missing[@]} -gt 0 ]; then
    echo "No package found for: ${missing[*]}. Install it and add it to libraries.txt." >&2
    exit 1
fi
depends="python$python_version, openssh-client, hicolor-icon-theme"
depends+="$(printf '%s\n' "${packages[@]}" | sort -u | sed 's/^/, /' | tr -d '\n')"

. /etc/os-release
release="1~${ID}${VERSION_ID}"
mkdir "$root/DEBIAN"
cat >"$root/DEBIAN/control" <<CONTROL
Package: hlidskjalf
Version: $version-$release
Architecture: amd64
Maintainer: Hlidskjalf <327584814+isbjorn-io@users.noreply.github.com>
Installed-Size: $(du -sk --exclude=DEBIAN "$root" | cut -f1)
Depends: $depends
Section: admin
Priority: optional
Homepage: https://github.com/isbjorn-io/hlidskjalf
Description: Desktop app to check Linux servers and their vulnerabilities
 Hlidskjalf shows the health of Linux servers, matches their packages with
 known vulnerabilities and opens a terminal on them. Nothing is installed on
 the servers.
 .
 It contains Qt, Ansible and Trivy in fixed versions.
CONTROL
(cd "$root" && find . -path ./DEBIAN -prune -o -type f -printf '%P\0' | sort -z \
    | xargs -0 md5sum >DEBIAN/md5sums)
chmod 644 "$root/DEBIAN/control" "$root/DEBIAN/md5sums"
find "$root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
file="dist/hlidskjalf_${version}-${release}_amd64.deb"
dpkg-deb --root-owner-group -Zzstd -z19 --build "$root" "$file" >/dev/null
ls -lh "$file"
