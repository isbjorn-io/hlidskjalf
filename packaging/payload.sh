# SPDX-License-Identifier: GPL-3.0-only
# Shared by rpm/build.sh and deb/build.sh, which source it from the top of the repository.
# Prepares everything that goes below / in "$work/root" and writes the system libraries it
# needs, one name per line, to "$work/libraries". Needs python3 with venv, binutils and curl.

TRIVY=0.77.0
TRIVY_SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
PREFIX=/usr/lib/hlidskjalf

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}"
downloads="${HLID_DOWNLOADS:-$PWD/dist/downloads}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
root="$work/root"
env="$root$PREFIX"
licenses="$root/usr/share/licenses/hlidskjalf"
mkdir -p "$downloads" "$root/usr/bin" "$licenses" dist
version="$(sed -n 's/^version = "\(.*\)"/\1/p' packages/app/pyproject.toml)"
python_version="$(python3 -I -c 'import sys; print("%d.%d" % sys.version_info[:2])')"

archive="$downloads/trivy_${TRIVY}_Linux-64bit.tar.gz"
if [ ! -f "$archive" ]; then
    curl -fsSL -o "$archive.part" \
        "https://github.com/aquasecurity/trivy/releases/download/v$TRIVY/$(basename "$archive")"
    mv "$archive.part" "$archive"
fi
echo "$TRIVY_SHA256  $archive" | sha256sum --check --quiet

# Our own wheels, built with fixed tools. The pip of this environment also fills the one of
# the package, so the pip of the system is not needed.
python3 -I -m venv "$work/tools"
tools() { "$work/tools/bin/pip" --disable-pip-version-check --quiet "$@"; }
tools install --require-hashes --only-binary :all: -r packaging/requirements-build.txt
for package in core app; do
    (cd "packages/$package" && "$work/tools/bin/hatchling" build -t wheel -d "$work/wheels" >/dev/null 2>&1)
done

# The environment without pip, because nobody should change it later.
python3 -I -m venv --without-pip "$env"
tools --python "$env/bin/python3" install --no-compile --require-hashes --only-binary :all: \
    -r packaging/requirements.txt
tools --python "$env/bin/python3" install --no-compile --no-deps --no-index "$work"/wheels/*.whl

python3 -I packaging/prepare.py "$root" "$env" "$work/libraries"
mkdir "$licenses/trivy"
tar -xzf "$archive" -C "$env/bin" trivy
tar -xzf "$archive" -C "$licenses/trivy" LICENSE
printf 'trivy %s\n  licence: Apache-2.0\n  source: https://github.com/aquasecurity/trivy/tree/v%s\n' \
    "$TRIVY" "$TRIVY" >>"$licenses/THIRD-PARTY.txt"
mkdir "$licenses/xterm.js"
cp packages/app/src/hlidskjalf/xterm/LICENSE "$licenses/xterm.js/"
printf 'xterm.js 6.0.0\n  licence: MIT\n  source: https://github.com/xtermjs/xterm.js\n' \
    >>"$licenses/THIRD-PARTY.txt"
cp packages/app/LICENSE "$licenses/GPL-3.0.txt"
cp packages/core/LICENSE "$licenses/Apache-2.0.txt"
cp packaging/licenses/LGPL-3.0.txt "$licenses/"

# Scripts and the environment know the folder they were created in. -I keeps out
# PYTHONPATH and packages in the home directory.
rm -f "$env"/bin/{activate*,Activate.ps1,pyside6-*,pip*,ansible-test} "$env/.gitignore"
rm -rf "$env"/lib/python3.*/site-packages/ansible_test
for script in "$env"/bin/*; do
    if [ ! -L "$script" ] && head -c 2 "$script" | grep -q '#!'; then
        sed -i "1s|.*|#!$PREFIX/bin/python3 -I|" "$script"
    fi
done
sed -i '/^command = /d' "$env/pyvenv.cfg"
# Name the interpreter of this exact version: on Debian and Ubuntu /usr/bin/python3 comes from
# another package than /usr/bin/python3.12.
ln -sfn "/usr/bin/python$python_version" "$env/bin/python$python_version"
ln -sfn "python$python_version" "$env/bin/python3"
ln -sfn "python$python_version" "$env/bin/python"
find "$env" -path '*.dist-info/direct_url.json' -delete
python3 -I -m compileall -q -j 0 -s "$root" --invalidation-mode unchecked-hash "$env/lib"
if grep -rIl "$work" "$root"; then
    echo "The files above still name the build folder." >&2
    exit 1
fi

ln -s "../lib/hlidskjalf/bin/hlid" "$root/usr/bin/hlid"
install -Dm644 packaging/desktop/hlidskjalf.desktop -t "$root/usr/share/applications"
install -Dm644 packaging/desktop/hlidskjalf.svg -t "$root/usr/share/icons/hicolor/scalable/apps"
chmod -R u+w,go-w,a+rX "$root"
