# Packages

There is an RPM for Fedora 43 and 44 and a DEB each for Ubuntu 24.04 and Debian 13. All of them
install to `/usr/lib/hlidskjalf` a Python environment with the app, Qt, Ansible and Trivy in fixed
versions. Python itself and all other system libraries come from the distribution. Each package
fits one Python version only: 3.14 for Fedora, 3.12 for Ubuntu 24.04, 3.13 for Debian 13. When a
distribution moves to another Python, a new build is needed.

After installing, Hlidskjalf is in the application menu and `hlid` in the terminal.

## Building

`rpm/build.sh` and `deb/build.sh` build into `dist/`. Both need the system they build for and
network access. The easiest way is a container:

```
podman run --rm -v "$PWD":/w:z -w /w registry.fedoraproject.org/fedora:43 sh -c \
  'dnf -y install python3-pip rpm-build binutils git-core && packaging/rpm/build.sh'

podman run --rm -v "$PWD":/w:z -w /w docker.io/library/debian:13 sh -c \
  'apt-get update && apt-get install -y --no-install-recommends python3-venv binutils curl \
   ca-certificates git $(cat packaging/deb/libraries.txt) && packaging/deb/build.sh'
```

For Ubuntu replace `debian:13` with `ubuntu:24.04`.

Install with `sudo dnf install ./dist/hlidskjalf-*.rpm` or `sudo apt install ./dist/hlidskjalf_*.deb`.
`check-installed.sh` then checks that the app starts and finds its Ansible and Trivy.

## What happens during the build

`payload.sh` does the part both packages share. It builds the wheels of the app, installs them with
the pinned libraries into the environment, adds Trivy and the licence texts, and points every
script at the environment.

`prepare.py` removes the parts of Qt that the app does not load. If the app needs another Qt
module, it must be added to `MODULES` there. The script also lists the system libraries that are
needed. The RPM requires them by their names. The DEB build looks up the package that holds each
library on the build system, so these packages must be installed there. They are listed in
`deb/libraries.txt`. If one is missing, the build names the library.

Licence texts and sources of all parts are in `/usr/share/licenses/hlidskjalf` (RPM) or
`/usr/share/doc/hlidskjalf` (DEB), with an overview in `THIRD-PARTY.txt`.

## Renewing versions

`lock.sh` rewrites `requirements.txt` and `requirements-build.txt` with checksums for Python 3.12,
3.13 and 3.14. `lock.sh --keep` keeps the versions and only renews the checksums, for example
after adding a Python version. The version of Ansible is in `requirements-dev.txt`, the version of
Trivy with its checksum in `payload.sh`.

## Signing

The builds do not sign. An RPM is signed afterwards with your own key:
`rpmsign --addsign --key-id=KEY dist/hlidskjalf-*.rpm`. `dnf` points out when it installs a local
package without checking a signature.

Debian and Ubuntu do not check signatures of single DEB files. What they check is the signed
`Release` file of an APT repository. To distribute the DEBs that way, put them in a repository,
for example with `reprepro` or `aptly`, and sign it with your key. Users then add the public key
and the repository to their sources.
