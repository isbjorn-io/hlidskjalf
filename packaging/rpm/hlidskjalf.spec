# SPDX-License-Identifier: GPL-3.0-only
# Packs the folder that build.sh has prepared. Not meant to be built on its own.
%global debug_package %{nil}
%global _build_id_links none
# The files are finished. Fedora's scripts would strip and recompile them.
%global __os_install_post %{nil}

Name:           hlidskjalf
Version:        %{app_version}
Release:        1
Summary:        Desktop app to check Linux servers and their vulnerabilities
License:        GPL-3.0-only AND Apache-2.0 AND GPL-3.0-or-later AND LGPL-3.0-only AND MIT AND MIT-0 AND BSD-3-Clause AND ISC AND PSF-2.0
ExclusiveArch:  x86_64

# The bundled libraries are for this app only, so nothing is provided to others.
# What they need from the system is determined by build.sh.
AutoReqProv:    no
%include %{payload}/requires
Requires:       python(abi) = %{python_version}
Requires:       openssh-clients
Requires:       hicolor-icon-theme

%description
Hlidskjalf shows the health of Linux servers, matches their packages with
known vulnerabilities and opens a terminal on them. Nothing is installed on
the servers.
It contains Qt, Ansible and Trivy in fixed versions.

%install
cp -a %{payload}/root/. %{buildroot}/

%files
/usr/bin/hlid
/usr/lib/hlidskjalf
/usr/share/applications/hlidskjalf.desktop
/usr/share/icons/hicolor/scalable/apps/hlidskjalf.svg
%license /usr/share/licenses/hlidskjalf

%changelog
* Mon Dec 21 2026 Björn Ohlrich - 0.1.0-1
- First package
