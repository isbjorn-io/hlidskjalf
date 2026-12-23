#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only
# Builds the RPM into dist/. Needs Fedora with the Python version the package is meant for:
#   dnf install python3-pip rpm-build binutils
set -euo pipefail
cd "$(dirname "$0")/../.."
. packaging/payload.sh

sed 's/.*/Requires: &()(64bit)/' "$work/libraries" >"$work/requires"
rpmbuild -bb --quiet \
    --define "_topdir $work/rpmbuild" --define "_rpmdir $PWD/dist" --define "_rpmfilename %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm" \
    --define "app_version $version" --define "payload $work" \
    --define "python_version $python_version" \
    --define "_binary_payload w12T0.zstdio" --define "use_source_date_epoch_as_buildtime 1" \
    --define "clamp_mtime_to_source_date_epoch 1" --define "_buildhost localhost" \
    packaging/rpm/hlidskjalf.spec
ls -lh dist/*.rpm
