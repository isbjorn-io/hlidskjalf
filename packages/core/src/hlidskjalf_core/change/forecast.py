# SPDX-License-Identifier: Apache-2.0
"""The package list of a server as it would be after an update."""

from __future__ import annotations

import base64
import gzip
import re
from collections.abc import Iterable, Mapping
from typing import Any

from hlidskjalf_core.change.models import Change
from hlidskjalf_core.collect.models import HostSnapshot
from hlidskjalf_core.collect.runner import package_text
from hlidskjalf_core.cve import packages as lists
from hlidskjalf_core.cve.match import _nevra

_KERNEL_RPM = re.compile(r"kernel(-uek|-rt)?-core$")
_KERNEL_DEB = re.compile(r"linux-image-(?:unsigned-)?(\d.*)")


def outdated(listed: Mapping[str, Any], changes: Iterable[Change]) -> list[str]:
    """Packages that the server has in another version than the stored list says."""
    installed = _installed(listed)
    return [
        change.name
        for change in changes
        if change.action != "install" and change.old not in installed.get(_key(change), ())
    ]


def missing(listed: Mapping[str, Any], changes: Iterable[Change]) -> list[str]:
    """Packages that are not in the version they should have after the update."""
    installed = _installed(listed)
    wrong = []
    for change in changes:
        versions = installed.get(_key(change), ())
        fine = change.new in versions if change.new else change.old not in versions
        if not fine:
            wrong.append(change.name)
    return wrong


def after(
    snapshot: HostSnapshot, listed: Mapping[str, Any], changes: list[Change]
) -> tuple[HostSnapshot, dict[str, Any]]:
    """Server and package list after the update, and before a reboot."""
    text = package_text(listed)
    text = (_dpkg if listed["format"] == "dpkg-status" else _rpm)(text, changes)
    result = dict(listed, gzip=base64.b64encode(gzip.compress(text.encode(), 1)).decode())
    if listed.get("advisories") is not None:
        result["advisories"] = _advisories(listed["advisories"], changes)
    snapshot = snapshot.model_copy(deep=True)
    for change in changes:
        if change.action == "remove":
            continue
        if _KERNEL_RPM.match(change.name):
            version = change.new.split(":", 1)[-1]
            snapshot.reboot.newest_installed_kernel = f"{version}.{change.arch}"
        elif found := _KERNEL_DEB.match(change.name):
            snapshot.reboot.newest_installed_kernel = found.group(1)
    return snapshot, result


def _key(change: Change) -> tuple[str, str]:
    return change.name, change.arch


def _installed(listed: Mapping[str, Any]) -> dict[tuple[str, str], set[str]]:
    found: dict[tuple[str, str], set[str]] = {}
    text = package_text(listed)
    if listed["format"] == "dpkg-status":
        for package in lists.parse("dpkg-status", text):
            found.setdefault((package.name, package.arch), set()).add(package.version)
    else:
        for fields in _lines(text):
            version = f"{fields[1]}:{fields[2]}-{fields[3]}"
            found.setdefault((fields[0], fields[4]), set()).add(version)
    return found


def _dpkg(text: str, changes: list[Change]) -> str:
    kept = []
    gone = {_key(change) for change in changes}
    for package, block in lists._dpkg(text):
        if (package.name, package.arch) not in gone:
            kept.append(block.strip())
    for change in changes:
        if change.action != "remove":
            kept.append(
                f"Package: {change.name}\nStatus: install ok installed\n"
                f"Architecture: {change.arch}\nSource: {change.source or change.name}\n"
                f"Version: {change.new}"
            )
    return "\n\n".join(kept) + "\n"


def _lines(text: str) -> list[list[str]]:
    return [fields for _, fields in lists._rpm(text)]


def _rpm(text: str, changes: list[Change]) -> str:
    lines = _lines(text)
    old = {(*_key(change), change.old) for change in changes if change.action != "install"}
    modules = {fields[0]: fields[6:] for fields in lines}
    kept = [
        fields
        for fields in lines
        if (fields[0], fields[4], f"{fields[1]}:{fields[2]}-{fields[3]}") not in old
    ]
    for change in changes:
        if change.action != "remove":
            epoch, _, version = change.new.partition(":")
            version, _, release = version.rpartition("-")
            # A module stream stays the same. dnf does not say which one a new package has.
            rest = modules.get(change.name, ["(none)", ""])
            kept.append([change.name, epoch, version, release, change.arch, change.source, *rest])
    return "".join("|".join(fields) + "\n" for fields in kept)


def _advisories(advisories: list[dict[str, Any]], changes: list[Change]) -> list[dict[str, Any]]:
    """Without those that the update fulfils."""
    new = {_key(change): change.new.split(":", 1)[-1] for change in changes if change.new}
    left = []
    for advisory in advisories:
        packages = []
        for update in advisory["packages"]:
            name, arch, fixed = _nevra(update)
            if lists.compare_rpm(new.get((name, arch), ""), fixed) < 0:
                packages.append(update)
        if packages:
            left.append(dict(advisory, packages=packages))
    return left
