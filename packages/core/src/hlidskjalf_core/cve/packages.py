# SPDX-License-Identifier: Apache-2.0
"""The package list of a server, and handing it to Trivy in a form it understands."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from itertools import zip_longest
from pathlib import Path
from urllib.parse import quote

from hlidskjalf_core.collect.models import OsInfo


@dataclass(frozen=True)
class Package:
    name: str
    version: str  # without epoch, for rpm with the release
    source: str
    arch: str = ""


def parse(kind: str, text: str) -> list[Package]:
    entries = _dpkg(text) if kind == "dpkg-status" else _rpm(text)
    return [package for package, _ in entries]


def only(kind: str, text: str, wanted: list[Package]) -> str:
    """The same list, shortened to some packages."""
    keep = set(wanted)
    if kind == "dpkg-status":
        return "\n\n".join(block for package, block in _dpkg(text) if package in keep) + "\n"
    return "".join("|".join(fields) + "\n" for package, fields in _rpm(text) if package in keep)


def _dpkg(text: str) -> Iterable[tuple[Package, str]]:
    for block in re.split(r"\n\s*\n", text):
        fields = dict(re.findall(r"^([A-Za-z-]+): *(.*)$", block, re.M))
        if fields.get("Status", "").endswith(" installed") and "Package" in fields:
            source = fields.get("Source", fields["Package"]).split(" ")[0]
            package = Package(
                fields["Package"],
                fields.get("Version", ""),
                source,
                fields.get("Architecture", ""),
            )
            yield package, block


def _rpm(text: str) -> Iterable[tuple[Package, list[str]]]:
    for line in text.splitlines():
        fields = line.split("|", 7)
        if len(fields) != 8 or fields[0] == "gpg-pubkey":
            continue
        name, _, version, release, arch, source, _, _ = fields
        yield Package(name, f"{version}-{release}", _source(source)[0] or name, arch), fields


def _source(file: str) -> tuple[str, str, str]:
    """Name, version and release from "bash-5.1.8-9.el9.src.rpm"."""
    parts = re.sub(r"\.(no)?src\.rpm$", "", file).rsplit("-", 2)
    return (parts[0], parts[1], parts[2]) if len(parts) == 3 else ("", "", "")


def write_dpkg_root(folder: Path, os: OsInfo, text: str) -> None:
    """A folder with the few files from which Trivy recognises Debian and Ubuntu."""
    if os.id == "debian":
        # Debian's data uses the source name "linux", but the installed package is
        # built from "linux-signed-amd64". Trivy would find no kernel CVE at all.
        text = re.sub(r"^Source: linux-signed-\S+.*$", "Source: linux", text, flags=re.M)
    files = {
        "var/lib/dpkg/status": text,
        "etc/os-release": f'ID={os.id}\nVERSION_ID="{os.version_id}"\n',
    }
    if os.id == "ubuntu":
        files["etc/lsb-release"] = f"DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE={os.version_id}\n"
    else:
        files["etc/debian_version"] = f"{os.version_id}\n"
    for name, content in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def write_rpm_bill(path: Path, family: str, version: str, text: str) -> None:
    """A CycloneDX file with the same details Trivy reads from an RPM database."""
    components = [
        {
            "bom-ref": "os",
            "type": "operating-system",
            "name": family,
            "version": version,
            "properties": _properties({"Class": "os-pkgs", "Type": family}),
        }
    ]
    for number, (package, fields) in enumerate(_rpm(text)):
        _, epoch, _, _, arch, source_file, module, _ = fields
        properties = {"PkgType": family}
        source, source_version, source_release = _source(source_file)
        if source:
            properties |= {
                "SrcName": source,
                "SrcVersion": source_version,
                "SrcRelease": source_release,
            }
        suffix = ""
        if epoch not in ("0", "(none)", ""):
            suffix = f"&epoch={epoch}"
            if source:
                properties["SrcEpoch"] = epoch
        if module not in ("(none)", ""):
            properties["Modularitylabel"] = module
        purl = f"pkg:rpm/{family}/{quote(package.name, safe='')}@{quote(package.version, safe='')}"
        components.append(
            {
                "bom-ref": f"p{number}",
                "type": "library",
                "name": package.name,
                "version": package.version,
                "purl": f"{purl}?arch={arch}&distro={family}-{version}{suffix}",
                "properties": _properties(properties),
            }
        )
    bill = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"bom-ref": "host", "type": "application", "name": "host"}},
        "components": components,
        "dependencies": [
            {"ref": "host", "dependsOn": ["os"]},
            {"ref": "os", "dependsOn": [entry["bom-ref"] for entry in components[1:]]},
        ],
    }
    path.write_text(json.dumps(bill), encoding="utf-8")


def _properties(values: dict[str, str]) -> list[dict[str, str]]:
    return [{"name": f"aquasecurity:trivy:{key}", "value": value} for key, value in values.items()]


def compare_rpm(one: str, other: str) -> int:
    """-1, 0 or 1 for VERSION-RELEASE without epoch, by the rules of rpm."""
    for a, b in zip_longest(one.split("-"), other.split("-"), fillvalue=""):
        if result := _compare(a, b):
            return result
    return 0


def _compare(one: str, other: str) -> int:
    pattern = r"\d+|[A-Za-z]+|~|\^"
    for a, b in zip_longest(re.findall(pattern, one), re.findall(pattern, other)):
        if a == b:
            continue
        # "~" is older than the end, "^" newer than the end and older than anything else.
        for mark, weight in (("~", -1), ("^", 1)):
            if a == mark:
                return -1 if weight < 0 or b is not None else 1
            if b == mark:
                return 1 if weight < 0 or a is not None else -1
        if a is None or b is None:
            return -1 if a is None else 1
        if a.isdigit() != b.isdigit():
            return 1 if a.isdigit() else -1
        x, y = (int(a), int(b)) if a.isdigit() else (a, b)
        if x != y:
            return 1 if x > y else -1
    return 0
