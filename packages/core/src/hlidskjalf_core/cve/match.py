# SPDX-License-Identifier: Apache-2.0
"""Vulnerabilities of one server from its stored package list.

The result is only as good as what was checked, so everything that was not
is returned as a gap.
"""

from __future__ import annotations

import datetime as dt
import re
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from hlidskjalf_core.collect.models import HostSnapshot, LifecycleStatus, OsInfo, ProbeStatus
from hlidskjalf_core.collect.runner import package_text
from hlidskjalf_core.cve import packages as lists
from hlidskjalf_core.cve.models import Finding, Gap
from hlidskjalf_core.cve.packages import Package
from hlidskjalf_core.cve.trivy import Trivy
from hlidskjalf_core.errors import CveError

# What Trivy calls the distributions whose data it has.
_FAMILIES = {
    "almalinux": "alma",
    "rocky": "rocky",
    "rhel": "redhat",
    "centos": "centos",
    "ol": "oracle",
}
# Rebuilds of RHEL whose own data only lists what is fixed already.
_REBUILDS = {"almalinux", "rocky"}
# Packages that only a kernel's source builds. Going by "linux-" in the source name
# would also drop unrelated software such as linux-ftpd, without anyone noticing.
_KERNEL_PACKAGE = re.compile(
    r"linux-(image|modules|headers)-(unsigned-)?\d|linux-libc-dev$|kernel(-\w+)?-core$|kernel$"
)
_FEDORA_SEVERITY = {
    "critical": "CRITICAL",
    "important": "HIGH",
    "moderate": "MEDIUM",
    "low": "LOW",
}
METADATA_HOURS = 48
_CONTAINERS = {"lxc", "lxc-libvirt", "openvz", "docker", "podman", "systemd-nspawn"}


def packages_of(
    snapshot: HostSnapshot, listed: Mapping[str, Any], trivy: Trivy
) -> tuple[list[Finding], list[Gap]]:
    """Vulnerabilities in the installed packages of a server."""
    os = snapshot.identity.os
    text = package_text(listed)
    installed = lists.parse(listed["format"], text)
    if not installed:
        return [], [Gap("The package list is empty.")]
    if os.id == "fedora":
        return _fedora(snapshot, listed, installed)
    # Old kernels stay installed and headers never run. Leaving them out here also
    # saves Trivy from repeating thousands of vulnerabilities for each of them.
    kernels = {
        _kernel_package(snapshot.identity.kernel.release, installed),
        _kernel_package(snapshot.reboot.newest_installed_kernel, installed),
    }
    sources = _kernel_sources(installed)
    installed = [p for p in installed if p in kernels or p.source not in sources]
    text = lists.only(listed["format"], text, installed)

    if listed["format"] == "dpkg-status" and os.id in ("debian", "ubuntu"):

        def scan(folder: Path, _family: str) -> dict[str, Any]:
            lists.write_dpkg_root(folder, os, text)
            return trivy.match_folder(folder)

        family = os.id
    elif listed["format"] == "rpm-list" and os.id in _FAMILIES and "stream" not in _name(os):

        def scan(folder: Path, family: str) -> dict[str, Any]:
            bill = folder / "host.cdx.json"
            lists.write_rpm_bill(bill, family, os.version_id, text)
            return trivy.match_bill(bill)

        family = _FAMILIES[os.id]
    else:
        return [], [
            Gap("There is no vulnerability data for {system}.", system=os.pretty_name or os.id)
        ]

    findings, gaps = _scan(scan, family, installed)
    if snapshot.identity.lifecycle.status is LifecycleStatus.EOL:
        gaps.append(Gap("This version is no longer supported, new vulnerabilities are missing."))
    if os.id in _REBUILDS:
        try:
            other, _ = _scan(scan, "redhat", installed)
        except CveError as exc:
            gaps.append(Gap("The comparison with Red Hat's data failed: {reason}", reason=str(exc)))
        else:
            known = {(finding.id, finding.package) for finding in findings}
            for finding in other:
                if (finding.id, finding.package) not in known:
                    finding.hint_from, finding.hint_fixed = "Red Hat", finding.fixed
                    finding.fixed = ""
                    findings.append(finding)
    findings, kernel_gaps = _only_running_kernel(findings, installed, snapshot)
    return _merge(findings), gaps + kernel_gaps


def _name(os: OsInfo) -> str:
    return os.pretty_name.lower()


def _scan(
    scan: Callable[[Path, str], dict[str, Any]], family: str, installed: list[Package]
) -> tuple[list[Finding], list[Gap]]:
    with tempfile.TemporaryDirectory(prefix="hlidskjalf-") as folder:
        report = scan(Path(folder), family)
    results = [entry for entry in report.get("Results") or [] if entry.get("Class") == "os-pkgs"]
    seen = sum(len(entry.get("Packages") or []) for entry in results)
    # Trivy ends without an error and without findings if it does not recognise the system.
    if not results or not seen:
        raise CveError("Trivy did not recognise the packages.")
    gaps = []
    if seen < len(installed):
        gaps.append(
            Gap(
                "Trivy only read {seen} of {count} packages.",
                seen=seen,
                count=len(installed),
            )
        )
    return [finding for entry in results for finding in _findings(entry)], gaps


def of_image(report: Mapping[str, Any], image: str) -> tuple[list[Finding], list[Gap]]:
    """Vulnerabilities from the match of an image's bill of materials."""
    results = report.get("Results") or []
    findings = [finding for entry in results for finding in _findings(entry)]
    for finding in findings:
        finding.image = image
    gaps = []
    if not any(entry.get("Packages") for entry in results):
        gaps.append(Gap("No known packages were found in the image {image}.", image=image))
    return _merge(findings), gaps


def _findings(result: Mapping[str, Any]) -> list[Finding]:
    sources = {
        package.get("Name"): package.get("SrcName") for package in result.get("Packages") or []
    }
    found = []
    for entry in result.get("Vulnerabilities") or []:
        scores = [
            float(score)
            for values in (entry.get("CVSS") or {}).values()
            for key, score in values.items()
            if key in ("V4Score", "V3Score") and isinstance(score, (int, float))
        ]
        name = entry["PkgName"]
        found.append(
            Finding(
                id=entry["VulnerabilityID"],
                package=sources.get(name) or name,
                packages=[name],
                installed=entry.get("InstalledVersion", ""),
                fixed=entry.get("FixedVersion", ""),
                severity=entry.get("Severity", "UNKNOWN"),
                status=entry.get("Status", ""),
                cvss=max(scores, default=0.0),
                title=entry.get("Title", ""),
                url=entry.get("PrimaryURL", ""),
            )
        )
    return found


def _merge(findings: list[Finding]) -> list[Finding]:
    """One entry per vulnerability and source package instead of one per binary package."""
    merged: dict[tuple, Finding] = {}
    for finding in findings:
        key = (finding.id, finding.package, finding.installed, finding.fixed, finding.hint_from)
        if key in merged:
            known = merged[key]
            known.packages = sorted({*known.packages, *finding.packages})
        else:
            merged[key] = finding
    return list(merged.values())


def _only_running_kernel(
    findings: list[Finding], installed: list[Package], snapshot: HostSnapshot
) -> tuple[list[Finding], list[Gap]]:
    """Only the running kernel counts. The newest installed one shows what a reboot would fix."""
    release = snapshot.identity.kernel.release
    sources = _kernel_sources(installed)
    others = [finding for finding in findings if finding.package not in sources]
    if snapshot.identity.virtualization.type in _CONTAINERS:
        return others, [Gap("The kernel belongs to the host of this container.")]
    running = _kernel_package(release, installed)
    if running is None:
        return others, [
            Gap("The running kernel {release} is not from an installed package.", release=release)
        ]

    def of(package: Package) -> dict[tuple[str, str], Finding]:
        return {
            (finding.id, finding.hint_from): finding
            for finding in findings
            if package.name in finding.packages and _same(finding.installed, package.version)
        }

    affected = of(running)
    newest = _kernel_package(snapshot.reboot.newest_installed_kernel, installed)
    fixed = set()
    if newest and newest != running:
        fixed = affected.keys() - of(newest).keys()
    for key, finding in affected.items():
        finding.package, finding.packages = "kernel", [running.name]
        finding.needs_reboot = key in fixed
    return others + list(affected.values()), []


def _kernel_sources(installed: list[Package]) -> set[str]:
    sources = {package.source for package in installed if _KERNEL_PACKAGE.match(package.name)}
    # The name under which write_dpkg_root passes Debian's signed kernel to Trivy.
    signed = any(source.startswith("linux-signed") for source in sources)
    return sources | {"linux"} if signed else sources


def _kernel_package(release: str, installed: list[Package]) -> Package | None:
    """The package a kernel was started from, by the output of `uname -r`."""
    if not release:
        return None
    # Ubuntu first: its linux-image comes from linux-signed, for which there is no data.
    names = [f"linux-modules-{release}", f"linux-image-{release}"]
    by_name = {package.name: package for package in installed}
    for name in names:
        if name in by_name:
            return by_name[name]
    for package in installed:
        if package.name in ("kernel-core", "kernel-uek-core", "kernel-rt-core", "kernel") and (
            release in (package.version, f"{package.version}.{package.arch}")
        ):
            return package
    return None


def kernel_known(snapshot: HostSnapshot, listed: Mapping[str, Any]) -> bool:
    """Whether a missing vulnerability of the kernel means that it is not affected."""
    if snapshot.identity.os.id == "fedora" or snapshot.identity.virtualization.type in _CONTAINERS:
        return False
    installed = lists.parse(listed["format"], package_text(listed))
    return _kernel_package(snapshot.identity.kernel.release, installed) is not None


def _same(trivy_version: str, version: str) -> bool:
    return trivy_version.split(":", 1)[-1] == version.split(":", 1)[-1]


def _fedora(
    snapshot: HostSnapshot, listed: Mapping[str, Any], installed: list[Package]
) -> tuple[list[Finding], list[Gap]]:
    gaps = [Gap("On Fedora only vulnerabilities with an available update are known.")]
    advisories = listed.get("advisories")
    if advisories is None:
        return [], [Gap("dnf on the server could not list its security updates."), *gaps]
    age = snapshot.packages.metadata_age_hours
    if age is None or age > METADATA_HOURS:
        gaps.append(
            Gap("The package data on the server is {hours} hours old.", hours=round(age))
            if age is not None
            else Gap("The age of the package data on the server is unknown.")
        )
    versions = {package.name: package for package in installed}
    running = snapshot.identity.kernel.release.rpartition(".")[0]
    newest = snapshot.reboot.newest_installed_kernel.rpartition(".")[0]
    findings = []
    for advisory in advisories:
        for update in advisory["packages"]:
            name, _, fixed = _nevra(update)
            current = versions.get(name)
            source = current.source if current else name
            waiting = source == "kernel" and running != newest
            for cve in advisory["cves"] or [advisory["id"]]:
                findings.append(
                    Finding(
                        id=cve,
                        package=source,
                        packages=[name],
                        installed=current.version if current else "",
                        fixed=fixed,
                        severity=_FEDORA_SEVERITY.get(
                            str(advisory.get("severity")).lower(), "UNKNOWN"
                        ),
                        status="fixed",
                        needs_reboot=waiting and lists.compare_rpm(newest, fixed) >= 0,
                        title=advisory.get("title") or "",
                        url=f"https://bodhi.fedoraproject.org/updates/{advisory['id']}",
                    )
                )
    return _merge(findings), gaps


def _nevra(text: str) -> tuple[str, str, str]:
    """Name, architecture and version-release from "bash-5.3.0-2.fc44.x86_64"."""
    rest, _, arch = text.rpartition(".")
    name, version, release = rest.rsplit("-", 2)
    return name, arch, f"{version.split(':', 1)[-1]}-{release}"


def images_of(snapshot: HostSnapshot) -> tuple[dict[str, str], list[Gap]]:
    """Images in use: repository@digest and the name to show. Also what cannot be checked."""
    block = snapshot.containers
    if not block.usable:
        if block.status is ProbeStatus.UNSUPPORTED and not block.missing_privilege:
            return {}, []  # no container engine
        return {}, [Gap("The containers are not visible: {reason}", reason=block.reason)]
    gaps = []
    if block.missing_privilege or block.images.truncated or block.containers.truncated:
        gaps.append(Gap("Some containers are not visible: {reason}", reason=block.reason or "…"))
    found = {}
    for image in block.images.items:
        shown = (image.tags or [image.id or "?"])[0]
        if image.digests:
            found[image.digests[0]] = shown
        else:
            gaps.append(
                Gap("The image {image} was built on the server and is not checked.", image=shown)
            )
    return found, gaps


def age_gap(database_at: dt.datetime | None, now: dt.datetime) -> list[Gap]:
    if database_at and now - database_at > dt.timedelta(days=3):
        return [Gap("The vulnerability data is {days} days old.", days=(now - database_at).days)]
    return []
