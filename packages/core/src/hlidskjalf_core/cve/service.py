# SPDX-License-Identifier: Apache-2.0
"""Matches the stored state of a workspace. Servers and clusters are not contacted."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import threading
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hlidskjalf_core.cluster.clusters import Cluster
from hlidskjalf_core.cluster.models import ClusterSnapshot
from hlidskjalf_core.cluster.service import CLUSTER
from hlidskjalf_core.collect.models import HostSnapshot
from hlidskjalf_core.collect.parse import parse_document
from hlidskjalf_core.collect.service import HOST, PACKAGES
from hlidskjalf_core.cve import feeds, match, workarounds
from hlidskjalf_core.cve.models import Finding, Gap, Report, ranking
from hlidskjalf_core.cve.trivy import Cancelled, Login, Trivy, third_party
from hlidskjalf_core.errors import CveError
from hlidskjalf_core.storage import Database

CVES = "cves"
# Apart from those of servers, because a cluster may have the name of a server.
CLUSTER_CVES = "cluster_cves"
# Changing how results are built must renew stored ones.
RULES = 4
PARALLEL = 3

Logins = Callable[[str], Login | None]


@dataclass(frozen=True)
class _Image:
    """An image to examine: repository@digest, and the name to show."""

    digest: str
    name: str
    platform: str = ""
    apps: tuple[str, ...] = ()
    more: int = 0

    @property
    def key(self) -> str:
        return f"{self.digest}|{self.platform}" if self.platform else self.digest


@dataclass
class _Input:
    host: str
    kind: str = CVES
    about: str = ""
    snapshot: HostSnapshot | None = None
    packages: dict[str, Any] | None = None
    packages_at: dt.datetime | None = None
    images: list[_Image] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)


def check(
    database: Database,
    hosts: Iterable[str],
    *,
    cache: Path,
    files: Path,
    on_report: Callable[[str, Report], None],
    download: bool,
    cancel: threading.Event | None = None,
    clusters: Iterable[Cluster] = (),
    on_cluster_report: Callable[[str, Report], None] = lambda *_: None,
    logins: Logins = lambda _: None,
) -> None:
    """Match all servers and clusters and save each result.

    `download` allows fetching the first database and the images in use, which
    can be gigabytes. Without it only an existing database is kept up to date.
    `logins` gives the login for the registry of an image, if there is one.
    """
    cancel = cancel or threading.Event()
    trivy = Trivy(cache / "trivy", cancel)
    if trivy.database_at() is None and not download:
        return
    notes = []
    try:
        if trivy.outdated():
            try:
                trivy.update()
            except CveError as exc:
                if trivy.database_at() is None:
                    raise
                notes.append(
                    Gap(
                        "The vulnerability data could not be updated: {reason}", reason=_reason(exc)
                    )
                )
        known = feeds.load(cache, download=True)
        inputs = [_read(database, host) for host in hosts]
        inputs += [_read_cluster(database, cluster) for cluster in clusters]
        problems = _bills(trivy, files, inputs, download, logins)
        if cancel.is_set():
            return
        with ThreadPoolExecutor(PARALLEL) as pool:
            pending = []
            for entry in inputs:
                key = _key(entry, trivy, known, files, problems, notes)
                stored = database.latest_snapshot(entry.host, entry.kind)
                if not stored or stored[1].get("key") != key:
                    pending.append(
                        (entry, key, pool.submit(_match, entry, trivy, known, files, problems))
                    )
            for entry, key, job in pending:
                report = job.result()
                report.gaps += notes
                report.key, report.about = key, entry.about
                now = dt.datetime.now(dt.UTC)
                data = report.model_dump(mode="json")
                database.replace_snapshot(entry.host, entry.kind, now, data)
                (on_report if entry.kind == CVES else on_cluster_report)(entry.host, report)
    except Cancelled:
        return


def reports(database: Database, hosts: Iterable[str], kind: str = CVES) -> dict[str, Report]:
    """The stored results. Servers or clusters never matched are missing."""
    found = {}
    for host in hosts:
        if latest := database.latest_snapshot(host, kind):
            found[host] = Report.model_validate(latest[1])
    return found


def _read(database: Database, host: str) -> _Input:
    entry = _Input(host)
    answer = database.latest_snapshot(host, HOST, answered=True)
    if not answer:
        entry.gaps.append(Gap("There is no data from this server yet."))
        return entry
    entry.snapshot = parse_document(answer[1], host=host)
    if listed := database.latest_snapshot(host, PACKAGES):
        entry.packages_at, entry.packages = listed
    else:
        reason = answer[1].get("packages_missing") or "?"
        entry.gaps.append(Gap("The installed packages are unknown: {reason}", reason=reason))
    images, gaps = match.images_of(entry.snapshot)
    entry.images = [_Image(digest, name) for digest, name in images.items()]
    entry.gaps += gaps
    return entry


def _not_examined(image: str, problem: str) -> Gap:
    """Why an image in a cluster is not examined."""
    if problem == "missing":
        return Gap("The image {image} has not been loaded yet and is not examined.", image=image)
    if problem == "local":
        return Gap(
            "The image {image} exists only on the nodes, not in a registry, and is not examined.",
            image=image,
        )
    if problem == "node":
        return Gap(
            "The node of the image {image} is unknown, and so is its architecture.", image=image
        )
    return Gap("The image {image} is not examined.", image=image)


def _read_cluster(database: Database, cluster: Cluster) -> _Input:
    entry = _Input(cluster.name, CLUSTER_CVES, cluster.id)
    answer = database.latest_snapshot(cluster.name, CLUSTER, answered=True)
    snapshot = ClusterSnapshot.model_validate(answer[1]) if answer else None
    # Another cluster may have had this name before.
    if snapshot is None or snapshot.id != cluster.id:
        entry.gaps.append(Gap("There is no data from this cluster yet."))
        return entry
    if snapshot.images is None:
        entry.gaps.append(Gap("The images in use are unknown, because the pods were not readable."))
        return entry
    for image in snapshot.images:
        if image.problem:
            entry.gaps.append(_not_examined(image.name, image.problem))
        else:
            entry.images.append(
                _Image(image.digest, image.name, image.platform, tuple(image.apps), image.more)
            )
    return entry


# Bills made before packages from other sources were left out are made again.
BILLS = "2"


def _bill(files: Path, key: str) -> Path:
    name = hashlib.sha256(f"{BILLS}|{key}".encode()).hexdigest()
    return files / "images" / f"{name}.cdx.json"


def _reason(error: Exception) -> str:
    """Without the "Trivy failed" in front, because the sentence around it says so already."""
    return str(getattr(error, "params", {}).get("reason") or error)


def _unexamined(image: str, reason: str) -> Gap:
    return Gap("The image {image} could not be examined: {reason}", image=image, reason=reason)


def _bills(
    trivy: Trivy, files: Path, inputs: list[_Input], download: bool, logins: Logins
) -> dict[str, Gap]:
    """Make sure the contents of all images are known. Returns those that are not."""
    images = {image.key: image for entry in inputs for image in entry.images}
    if (files / "images").is_dir():
        used = {_bill(files, key).with_suffix("") for key in images}
        for old in (files / "images").iterdir():
            if old.with_suffix("") not in used:
                old.unlink(missing_ok=True)
    problems = {}
    for key, image in images.items():
        target = _bill(files, key)
        if target.exists():
            continue
        failure = target.with_suffix(".error")
        if not download and failure.exists():
            problems[key] = _unexamined(image.name, failure.read_text(encoding="utf-8"))
            continue
        if not download:
            problems[key] = Gap("The image {image} was not examined yet.", image=image.name)
            continue
        try:
            trivy.fetch_bill(
                image.digest, target, platform=image.platform, login=logins(image.digest)
            )
        except CveError as exc:
            problems[key] = _unexamined(image.name, _reason(exc))
            failure.write_text(_reason(exc), encoding="utf-8")
        else:
            failure.unlink(missing_ok=True)
    return problems


def _key(
    entry: _Input,
    trivy: Trivy,
    known: feeds.Feeds,
    files: Path,
    problems: dict[str, Gap],
    notes: list[Gap],
) -> str:
    snapshot = entry.snapshot
    parts = [
        RULES,
        entry.kind,
        entry.about,
        str(trivy.database_at()),
        known.version,
        [str(gap) for gap in (*known.gaps, *notes, *entry.gaps)],
        entry.packages,
        [
            (image.key, image.name, image.apps, image.more, str(problems.get(image.key)))
            for image in entry.images
        ],
        snapshot and snapshot.identity.kernel.release,
        snapshot and snapshot.reboot.newest_installed_kernel,
        snapshot and snapshot.identity.os.model_dump(mode="json"),
        [entry.model_dump() for entry in workarounds.blocks(snapshot).values()],
        [str(gap) for gap in match.age_gap(trivy.database_at(), dt.datetime.now(dt.UTC))],
    ]
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def _match(
    entry: _Input,
    trivy: Trivy,
    known: feeds.Feeds,
    files: Path,
    problems: dict[str, Gap],
    bill: Callable[[str], Path] | None = None,
) -> Report:
    findings: list[Finding] = []
    gaps = list(entry.gaps)
    kernel_known = False
    if entry.snapshot and entry.packages:
        try:
            found, more = match.packages_of(entry.snapshot, entry.packages, trivy)
        except (CveError, OSError, ValueError, KeyError) as exc:
            gaps.append(
                Gap("The installed packages could not be checked: {reason}", reason=_reason(exc))
            )
        else:
            findings += found
            gaps += more
            kernel_known = match.kernel_known(entry.snapshot, entry.packages)
    for image in entry.images:
        if image.key in problems:
            gaps.append(problems[image.key])
            continue
        path = bill(image.key) if bill else _bill(files, image.key)
        try:
            found, more = match.of_image(trivy.match_bill(path), image.name)
        except (CveError, OSError, ValueError, KeyError) as exc:
            gaps.append(_unexamined(image.name, _reason(exc)))
        else:
            if names := third_party(path):
                gaps.append(
                    Gap(
                        "Packages in the image {image} that do not come from its distribution "
                        "are not checked: {names}",
                        image=image.name,
                        names=names,
                    )
                )
            for finding in found:
                finding.platform, finding.apps = image.platform, list(image.apps)
                finding.more_apps = image.more
            findings += found
            gaps += more
    for finding in findings:
        known.enrich(finding)
    workarounds.mark(findings, entry.snapshot)
    findings.sort(key=ranking)
    database_at = trivy.database_at()
    gaps += [*known.gaps, *match.age_gap(database_at, dt.datetime.now(dt.UTC))]
    return Report(
        findings=findings,
        gaps=gaps,
        database_at=database_at,
        packages_at=entry.packages_at,
        kernel_known=kernel_known,
    )


def examine(
    *,
    cache: Path,
    files: Path,
    image: str,
    platform: str = "",
    login: Login | None = None,
    cancel: threading.Event | None = None,
) -> Report:
    """One image that does not run anywhere yet, for example the next version of one.

    The vulnerability data is not updated here. The image is fetched again each
    time, because a tag can point to other contents tomorrow.
    """
    trivy = Trivy(cache / "trivy", cancel or threading.Event())
    if trivy.database_at() is None:
        raise CveError("There is no vulnerability data yet. Please check CVEs first.")
    known = feeds.load(cache, download=False)
    entry = _Image(digest=image, name=image, platform=platform)
    target = _bill(files, f"candidate|{entry.key}")
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        trivy.fetch_bill(image, target, platform=platform, login=login)
        found = _match(
            _Input(host="", kind=CLUSTER_CVES, images=[entry]),
            trivy,
            known,
            files,
            {},
            bill=lambda _: target,
        )
    finally:
        target.unlink(missing_ok=True)
    return found
