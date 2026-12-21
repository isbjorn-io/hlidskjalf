# SPDX-License-Identifier: Apache-2.0
"""Matches the stored state of a workspace. The servers are not contacted."""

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

from hlidskjalf_core.collect.models import HostSnapshot
from hlidskjalf_core.collect.parse import parse_document
from hlidskjalf_core.collect.service import HOST, PACKAGES
from hlidskjalf_core.cve import feeds, match, workarounds
from hlidskjalf_core.cve.models import Finding, Gap, Report, ranking
from hlidskjalf_core.cve.trivy import Cancelled, Trivy
from hlidskjalf_core.errors import CveError
from hlidskjalf_core.storage import Database

CVES = "cves"
# Changing how results are built must renew stored ones.
RULES = 3
PARALLEL = 3


@dataclass
class _Input:
    host: str
    snapshot: HostSnapshot | None = None
    packages: dict[str, Any] | None = None
    packages_at: dt.datetime | None = None
    images: dict[str, str] = field(default_factory=dict)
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
) -> None:
    """Match all servers and save each result.

    `download` allows fetching the first database and the images in use, which
    can be gigabytes. Without it only an existing database is kept up to date.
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
        problems = _bills(trivy, files, inputs, download)
        if cancel.is_set():
            return
        with ThreadPoolExecutor(PARALLEL) as pool:
            pending = []
            for entry in inputs:
                key = _key(entry, trivy, known, files, problems, notes)
                stored = database.latest_snapshot(entry.host, CVES)
                if not stored or stored[1].get("key") != key:
                    pending.append(
                        (entry, key, pool.submit(_match, entry, trivy, known, files, problems))
                    )
            for entry, key, job in pending:
                report = job.result()
                report.gaps += notes
                report.key = key
                now = dt.datetime.now(dt.UTC)
                database.replace_snapshot(entry.host, CVES, now, report.model_dump(mode="json"))
                on_report(entry.host, report)
    except Cancelled:
        return


def reports(database: Database, hosts: Iterable[str]) -> dict[str, Report]:
    """The stored results. Servers never matched are missing."""
    found = {}
    for host in hosts:
        if latest := database.latest_snapshot(host, CVES):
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
    entry.images, gaps = match.images_of(entry.snapshot)
    entry.gaps += gaps
    return entry


def _bill(files: Path, digest: str) -> Path:
    return files / "images" / f"{hashlib.sha256(digest.encode()).hexdigest()}.cdx.json"


def _reason(error: Exception) -> str:
    """Without the "Trivy failed" in front, because the sentence around it says so already."""
    return str(getattr(error, "params", {}).get("reason") or error)


def _unexamined(image: str, reason: str) -> Gap:
    return Gap("The image {image} could not be examined: {reason}", image=image, reason=reason)


def _bills(trivy: Trivy, files: Path, inputs: list[_Input], download: bool) -> dict[str, Gap]:
    """Make sure the contents of all images are known. Returns those that are not."""
    names = {digest: name for entry in inputs for digest, name in entry.images.items()}
    if (files / "images").is_dir():
        used = {_bill(files, digest).with_suffix("") for digest in names}
        for old in (files / "images").iterdir():
            if old.with_suffix("") not in used:
                old.unlink(missing_ok=True)
    problems = {}
    for digest, name in names.items():
        target = _bill(files, digest)
        if target.exists():
            continue
        failure = target.with_suffix(".error")
        if not download and failure.exists():
            problems[digest] = _unexamined(name, failure.read_text(encoding="utf-8"))
            continue
        if not download:
            problems[digest] = Gap("The image {image} was not examined yet.", image=name)
            continue
        try:
            trivy.fetch_bill(digest, target)
        except CveError as exc:
            problems[digest] = _unexamined(name, _reason(exc))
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
        str(trivy.database_at()),
        known.version,
        [str(gap) for gap in (*known.gaps, *notes, *entry.gaps)],
        entry.packages,
        [(digest, name, str(problems.get(digest))) for digest, name in entry.images.items()],
        snapshot and snapshot.identity.kernel.release,
        snapshot and snapshot.reboot.newest_installed_kernel,
        snapshot and snapshot.identity.os.model_dump(mode="json"),
        [entry.model_dump() for entry in workarounds.blocks(snapshot).values()],
        [str(gap) for gap in match.age_gap(trivy.database_at(), dt.datetime.now(dt.UTC))],
    ]
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def _match(
    entry: _Input, trivy: Trivy, known: feeds.Feeds, files: Path, problems: dict[str, Gap]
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
    for digest, name in entry.images.items():
        if digest in problems:
            gaps.append(problems[digest])
            continue
        try:
            found, more = match.of_image(trivy.match_bill(_bill(files, digest)), name)
        except (CveError, OSError, ValueError, KeyError) as exc:
            gaps.append(_unexamined(name, _reason(exc)))
        else:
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
