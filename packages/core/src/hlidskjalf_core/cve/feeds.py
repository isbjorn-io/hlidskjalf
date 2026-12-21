# SPDX-License-Identifier: Apache-2.0
"""KEV (known to be exploited, CISA) and EPSS (likelihood, FIRST).

Both are complete public lists. Nothing about the servers is sent.
"""

from __future__ import annotations

import csv
import datetime as dt
import gzip
import http.client
import io
import json
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from hlidskjalf_core.cve.models import Finding, Gap
from hlidskjalf_core.files import write_atomic

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
MAX_AGE = dt.timedelta(hours=24)
# Older lists are still used, but reported.
STALE = dt.timedelta(days=7)
MAX_BYTES = 100 * 1024 * 1024


@dataclass(frozen=True)
class Feeds:
    exploited: frozenset[str] = frozenset()
    likelihood: dict[str, float] = field(default_factory=dict)
    gaps: tuple[Gap, ...] = ()
    # Changes whenever one of the lists changes.
    version: str = ""

    def enrich(self, finding: Finding) -> None:
        finding.exploited = finding.id in self.exploited
        finding.epss = self.likelihood.get(finding.id)


def load(cache: Path, *, download: bool) -> Feeds:
    gaps = []
    exploited: frozenset[str] = frozenset()
    likelihood: dict[str, float] = {}
    versions = []
    for name, url, read in (("KEV", KEV_URL, _kev), ("EPSS", EPSS_URL, _epss)):
        path = cache / f"{name.lower()}.txt"
        problem = ""
        if download and _age(path) > MAX_AGE:
            try:
                # Stored only after it was understood, so a bad download never replaces a good one.
                write_atomic(path, "\n".join(read(_get(url))) + "\n", mode=0o600)
            except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as exc:
                problem = str(exc)
        try:
            # Line by line. Reading it as one JSON document would stop all other threads.
            values = {}
            with path.open(encoding="utf-8") as lines:
                for line in lines:
                    cve, _, value = line.rstrip("\n").partition(" ")
                    values[cve] = float(value or 0)
            versions.append(f"{path.stat().st_mtime_ns}")
        except (OSError, ValueError) as exc:
            gaps.append(
                Gap(
                    "The list {name} is missing, so it does not affect the order: {reason}",
                    name=name,
                    reason=problem or type(exc).__name__,
                )
            )
            continue
        if _age(path) > STALE:
            gaps.append(Gap("The list {name} is {days} days old.", name=name, days=_age(path).days))
        if name == "KEV":
            exploited = frozenset(values)
        else:
            likelihood = values
    return Feeds(exploited, likelihood, tuple(gaps), " ".join(versions))


def _get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "hlidskjalf"})
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("the download is too large")
    return data


def _kev(data: bytes) -> list[str]:
    found = [entry["cveID"] for entry in json.loads(data)["vulnerabilities"]]
    if not found:
        raise ValueError("the list is empty")
    return found


def _epss(data: bytes) -> list[str]:
    with gzip.open(io.BytesIO(data), "rt", encoding="utf-8") as lines:
        rows = csv.DictReader(line for line in lines if not line.startswith("#"))
        found = [f"{row['cve']} {float(row['epss'])}" for row in rows]
    if not found:
        raise ValueError("the list is empty")
    return found


def _age(path: Path) -> dt.timedelta:
    try:
        changed = path.stat().st_mtime
    except OSError:
        return dt.timedelta.max
    return dt.datetime.now(dt.UTC) - dt.datetime.fromtimestamp(changed, dt.UTC)
