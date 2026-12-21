# SPDX-License-Identifier: Apache-2.0
"""One prioritised list of vulnerabilities for all servers of a workspace."""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass, field

from hlidskjalf_core.cve.models import Finding, Report, ranking


@dataclass
class Entry:
    """One vulnerability in one package, wherever it occurs."""

    # The most urgent of its findings.
    finding: Finding
    where: list[tuple[str, Finding]] = field(default_factory=list)
    # At least one affected server can be reached from the internet.
    exposed: bool = False

    @property
    def hosts(self) -> list[str]:
        return list(dict.fromkeys(host for host, _ in self.where))


def entries(
    reports: Mapping[str, Report], exposed: Collection[str], *, hints: bool = False
) -> list[Entry]:
    """The most urgent first. Of two alike, the one on an exposed server comes first."""
    exposed = set(exposed)
    found: dict[tuple[str, str, str], Entry] = {}
    ranks: dict[tuple[str, str, str], tuple] = {}
    for host, report in reports.items():
        for finding in report.findings:
            if finding.hint_from and not hints:
                continue
            key = (finding.id, finding.package, finding.hint_from)
            rank = ranking(finding)
            entry = found.get(key)
            if entry is None:
                entry = found[key] = Entry(finding)
                ranks[key] = rank
            elif rank < ranks[key]:
                entry.finding, ranks[key] = finding, rank
            entry.where.append((host, finding))
            entry.exposed = entry.exposed or host in exposed

    def order(key: tuple[str, str, str]) -> tuple:
        hint, exploited, severity, *rest = ranks[key]
        return (hint, exploited, severity, not found[key].exposed, *rest)

    return [found[key] for key in sorted(found, key=order)]
