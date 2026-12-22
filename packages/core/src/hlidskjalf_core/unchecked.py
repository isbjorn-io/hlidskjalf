# SPDX-License-Identifier: Apache-2.0
"""Everything about a server that was not checked, in one list with reasons."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from hlidskjalf_core.collect.models import BLOCK_NAMES, ProbeStatus
from hlidskjalf_core.collect.service import State
from hlidskjalf_core.cve.models import Report
from hlidskjalf_core.rating.rules import Rating
from hlidskjalf_core.rating.thresholds import Level
from hlidskjalf_core.text import Text

# What the probe says about a block that the app left out on purpose (collect.runner.SKIP).
NOT_REQUESTED = "not requested"

# Read by the rules, which name what is missing in them.
_RATED = {
    "identity", "reboot", "packages", "services", "filesystems", "memory", "load", "certs",
    "containers", "backup", "modules",
}  # fmt: skip


@dataclass(frozen=True)
class Unchecked:
    # The name of a rule, or of a block that has no rule.
    area: str
    text: Text


def unknown(ratings: Iterable[Rating], report: Report | None = None) -> Iterator[Unchecked]:
    """What the rules themselves could not check, with each gap of the vulnerability report.

    For clusters that is everything.
    """
    for rating in ratings:
        if rating.rule == "cves" and report and report.gaps:
            for gap in report.gaps:
                yield Unchecked("cves", gap)
            continue
        for reason in rating.reasons:
            if reason.level is Level.UNKNOWN:
                yield Unchecked(rating.rule, reason.text)


def unchecked(
    state: State | None, report: Report | None, ratings: Iterable[Rating]
) -> Iterator[Unchecked]:
    yield from unknown(ratings, report)
    if state is None or not state.snapshot.reachable:
        return
    for name in BLOCK_NAMES:
        block = state.snapshot.block(name)
        if name in _RATED or block.status is ProbeStatus.OK:
            continue
        guest = state.snapshot.identity.virtualization.role == "guest"
        if block.status is ProbeStatus.SKIPPED and block.reason == NOT_REQUESTED:
            text = Text("Not part of the regular query.")
        elif name == "disk_health" and guest and block.status is ProbeStatus.UNSUPPORTED:
            # Its disks belong to the host, and smartctl would see nothing there anyway.
            text = Text(
                "A virtual machine ({kind}) has no disks of its own. Check them on the host.",
                kind=state.snapshot.identity.virtualization.type,
            )
        elif block.status is ProbeStatus.UNSUPPORTED and not block.missing_privilege:
            # The server has no such thing, for example no SMART data in a virtual machine.
            text = Text("Not available on this server: {reason}", reason=block.reason)
        elif block.missing_privilege:
            text = Text(
                "{reason} (missing right: {right})",
                reason=block.reason or block.status.value,
                right=block.missing_privilege,
            )
        else:
            text = Text("Could not be checked: {reason}", reason=block.reason or block.status.value)
        yield Unchecked(name, text)
