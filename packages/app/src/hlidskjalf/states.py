# SPDX-License-Identifier: GPL-3.0-only
"""The state of a server in words."""

from __future__ import annotations

from html import escape

from hlidskjalf_core.collect.models import BLOCK_NAMES, ProbeStatus
from hlidskjalf_core.collect.service import State

from hlidskjalf.i18n import tr


def describe(state: State | None) -> tuple[str, str]:
    """A short text and details for the tooltip."""
    if state is None:
        return tr("not queried yet"), ""
    snapshot = state.snapshot
    if not snapshot.reachable:
        return f"{tr('no data')}: {_cause(snapshot.error_kind)}", _tooltip(
            [snapshot.unreachable_reason]
        )
    gaps = []
    for name in BLOCK_NAMES:
        block = snapshot.block(name)
        if block.missing_privilege or block.status in (ProbeStatus.FAILED, ProbeStatus.DEGRADED):
            needed = f" ({block.missing_privilege})" if block.missing_privilege else ""
            gaps.append(f"{name}: {block.reason}{needed}")
    if state.packages_missing:
        gaps.append(f"package list: {state.packages_missing}")
    if snapshot.probe_mode == "identity_only":
        return tr("reachable, basic data only: no usable Python"), _tooltip(gaps)
    if gaps:
        return tr("reachable, incomplete: {count}", count=len(gaps)), _tooltip(gaps)
    return tr("reachable"), ""


def _tooltip(lines: list[str]) -> str:
    # Tooltips guess whether a text is HTML, and these texts come from servers.
    return "<br>".join(escape(line) for line in lines if line)


def _cause(kind: str) -> str:
    causes = {
        "ssh_timeout": tr("no answer"),
        "ssh_refused": tr("connection refused"),
        "ssh_auth": tr("login rejected, asked again only on request"),
        "ssh_host_key": tr("host key unknown or changed, please connect once with ssh"),
        "sudo": tr("sudo password rejected, asked again only on request"),
        "dns": tr("name cannot be resolved"),
        "no_route": tr("no route to the server"),
        "probe_timeout": tr("the query took too long"),
        "probe_crash": tr("the query failed on the server"),
        "output_invalid": tr("the answer is unreadable"),
        "not_run": tr("Ansible failed"),
    }
    return causes.get(kind) or tr("unknown reason")
