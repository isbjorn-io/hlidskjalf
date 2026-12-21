# SPDX-License-Identifier: Apache-2.0
"""Kernel modules that can be blocked until there is a fixed kernel.

The list is maintained by hand. An entry needs a source that names the module for
this vulnerability. Own entries belong into policies.yaml.
"""

from __future__ import annotations

from collections.abc import Iterable

from pydantic import BaseModel, ConfigDict

from hlidskjalf_core.collect.models import BlockedModule, HostSnapshot
from hlidskjalf_core.cve.models import Finding
from hlidskjalf_core.text import Text


class Workaround(BaseModel):
    model_config = ConfigDict(frozen=True)

    cve: str
    module: str
    # Where it says that blocking the module helps.
    source: str
    # What no longer works.
    effect: Text | None = None


KNOWN = (
    Workaround(
        cve="CVE-2026-145930",
        module="tls",
        source="https://ubuntu.com/security/CVE-2026-145930",
        effect=Text(
            "TLS in the kernel is no longer available. Most programs then encrypt by "
            "themselves, but NFS and NVMe over TLS stop working."
        ),
    ),
)


def cves_of(module: BlockedModule) -> set[str]:
    """What the block of a module is for: named in its file, or known from the list.

    The list also covers blocks that somebody made by hand.
    """
    return {*module.cves, *(entry.cve for entry in KNOWN if entry.module == module.name)}


def listed(module: BlockedModule) -> bool:
    return any(entry.module == module.name for entry in KNOWN)


def blocks(snapshot: HostSnapshot | None) -> dict[str, BlockedModule]:
    """The blocked modules of a server that are there because of a vulnerability."""
    if snapshot is None or not snapshot.modules.usable:
        return {}
    return {entry.name: entry for entry in snapshot.modules.blocked.items if cves_of(entry)}


def mark(findings: Iterable[Finding], snapshot: HostSnapshot | None) -> None:
    """Note which vulnerabilities a block prevents.

    Containers share the kernel of the server, so this counts for findings in images, too.
    A module that is still loaded prevents nothing.
    """
    covered = {
        cve: entry.name
        for entry in blocks(snapshot).values()
        if not entry.loaded
        for cve in cves_of(entry)
    }
    for finding in findings:
        finding.workaround = covered.get(finding.id, "")
