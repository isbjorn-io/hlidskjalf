# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import datetime as dt
from functools import cached_property

from pydantic import BaseModel, ConfigDict, Field

from hlidskjalf_core.text import Text

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


class Gap(Text):
    """Something that was not checked."""


class Finding(BaseModel):
    """One vulnerability in one package, or in one image."""

    model_config = ConfigDict(extra="ignore")

    id: str
    package: str
    installed: str
    # Empty if there is no update yet.
    fixed: str = ""
    severity: str = "UNKNOWN"
    # What the distribution says, for example "affected" or "will_not_fix".
    status: str = ""
    cvss: float = 0.0
    title: str = ""
    url: str = ""
    # The affected binary packages.
    packages: list[str] = Field(default_factory=list)
    # The image, or empty for packages of the server itself.
    image: str = ""
    # In a cluster: the architecture of the image and the applications that use it.
    platform: str = ""
    apps: list[str] = Field(default_factory=list)
    # Applications beyond those listed.
    more_apps: int = 0
    # The fix is installed, but the server still runs the old kernel.
    needs_reboot: bool = False
    # Only another distribution says so, and this one builds its own packages.
    hint_from: str = ""
    # Version with the fix in that other distribution.
    hint_fixed: str = ""
    # Known to be exploited, according to CISA.
    exploited: bool = False
    # Probability of exploitation in the next 30 days, 0 to 1. None if unknown.
    epss: float | None = None
    # The kernel module that is blocked because of it. Empty if nothing prevents it.
    workaround: str = ""


class Report(BaseModel):
    """The vulnerabilities of one server, and what could not be checked."""

    findings: list[Finding] = Field(default_factory=list)
    gaps: list[Gap] = Field(default_factory=list)
    # State of the vulnerability database and age of the package list.
    database_at: dt.datetime | None = None
    packages_at: dt.datetime | None = None
    # Whether a vulnerability of the kernel that is not listed is really absent.
    kernel_known: bool = False
    # Identifies the inputs. The same key means the same result.
    key: str = ""
    # The id of the cluster the report is about. Empty for servers.
    about: str = ""

    @cached_property
    def ids(self) -> dict[str, set[str]]:
        """Different vulnerabilities by property, counted once for thousands of findings.

        Hints from another distribution are only in "hint" and "urgent_hint".
        """
        keys = (*SEVERITIES, "exploited", "fixable", "hint", "urgent_hint", "mitigated")
        found: dict[str, set[str]] = {key: set() for key in keys}
        for finding in self.findings:
            if finding.workaround:
                found["mitigated"].add(finding.id)
            if finding.hint_from:
                found["hint"].add(finding.id)
                if finding.exploited or finding.severity == "CRITICAL":
                    found["urgent_hint"].add(finding.id)
                continue
            found[finding.severity if finding.severity in found else "UNKNOWN"].add(finding.id)
            if finding.exploited:
                found["exploited"].add(finding.id)
            if finding.fixed or finding.needs_reboot:
                found["fixable"].add(finding.id)
        return found

    def count(self, severity: str) -> int:
        """Different vulnerabilities, without hints: one CVE in five packages counts once."""
        return len(self.ids[severity])


def ranking(finding: Finding) -> tuple:
    """Sort key: exploited first, then severity, available fix and likelihood."""
    severity = finding.severity if finding.severity in SEVERITIES else "UNKNOWN"
    return (
        bool(finding.hint_from),
        not finding.exploited,
        SEVERITIES.index(severity),
        not (finding.fixed or finding.needs_reboot),
        -(finding.epss or 0.0),
        -finding.cvss,
        finding.id,
        finding.package,
        finding.image,
    )
