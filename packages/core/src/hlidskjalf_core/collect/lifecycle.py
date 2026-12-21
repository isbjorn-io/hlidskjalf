# SPDX-License-Identifier: Apache-2.0
"""End-of-life resolution — centrally, never in the probe.

The probe reports only what the host itself knows. The built-in table is not
part of it, and the POSIX-sh fallback could never carry one, so a
CentOS 7 host — the case where EOL matters most — would come back `unknown` if
this lived on the host side.

Precedence, highest first:

1. An override table supplied by the caller.
2. What the probe found on the host: ``SUPPORT_END`` in os-release,
   ``distro-info-data``. Current by construction.
3. ``eol.yaml`` next to this file, which ages with the installed version.

Nothing known at any rank yields ``unknown``. It never guesses.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from pathlib import Path

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from hlidskjalf_core.collect.models import Lifecycle, LifecycleStatus, OsInfo

# Inside this window a host is reported as running out, not as fine. Long
# enough that a maintenance window can still be planned.
EOL_SOON_DAYS = 180

DEFAULT_TABLE_PATH = Path(__file__).resolve().parent / "eol.yaml"


@dataclass(frozen=True)
class EolTable:
    """Distribution id -> version id -> end of server support."""

    as_of: dt.date | None = None
    distributions: dict[str, dict[str, dt.date]] = field(default_factory=dict)
    source: str = "builtin"

    def lookup(self, os_info: OsInfo) -> dt.date | None:
        versions = self.distributions.get(_distro_key(os_info))
        if not versions:
            return None
        version = (os_info.version_id or "").strip()
        if version in versions:
            return versions[version]
        # RHEL-family hosts report 9.4 while the table is keyed by the major
        # release; matching the major is correct, inventing 9.4 would not be.
        major = version.split(".")[0]
        return versions.get(major)

    def is_stale(self, stale_days: int, today: dt.date) -> bool:
        if self.as_of is None:
            return True
        return (today - self.as_of).days > stale_days


def _distro_key(os_info: OsInfo) -> str:
    distro_id = (os_info.id or "").strip().lower()
    # CentOS Stream identifies as centos, but its lifecycle is nothing like
    # CentOS Linux's — conflating them would call a supported host dead.
    if distro_id == "centos" and "stream" in (os_info.pretty_name or "").lower():
        return "centos-stream"
    return distro_id


def load_table(path: Path | str | None = None, *, source: str = "builtin") -> EolTable:
    """Read a table file. A missing or broken file is an empty table, not a crash.

    An unreadable customer override must not take the scan down with it; the
    built-in table still answers, and the report still ships.
    """
    path = Path(path) if path is not None else DEFAULT_TABLE_PATH
    try:
        raw = YAML(typ="safe").load(path.read_text(encoding="utf-8")) or {}
    except (OSError, YAMLError):
        return EolTable(source=source)
    if not isinstance(raw, dict):
        return EolTable(source=source)

    distributions: dict[str, dict[str, dt.date]] = {}
    for distro, versions in (raw.get("distributions") or {}).items():
        if not isinstance(versions, dict):
            continue
        parsed = {}
        for version, value in versions.items():
            date = _as_date(value)
            if date is not None:
                parsed[str(version).strip()] = date
        if parsed:
            distributions[str(distro).strip().lower()] = parsed

    return EolTable(
        as_of=_as_date(raw.get("table_as_of")), distributions=distributions, source=source
    )


def _as_date(value: object) -> dt.date | None:
    if isinstance(value, dt.datetime):
        return value.date()
    if isinstance(value, dt.date):
        return value
    if isinstance(value, str):
        try:
            return dt.date.fromisoformat(value.strip())
        except ValueError:
            return None
    return None


def resolve(
    reported: Lifecycle,
    os_info: OsInfo,
    *,
    table: EolTable,
    override: EolTable | None = None,
    stale_days: int = 270,
    today: dt.date | None = None,
) -> Lifecycle:
    """Apply the precedence and derive the final status."""
    today = today or dt.datetime.now(dt.UTC).date()

    if override is not None:
        date = override.lookup(os_info)
        if date is not None:
            return _finish(date, "override", today, note=reported.note)

    if reported.eol_date is not None and reported.source not in ("", "none"):
        return _finish(reported.eol_date, reported.source, today, note=reported.note)

    date = table.lookup(os_info)
    if date is None:
        return Lifecycle(
            status=LifecycleStatus.UNKNOWN,
            source="none",
            table_as_of=table.as_of,
            note=reported.note,
        )

    resolved = _finish(date, "builtin", today, note=reported.note)
    resolved.table_as_of = table.as_of

    # A stale table only casts doubt on good news. If it says a version died
    # three years ago that is still almost certainly true, and downgrading it
    # to "stale" would throw away the strongest finding in the report.
    if table.is_stale(stale_days, today) and resolved.status is not LifecycleStatus.EOL:
        resolved.status = LifecycleStatus.STALE
        resolved.note = (resolved.note + " " if resolved.note else "") + (
            f"built-in EOL table is older than {stale_days} days; update Hlidskjalf"
        )
    return resolved


def _finish(date: dt.date, source: str, today: dt.date, note: str = "") -> Lifecycle:
    days = (date - today).days
    if days < 0:
        status = LifecycleStatus.EOL
    elif days <= EOL_SOON_DAYS:
        status = LifecycleStatus.EOL_SOON
    else:
        status = LifecycleStatus.SUPPORTED
    return Lifecycle(status=status, eol_date=date, days_to_eol=days, source=source, note=note)
