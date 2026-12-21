# SPDX-License-Identifier: Apache-2.0
"""Probe document -> HostSnapshot.

Parsing knows nothing about SSH or Ansible, so it is testable against the
recorded documents in ``tests/probes``.

Two properties matter more than anything else here:

* **Nothing fails silently.** A block that is absent, malformed or from a newer
  probe leaves a ``parse_warning`` on the snapshot instead of quietly becoming
  an empty default that reads as "nothing wrong".
* **A bad document does not take the fleet down.** Anything unusable becomes an
  unreachable HostSnapshot with a reason, never an exception in the middle of
  a 60-host scan.
"""

from __future__ import annotations

import datetime as dt
import json
from typing import Any

from pydantic import ValidationError

from hlidskjalf_core.collect import lifecycle as lifecycle_module
from hlidskjalf_core.collect.models import (
    BLOCK_MODELS,
    BLOCK_NAMES,
    Block,
    Category,
    CategoryHealth,
    CategoryStatus,
    HostSnapshot,
    ProbeMode,
    ProbeStatus,
)

SUPPORTED_SCHEMA_VERSION = 1

# Blocks map to categories here, not in the document: the split is a reporting
# decision and must be changeable without touching the contract. A block may
# feed more than one category.
BLOCK_CATEGORIES: dict[str, tuple[Category, ...]] = {
    "identity": (Category.PATCHING, Category.CONFIGURATION),
    "reboot": (Category.PATCHING, Category.AVAILABILITY),
    "packages": (Category.PATCHING,),
    "update_automation": (Category.PATCHING,),
    "services": (Category.AVAILABILITY,),
    "filesystems": (Category.CAPACITY,),
    "memory": (Category.CAPACITY,),
    "load": (Category.CAPACITY,),
    "disk_health": (Category.CAPACITY,),
    "sshd": (Category.SECURITY,),
    "sudo": (Category.SECURITY,),
    "accounts": (Category.SECURITY,),
    "listening_sockets": (Category.SECURITY,),
    "firewall": (Category.SECURITY,),
    "mac": (Category.SECURITY,),
    "world_writable": (Category.SECURITY,),
    "certs": (Category.SECURITY,),
    "time_sync": (Category.CONFIGURATION,),
    "dns": (Category.CONFIGURATION,),
    "logs": (Category.AVAILABILITY, Category.SECURITY, Category.CONFIGURATION),
    "containers": (Category.AVAILABILITY,),
    "backup": (Category.AVAILABILITY,),
    "modules": (Category.SECURITY,),
}


def unreachable(host: str, kind: str, reason: str) -> HostSnapshot:
    """A host that produced nothing usable is still a host in the fleet."""
    return HostSnapshot(
        host=host,
        reachable=False,
        error_kind=kind or "unknown",
        unreachable_reason=reason[:500],
        probe_mode=ProbeMode.UNREACHABLE,
    )


def parse_json(text: str, *, host: str, **kwargs: Any) -> HostSnapshot:
    """Parse raw probe stdout. Invalid JSON is a documented outcome, not a crash."""
    if not (text or "").strip():
        return unreachable(host, "output_invalid", "probe produced no output")
    try:
        document = json.loads(text)
    except ValueError as exc:
        return unreachable(host, "output_invalid", f"probe output is not valid JSON: {exc}")
    return parse_document(document, host=host, **kwargs)


def parse_document(
    document: Any,
    *,
    host: str | None = None,
    table: lifecycle_module.EolTable | None = None,
    override: lifecycle_module.EolTable | None = None,
    stale_days: int = 270,
    today: dt.date | None = None,
) -> HostSnapshot:
    if not isinstance(document, dict):
        return unreachable(host or "unknown", "output_invalid", "probe output is not an object")

    name = str(document.get("host") or host or "unknown")

    version = document.get("schema_version")
    if not isinstance(version, int):
        return unreachable(name, "output_invalid", "document carries no schema_version")
    if version > SUPPORTED_SCHEMA_VERSION:
        # Stored by a newer version. Guessing would be worse than saying so.
        return unreachable(
            name,
            "schema_unsupported",
            f"document schema_version {version} is newer than this instance "
            f"understands ({SUPPORTED_SCHEMA_VERSION})",
        )

    mode = _enum_or_none(ProbeMode, document.get("probe_mode"))
    if mode is ProbeMode.UNREACHABLE:
        error = document.get("error") or {}
        return unreachable(
            name,
            str(error.get("kind") or "unknown"),
            str(error.get("reason") or "host did not answer"),
        )

    warnings: list[str] = []
    if mode is None:
        warnings.append(f"unknown probe_mode {document.get('probe_mode')!r}, treated as full")
        mode = ProbeMode.FULL

    probes = document.get("probes")
    if not isinstance(probes, dict):
        return unreachable(name, "output_invalid", "document carries no probes object")

    for unknown_block in sorted(set(probes) - set(BLOCK_NAMES)):
        # Forward compatibility: a newer probe added a block. Ignoring it is
        # correct, ignoring it silently is not.
        warnings.append(f"unknown probe block {unknown_block!r} ignored")

    blocks: dict[str, Block] = {}
    for block_name in BLOCK_NAMES:
        if block_name not in probes:
            warnings.append(f"probe block {block_name!r} missing from document")
            blocks[block_name] = BLOCK_MODELS[block_name](
                status=ProbeStatus.FAILED, reason="block missing from probe document"
            )
            continue
        blocks[block_name] = _parse_block(block_name, probes[block_name], warnings)

    snapshot = HostSnapshot(
        host=name,
        reachable=True,
        probe_mode=mode,
        probe_version=str(document.get("probe_version") or ""),
        collected_at=_parse_time(document.get("collected_at")),
        duration_ms=_as_int(document.get("duration_ms")),
        budget_exceeded=bool((document.get("budget") or {}).get("exceeded")),
        parse_warnings=warnings,
        **blocks,
    )

    snapshot.identity.lifecycle = lifecycle_module.resolve(
        snapshot.identity.lifecycle,
        snapshot.identity.os,
        table=table if table is not None else lifecycle_module.load_table(),
        override=override,
        stale_days=stale_days,
        today=today,
    )
    snapshot.category_health = health_by_category(snapshot)
    return snapshot


def health_by_category(snapshot: HostSnapshot) -> dict[Category, CategoryHealth]:
    """Roll block status up to the five report categories.

    ``failed`` means a mechanism that exists broke, so the category cannot be
    scored and is excluded from the overall. ``unsupported`` and ``skipped``
    deliberately do not lower anything — a probe that is absent, or a
    privilege the customer chose not to grant, is a normal state.
    """
    health = {category: CategoryHealth() for category in Category}
    usable_blocks = {category: 0 for category in Category}
    for block_name in BLOCK_NAMES:
        block = snapshot.block(block_name)
        for category in BLOCK_CATEGORIES[block_name]:
            entry = health[category]
            if block.usable:
                usable_blocks[category] += 1
            if block.status is ProbeStatus.FAILED:
                entry.status = CategoryStatus.ASSESSMENT_FAILED
                entry.reasons.append("{}: {}".format(block_name, block.reason or "failed"))
            elif block.status is ProbeStatus.DEGRADED:
                if entry.status is not CategoryStatus.ASSESSMENT_FAILED:
                    entry.status = CategoryStatus.DEGRADED
                entry.reasons.append("{}: {}".format(block_name, block.reason or "degraded"))
            elif block.status in (ProbeStatus.UNSUPPORTED, ProbeStatus.SKIPPED):
                entry.reasons.append(f"{block_name}: {block.reason or block.status.value}")
            if block.missing_privilege:
                entry.missing_privileges.append(block.missing_privilege)
    for category, entry in health.items():
        entry.missing_privileges = sorted(set(entry.missing_privileges))
        # A single unsupported block among eight is a gap. Zero usable blocks
        # is no evidence at all, and calling that "ok" is the silently-perfect
        # failure the whole degradation model exists to prevent. It is scored
        # as unassessable — which is what an identity_only host looks like for
        # every category except patching.
        if not usable_blocks[category]:
            entry.status = CategoryStatus.ASSESSMENT_FAILED
            entry.reasons.insert(0, "no usable data: every contributing probe was unavailable")
    return health


def _parse_block(name: str, payload: Any, warnings: list[str]) -> Block:
    model = BLOCK_MODELS[name]
    if not isinstance(payload, dict):
        warnings.append(f"{name}: block is not an object")
        return model(status=ProbeStatus.FAILED, reason="probe block malformed")

    status = _enum_or_none(ProbeStatus, payload.get("status"))
    if status is None:
        warnings.append("{}: unknown status {!r}".format(name, payload.get("status")))
        return model(status=ProbeStatus.FAILED, reason="probe block has no usable status")

    data = payload.get("data")
    if status in (ProbeStatus.OK, ProbeStatus.DEGRADED) and not isinstance(data, dict):
        warnings.append(f"{name}: status {status.value} without data")
        return model(status=ProbeStatus.FAILED, reason="probe block claims data but has none")

    fields: dict[str, Any] = dict(data or {})
    fields.update(
        status=status,
        reason=str(payload.get("reason") or "")[:200],
        missing_privilege=str(payload.get("missing_privilege") or ""),
        duration_ms=_as_int(payload.get("duration_ms")),
    )
    return _lenient(model, fields, warnings, name)


def _lenient(model: type[Block], fields: dict[str, Any], warnings: list[str], label: str) -> Block:
    """Validate, dropping individual fields the model rejects.

    A future probe version sending one unexpected value must cost that value,
    not the whole block. Instances update independently, so this path is a
    normal operating condition and not an edge case.
    """
    for _attempt in range(6):
        try:
            return model.model_validate(fields)
        except ValidationError as exc:
            dropped = False
            for error in exc.errors():
                location = error.get("loc") or ()
                if not location:
                    continue
                key = str(location[0])
                if key in fields and key not in ("status",):
                    detail = error.get("msg", "invalid")
                    warnings.append(f"{label}.{key}: dropped ({detail})")
                    fields.pop(key)
                    dropped = True
            if not dropped:
                detail = exc.errors()[0].get("msg", "")
                warnings.append(f"{label}: block rejected ({detail})")
                return model(status=ProbeStatus.FAILED, reason="probe block failed validation")
    warnings.append(f"{label}: block rejected after repeated validation errors")
    return model(status=ProbeStatus.FAILED, reason="probe block failed validation")


def _enum_or_none(enum_type, value):
    try:
        return enum_type(value)
    except ValueError:
        return None


def _parse_time(value: Any) -> dt.datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0
