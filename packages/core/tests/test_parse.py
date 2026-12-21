# SPDX-License-Identifier: Apache-2.0
"""parse.py: probe documents in, typed snapshots out — and nothing silent."""

from __future__ import annotations

import copy
import datetime as dt
import json
from pathlib import Path

import pytest
from hlidskjalf_core.collect.models import (
    BLOCK_NAMES,
    Category,
    CategoryStatus,
    LifecycleStatus,
    OsFamily,
    ProbeMode,
    ProbeStatus,
)
from hlidskjalf_core.collect.parse import BLOCK_CATEGORIES, parse_document, parse_json

TODAY = dt.date(2026, 8, 12)


def load_document(name: str) -> dict:
    return json.loads((Path(__file__).parent / "probes" / name).read_text())


def test_every_block_is_typed(ubuntu):
    assert set(BLOCK_NAMES) == set(BLOCK_CATEGORIES)
    for name in BLOCK_NAMES:
        assert ubuntu.block(name) is not None


def test_healthy_host_parses_without_warnings(ubuntu):
    assert ubuntu.reachable
    assert ubuntu.probe_mode is ProbeMode.FULL
    assert ubuntu.parse_warnings == []
    assert ubuntu.identity.os.family is OsFamily.DEBIAN
    assert ubuntu.packages.updates.security == 2
    assert ubuntu.services.system_state == "running"


def test_capped_list_keeps_the_uncapped_total(debian):
    security = debian.packages.security_packages
    # The document lists three of thirty-four. A rule stating magnitude must
    # read total, never len(items).
    assert security.total == 34
    assert len(security.items) == 3
    assert security.truncated is True


def test_degraded_block_still_carries_data(rhel8_degraded):
    sockets = rhel8_degraded.listening_sockets
    assert sockets.status is ProbeStatus.DEGRADED
    assert sockets.usable
    assert sockets.items.total == 5
    assert sockets.process_info_available is False
    assert sockets.missing_privilege == "sudo:/usr/sbin/ss -tulpnH"


def test_unsupported_is_not_a_failure(rhel8_degraded):
    """A grant the customer did not give must not look like a broken host."""
    sshd = rhel8_degraded.sshd
    assert sshd.status is ProbeStatus.UNSUPPORTED
    assert not sshd.usable
    assert not sshd.broke
    assert rhel8_degraded.health(Category.SECURITY).status is CategoryStatus.DEGRADED


def test_missing_privileges_are_collected_for_the_report(rhel8_degraded):
    grants = rhel8_degraded.missing_privileges
    assert "group:systemd-journal" in grants
    assert "sudo:/usr/sbin/sshd -T" in grants
    assert all(g.startswith(("sudo:", "group:")) for g in grants)


def test_failed_block_zeroes_its_categories(ubuntu):
    document = load_document("ubuntu2404_full.json")
    document["probes"]["services"] = {"status": "failed", "reason": "systemctl: exit 1"}
    snapshot = parse_document(document, today=TODAY)
    assert snapshot.services.broke
    assert snapshot.health(Category.AVAILABILITY).status is CategoryStatus.ASSESSMENT_FAILED
    # Only the categories that block feeds.
    assert snapshot.health(Category.CAPACITY).status is CategoryStatus.OK


def test_category_without_any_usable_block_is_not_ok(centos7):
    """An identity_only host must not read as a clean bill of health.

    Every block except identity is unsupported, so there is no evidence for
    availability, capacity or security — and no evidence is not "fine".
    """
    assert centos7.probe_mode is ProbeMode.IDENTITY_ONLY
    for category in (Category.AVAILABILITY, Category.CAPACITY, Category.SECURITY):
        assert centos7.health(category).status is CategoryStatus.ASSESSMENT_FAILED
    # patching still has identity, which carries the EOL verdict.
    assert centos7.health(Category.PATCHING).assessable


def test_eol_host_is_reported_even_without_a_probe(centos7):
    """The whole reason lifecycle resolution is central."""
    lifecycle = centos7.identity.lifecycle
    assert lifecycle.status is LifecycleStatus.EOL
    assert lifecycle.source == "builtin"
    assert lifecycle.days_to_eol is not None and lifecycle.days_to_eol < 0


def test_host_reported_lifecycle_wins_over_the_table(ubuntu):
    assert ubuntu.identity.lifecycle.source == "distro-info"
    assert ubuntu.identity.lifecycle.status is LifecycleStatus.SUPPORTED


def test_unreachable_document_becomes_an_unreachable_host():
    snapshot = parse_document(load_document("ubuntu2404_unreachable.json"))
    assert snapshot.reachable is False
    assert snapshot.error_kind == "ssh_timeout"
    assert "Connection timed out" in snapshot.unreachable_reason


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("", "output_invalid"),
        ("not json at all", "output_invalid"),
        ("[1, 2, 3]", "output_invalid"),
        ('{"probes": {}}', "output_invalid"),
    ],
)
def test_garbage_never_raises(text, kind):
    snapshot = parse_json(text, host="srv-1")
    assert snapshot.reachable is False
    assert snapshot.error_kind == kind
    assert snapshot.host == "srv-1"


def test_newer_schema_is_refused_not_guessed():
    """Only reachable via PushTransport, where AWX may run a newer role."""
    document = load_document("ubuntu2404_full.json")
    document["schema_version"] = 99
    snapshot = parse_document(document)
    assert snapshot.reachable is False
    assert snapshot.error_kind == "schema_unsupported"


def test_unknown_block_is_ignored_but_noted():
    document = load_document("ubuntu2404_full.json")
    document["probes"]["quantum_entropy"] = {"status": "ok", "data": {}}
    snapshot = parse_document(document, today=TODAY)
    assert snapshot.reachable
    assert any("quantum_entropy" in w for w in snapshot.parse_warnings)


def test_missing_block_is_a_failure_not_a_default():
    document = load_document("ubuntu2404_full.json")
    del document["probes"]["filesystems"]
    snapshot = parse_document(document, today=TODAY)
    assert snapshot.filesystems.broke
    assert any("filesystems" in w for w in snapshot.parse_warnings)
    assert snapshot.health(Category.CAPACITY).status is CategoryStatus.ASSESSMENT_FAILED


def test_one_bad_field_costs_that_field_not_the_block():
    """Instances update independently, so a newer probe sending an unexpected
    value is a normal condition, not an edge case."""
    document = load_document("ubuntu2404_full.json")
    document["probes"]["memory"]["data"]["total_kb"] = "quite a lot"
    snapshot = parse_document(document, today=TODAY)
    assert snapshot.memory.usable
    assert snapshot.memory.used_percent == 36  # the rest survived
    assert any("memory.total_kb" in w for w in snapshot.parse_warnings)


def test_block_claiming_data_without_data_fails_loudly():
    document = load_document("ubuntu2404_full.json")
    document["probes"]["load"] = {"status": "ok"}
    snapshot = parse_document(document, today=TODAY)
    assert snapshot.load.broke
    assert any("load" in w for w in snapshot.parse_warnings)


def test_inode_free_filesystem_stays_none_not_zero(debian, rhel9):
    """btrfs and vfat report no inode table; reading that as 0 would invent a
    full filesystem out of nothing."""
    vfat = next(fs for fs in rhel9.filesystems.items.items if fs.fstype == "vfat")
    assert vfat.inodes_total is None
    assert vfat.inodes_percent is None
    var = next(fs for fs in debian.filesystems.items.items if fs.mount == "/var")
    assert var.inodes_percent == 99


def test_log_residual_excludes_explained_signatures(debian):
    assert debian.logs.known["oom_kill"] == 7
    assert debian.logs.known["io_error"] == 1184
    residual = debian.logs.residual
    assert all(s.matched_rule is None for s in residual)
    assert any("connect failed" in s.example for s in residual)


def test_log_window_alias_from_is_parsed(debian):
    assert debian.logs.window.mode == "cursor"
    assert debian.logs.window.from_ is not None
    assert debian.logs.window.cursor_end


def test_credentials_are_already_gone_from_examples(debian):
    for signature in debian.logs.signatures.items:
        assert "s3cr3t" not in signature.example
        if "DATABASE_URL" in signature.example:
            assert "DATABASE_URL=[REDACTED]" in signature.example


def test_parsing_does_not_mutate_the_input():
    document = load_document("ubuntu2404_full.json")
    before = copy.deepcopy(document)
    parse_document(document, today=TODAY)
    assert document == before
