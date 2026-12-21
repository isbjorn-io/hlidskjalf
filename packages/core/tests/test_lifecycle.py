# SPDX-License-Identifier: Apache-2.0
"""Lifecycle resolution: precedence, and never guessing."""

from __future__ import annotations

import datetime as dt

import pytest
from hlidskjalf_core.collect import lifecycle as lc
from hlidskjalf_core.collect.models import Lifecycle, LifecycleStatus, OsFamily, OsInfo

TODAY = dt.date(2026, 8, 12)


def os_info(**kwargs) -> OsInfo:
    kwargs.setdefault("family", OsFamily.RHEL)
    return OsInfo(**kwargs)


def table(as_of=dt.date(2026, 8, 1), **distributions) -> lc.EolTable:
    return lc.EolTable(as_of=as_of, distributions=distributions)


NOTHING = Lifecycle(status=LifecycleStatus.UNKNOWN, source="none")


def test_shipped_table_parses_and_covers_the_supported_families():
    builtin = lc.load_table()
    assert builtin.as_of is not None
    for distro in ("debian", "ubuntu", "rhel", "rocky", "almalinux", "centos", "fedora"):
        assert distro in builtin.distributions, distro


def test_unknown_version_stays_unknown():
    """A guessed date is worse than an empty field: a wrong 'supported' is a
    finding that never gets written."""
    resolved = lc.resolve(
        NOTHING, os_info(id="plan9", version_id="4"), table=lc.load_table(), today=TODAY
    )
    assert resolved.status is LifecycleStatus.UNKNOWN
    assert resolved.eol_date is None


def test_host_reported_date_outranks_the_table():
    reported = Lifecycle(
        status=LifecycleStatus.SUPPORTED, eol_date=dt.date(2029, 5, 31), source="distro-info"
    )
    resolved = lc.resolve(
        reported,
        os_info(id="ubuntu", version_id="24.04"),
        table=table(ubuntu={"24.04": dt.date(2030, 1, 1)}),
        today=TODAY,
    )
    assert resolved.source == "distro-info"
    assert resolved.eol_date == dt.date(2029, 5, 31)


def test_override_outranks_everything():
    reported = Lifecycle(
        status=LifecycleStatus.EOL, eol_date=dt.date(2025, 5, 31), source="distro-info"
    )
    override = lc.EolTable(as_of=TODAY, distributions={"ubuntu": {"20.04": dt.date(2030, 4, 30)}})
    resolved = lc.resolve(
        reported,
        os_info(id="ubuntu", version_id="20.04"),
        table=lc.load_table(),
        override=override,
        today=TODAY,
    )
    assert resolved.source == "override"
    assert resolved.status is LifecycleStatus.SUPPORTED


def test_major_version_matches_for_the_rhel_family():
    """Hosts report 9.4; the table is keyed by the major release."""
    resolved = lc.resolve(
        NOTHING,
        os_info(id="rocky", version_id="9.4"),
        table=table(rocky={"9": dt.date(2032, 5, 31)}),
        today=TODAY,
    )
    assert resolved.eol_date == dt.date(2032, 5, 31)
    assert resolved.source == "builtin"


def test_centos_stream_is_not_centos_linux():
    """Conflating them would call a supported host dead."""
    stream = os_info(id="centos", version_id="9", pretty_name="CentOS Stream 9")
    resolved = lc.resolve(NOTHING, stream, table=lc.load_table(), today=TODAY)
    assert resolved.status is not LifecycleStatus.UNKNOWN
    assert resolved.eol_date == dt.date(2027, 5, 31)


@pytest.mark.parametrize(
    ("eol", "expected"),
    [
        (dt.date(2024, 6, 30), LifecycleStatus.EOL),
        (dt.date(2026, 9, 30), LifecycleStatus.EOL_SOON),
        (dt.date(2030, 1, 1), LifecycleStatus.SUPPORTED),
    ],
)
def test_status_thresholds(eol, expected):
    resolved = lc.resolve(
        NOTHING, os_info(id="rhel", version_id="9"), table=table(rhel={"9": eol}), today=TODAY
    )
    assert resolved.status is expected


def test_stale_table_downgrades_good_news_only():
    """A stale table can be wrong about 'supported'. It is not wrong about a
    version that died three years ago, and throwing that finding away to say
    'stale' would lose the strongest line in the report."""
    old = table(as_of=dt.date(2024, 1, 1), rhel={"9": dt.date(2032, 5, 31)})
    supported = lc.resolve(
        NOTHING, os_info(id="rhel", version_id="9"), table=old, stale_days=270, today=TODAY
    )
    assert supported.status is LifecycleStatus.STALE
    assert supported.eol_date == dt.date(2032, 5, 31)
    assert "update Hlidskjalf" in supported.note

    dead = table(as_of=dt.date(2024, 1, 1), rhel={"7": dt.date(2024, 6, 30)})
    expired = lc.resolve(
        NOTHING, os_info(id="rhel", version_id="7"), table=dead, stale_days=270, today=TODAY
    )
    assert expired.status is LifecycleStatus.EOL


def test_host_reported_date_is_never_marked_stale():
    reported = Lifecycle(
        status=LifecycleStatus.SUPPORTED, eol_date=dt.date(2032, 5, 31), source="os-release"
    )
    resolved = lc.resolve(
        reported,
        os_info(id="rhel", version_id="9"),
        table=table(as_of=dt.date(2020, 1, 1)),
        today=TODAY,
    )
    assert resolved.status is LifecycleStatus.SUPPORTED
    assert resolved.source == "os-release"


def test_broken_override_file_does_not_take_the_scan_down(tmp_path):
    broken = tmp_path / "eol.yaml"
    broken.write_text("distributions: [this is not a mapping\n")
    loaded = lc.load_table(broken, source="override")
    assert loaded.distributions == {}
    assert lc.load_table(tmp_path / "absent.yaml").distributions == {}
