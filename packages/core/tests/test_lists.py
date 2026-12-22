# SPDX-License-Identifier: Apache-2.0
"""The lists over all servers: vulnerabilities, and what was not checked."""

import datetime as dt

from hlidskjalf_core.collect.parse import parse_document
from hlidskjalf_core.collect.service import State
from hlidskjalf_core.cve.models import Finding, Gap, Report
from hlidskjalf_core.cve.overview import entries
from hlidskjalf_core.rating.rules import evaluate
from hlidskjalf_core.rating.thresholds import Thresholds
from hlidskjalf_core.unchecked import unchecked

NOW = dt.datetime(2026, 12, 21, 12, tzinfo=dt.UTC)


def finding(cve, severity="HIGH", **more):
    return Finding(id=cve, package="p", installed="1", severity=severity, **more)


def test_one_entry_for_all_servers_and_exposed_servers_first():
    reports = {
        "inside": Report(findings=[finding("BOTH"), finding("A-INSIDE"), finding("LOW", "LOW")]),
        "outside": Report(
            findings=[
                finding("BOTH", fixed="2"),
                finding("Z-OUTSIDE"),
                finding("HINT", "CRITICAL", hint_from="Red Hat"),
            ]
        ),
    }
    found = entries(reports, {"outside"})
    assert [entry.finding.id for entry in found] == ["BOTH", "Z-OUTSIDE", "A-INSIDE", "LOW"]
    assert found[0].hosts == ["inside", "outside"] and found[0].finding.fixed == "2"
    assert [entry.exposed for entry in found] == [True, True, False, False]
    assert [entry.finding.id for entry in entries(reports, (), hints=True)][-1] == "HINT"


def areas(state, report):
    ratings = evaluate(state, report, Thresholds(), NOW)
    return {(entry.area, str(entry.text)) for entry in unchecked(state, report, ratings)}


def test_everything_that_was_not_checked_is_listed():
    probes = {
        "memory": {"status": "ok", "data": {"used_percent": 5}},
        "load": {"status": "failed", "reason": "broken"},
        "sshd": {"status": "unsupported", "reason": "requires root", "missing_privilege": "sudo:x"},
        "logs": {"status": "skipped", "reason": "not requested"},
        "disk_health": {"status": "unsupported", "reason": "no smartctl"},
        "firewall": {"status": "ok", "data": {}},
    }
    document = {"schema_version": 1, "probe_mode": "full", "probes": probes}
    state = State("h", NOW, parse_document(document, host="h"))
    gap = Gap("The image {image} was not examined yet.", image="x")
    found = areas(state, Report(gaps=[gap], database_at=NOW))
    assert ("load", "Could not be checked: broken") in found
    assert ("sshd", "requires root (missing right: sudo:x)") in found
    assert ("logs", "Not part of the regular query.") in found
    assert ("disk_health", "Not available on this server: no smartctl") in found
    assert ("cves", "The image x was not examined yet.") in found
    assert not {area for area, _ in found} & {"memory", "firewall", "reachable"}


def test_a_virtual_machine_has_no_disks_to_check():
    identity = {"virtualization": {"type": "kvm", "role": "guest"}}
    probes = {
        "identity": {"status": "ok", "data": identity},
        "disk_health": {"status": "unsupported", "reason": "smartctl not installed"},
    }
    document = {"schema_version": 1, "probe_mode": "full", "probes": probes}
    state = State("h", NOW, parse_document(document, host="h"))
    text = "A virtual machine (kvm) has no disks of its own. Check them on the host."
    assert ("disk_health", text) in areas(state, None)


def test_a_server_without_an_answer_is_listed():
    assert ("reachable", "The server was not queried yet.") in areas(None, None)
