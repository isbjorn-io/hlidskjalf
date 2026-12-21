# SPDX-License-Identifier: Apache-2.0
"""Every rule has to be able to say green, yellow, red and unknown."""

import dataclasses
import datetime as dt

import pytest
from hlidskjalf_core import workspace as workspaces
from hlidskjalf_core.collect.parse import parse_document
from hlidskjalf_core.collect.service import State
from hlidskjalf_core.cve.models import Finding, Gap, Report
from hlidskjalf_core.errors import WorkspaceError
from hlidskjalf_core.rating.rules import RULES, evaluate, overall
from hlidskjalf_core.rating.thresholds import Level, Thresholds

NOW = dt.datetime(2026, 12, 21, 12, tzinfo=dt.UTC)
GREEN, YELLOW, RED = Level.GREEN, Level.YELLOW, Level.RED
UNKNOWN, NOTHING = Level.UNKNOWN, Level.NOTHING


def ago(**delta):
    return (NOW - dt.timedelta(**delta)).isoformat()


def many(*items, total=None):
    return {"total": len(items) if total is None else total, "items": list(items)}


def ok(**data):
    return {"status": "ok", "data": data}


def partly(**data):
    return {"status": "degraded", "reason": "not allowed", "data": data}


FAILED = {"status": "failed", "reason": "broken"}
ABSENT = {"status": "unsupported", "reason": "not there"}


def disk(percent, **more):
    return {"mount": "/", "fstype": "ext4", "use_percent": percent, **more}


def system(eol=None, uptime=0, **life):
    lifecycle = {"eol_date": eol, "source": "os-release", **life} if eol else {}
    return ok(os={"id": "x", "version_id": "1"}, uptime_seconds=uptime, lifecycle=lifecycle)


def container(state="running", **more):
    return {"name": "web", "state": state, **more}


def path(**more):
    return {"path": "/b", "exists": True, "newest_bytes": 5, **more}


def timer(**more):
    return {"name": "restic.timer", "active": True, "last_result": "success", **more}


def cert(**left):
    return {"path": "/etc/ssl/a.pem", "not_after": (NOW + dt.timedelta(**left)).isoformat()}


def updates(security, age=1.0, **more):
    counts = {"security": security, "regular": 4, "total": security + 4}
    return ok(updates=counts, metadata_age_hours=age, **more)


BLOCKS = {
    "disk": ("filesystems", [
        (ok(items=many(disk(79))), GREEN),
        (ok(items=many(disk(80))), YELLOW),
        (ok(items=many(disk(10), disk(90))), RED),
        (ok(items=many(disk(10, inodes_percent=91))), RED),
        (ok(items=many(disk(10, readonly=True))), YELLOW),
        (ok(items=many(disk(10), disk(100, readonly=True, fstype="iso9660"))), GREEN),
        (ok(items=many(disk(10), total=30)), UNKNOWN),
        (ok(items=many(disk(95), total=30)), RED),
        (ok(items=many(disk(None))), UNKNOWN),
        (ok(items=many()), UNKNOWN),
        (FAILED, UNKNOWN),
    ]),
    "memory": ("memory", [
        (ok(used_percent=89), GREEN),
        (ok(used_percent=90), YELLOW),
        (ok(used_percent=95), RED),
        (ok(), UNKNOWN),
        (FAILED, UNKNOWN),
    ]),
    "load": ("load", [
        (ok(load15=3.9, cpu_count=4), GREEN),
        (ok(load15=4, cpu_count=4), YELLOW),
        (ok(load15=8, cpu_count=4), RED),
        (FAILED, UNKNOWN),
    ]),
    "services": ("services", [
        (ok(failed_units=many()), GREEN),
        (ok(failed_units=many({"name": "a"})), YELLOW),
        (ok(restart_loops=many({"name": "a"})), YELLOW),
        (ok(failed_units=many({"name": "a"}), restart_loops=many({"name": "a"})), YELLOW),
        (ok(failed_units=many({"name": "a"}, total=3)), RED),
        (partly(failed_units=many()), UNKNOWN),
        (ABSENT, UNKNOWN),
    ]),
    "reboot": ("reboot", [
        (ok(required=False, running_kernel="6.1", newest_installed_kernel="6.1"), GREEN),
        (ok(required=False, running_kernel="5.14.0-1.el9.x86_64",
            newest_installed_kernel="5.14.0-1.el9"), GREEN),
        (ok(required=True), YELLOW),
        # Debian: the marker file is missing although a newer kernel is installed.
        (ok(required=False, running_kernel="6.1", newest_installed_kernel="6.2"), YELLOW),
        (partly(required=None), UNKNOWN),
        (FAILED, UNKNOWN),
    ]),
    "support": ("identity", [
        (system("2030-01-01"), GREEN),
        (system("2027-06-01"), YELLOW),
        (system("2026-12-21"), YELLOW),
        (system("2026-12-20"), RED),
        (system(), UNKNOWN),
    ]),
    "backup": ("backup", [
        (ok(paths=[path(newest_at=ago(hours=25))]), GREEN),
        (ok(paths=[path(newest_at=ago(hours=27))]), YELLOW),
        (ok(paths=[path(newest_at=ago(hours=80))]), RED),
        (ok(paths=[path(newest_at=ago(hours=1), newest_bytes=0)]), RED),
        (ok(paths=[path(exists=False)]), RED),
        (ok(paths=[path()]), RED),
        (ok(paths=[path(newest_at=ago(hours=80), truncated=True)]), UNKNOWN),
        (partly(paths=[path(readable=False)]), UNKNOWN),
        (ok(timers=[timer(last_run_at=ago(hours=2))]), GREEN),
        (ok(timers=[timer(last_run_at=ago(hours=2), last_result="exit-code")]), RED),
        (ok(timers=[timer()]), UNKNOWN),
        (ok(timers=[timer(active=False)]), UNKNOWN),
        (ABSENT, UNKNOWN),
        (FAILED, UNKNOWN),
    ]),
    "certificates": ("certs", [
        (ok(items=many(cert(days=22))), GREEN),
        (ok(items=many(cert(days=90), cert(days=20))), YELLOW),
        (ok(items=many(cert(days=6))), RED),
        (ok(items=many(cert(days=-1))), RED),
        (ok(items=many({"path": "/a"})), UNKNOWN),
        (partly(items=many(cert(days=90))), UNKNOWN),
        (partly(items=many()), UNKNOWN),
        (ok(items=many(), searched_roots=["/etc/ssl"]), NOTHING),
        (ABSENT, UNKNOWN),
    ]),
    "containers": ("containers", [
        (ok(containers=many(container())), GREEN),
        (ok(containers=many(container("exited", restart_policy="no"))), GREEN),
        (ok(containers=many(container("exited", restart_policy="always"))), YELLOW),
        (ok(containers=many(container("exited", exit_code=1))), YELLOW),
        (ok(containers=many(container("paused"))), YELLOW),
        (ok(containers=many(container(restarts=3, started_at=ago(minutes=5)))), YELLOW),
        (ok(containers=many(container(restarts=10, started_at=ago(minutes=5)))), RED),
        (ok(containers=many(container(restarts=10, started_at=ago(days=5)))), GREEN),
        (ok(containers=many(
            container(restarts=10, started_at="2026-12-20 13:10:17.26 +0100 CET"))), GREEN),
        (ok(containers=many(container("restarting"))), RED),
        (ok(containers=many(container("dead"))), RED),
        (ok(containers=many(container(health="unhealthy"))), RED),
        (ok(containers=many(container(), total=500)), UNKNOWN),
        (partly(containers=many(container())), UNKNOWN),
        ({**ABSENT, "missing_privilege": "group:docker"}, UNKNOWN),
        (ok(containers=many()), NOTHING),
        (ABSENT, NOTHING),
    ]),
    "updates": ("packages", [
        (updates(0), GREEN),
        (updates(2, last_update_at=ago(days=3)), YELLOW),
        (updates(2), YELLOW),
        (updates(2, last_update_at=ago(days=30)), RED),
        (updates(0, age=49), UNKNOWN),
        (updates(0, age=None), UNKNOWN),
        (updates(2, age=None), YELLOW),
        (FAILED, UNKNOWN),
    ]),
}  # fmt: skip


def state(at=NOW, **blocks):
    document = {"schema_version": 1, "probe_mode": "full", "probes": blocks}
    return State("h", at, parse_document(document, host="h", today=NOW.date()))


def silent(kind):
    error = {"kind": kind, "reason": "why"}
    document = {"schema_version": 1, "probe_mode": "unreachable", "error": error}
    return State("h", NOW, parse_document(document, host="h"))


def rate(state, report=None, limits=None, now=NOW):
    return {r.rule: r for r in evaluate(state, report, limits or Thresholds(), now)}


@pytest.mark.parametrize(
    ("rule", "block", "data", "level"),
    [(rule, block, *case) for rule, (block, cases) in BLOCKS.items() for case in cases],
)
def test_rules(rule, block, data, level):
    rating = rate(state(**{block: data}))[rule]
    assert rating.level is level, [str(reason.text) for reason in rating.reasons]
    assert rating.reasons and all(str(reason.text) for reason in rating.reasons)


def finding(cve="CVE-1", **more):
    return Finding(id=cve, package="p", installed="1", **more)


def report(*findings, gaps=(), age=1, kernel_known=True):
    then = NOW - dt.timedelta(days=age)
    values = {"database_at": then, "packages_at": NOW, "kernel_known": kernel_known}
    return Report(findings=findings, gaps=gaps, **values)


def module(**more):
    return ok(blocked=many({"name": "tls", "own": True, "cves": ["CVE-1"], **more}))


# What the server says, the vulnerabilities, what the app blocked, and the result.
WORKAROUNDS = [
    (ok(blocked=many()), None, {}, GREEN, "no workaround"),
    # Distributions block modules as well, without a vulnerability that we know of.
    (module(own=False, cves=[], name="floppy"), None, {}, GREEN, "no workaround"),
    (module(), None, {}, YELLOW, "waiting for an update"),
    (module(), report(finding()), {}, YELLOW, "waiting for an update"),
    (module(own=False, cves=[]), report(), {}, YELLOW, "CVE-2026-145930, which is not"),
    (module(), report(finding(fixed="2")), {}, YELLOW, "There is an update now"),
    (module(), report(), {}, YELLOW, "not reported any more"),
    # Ubuntu blocks algif_aead itself. That matters only while a server is affected.
    (module(own=False, name="algif_aead"), report(), {}, GREEN, "no workaround"),
    (module(own=False, name="algif_aead"), None, {}, GREEN, "no workaround"),
    (module(own=False, name="algif_aead"), report(finding()), {}, YELLOW, "waiting"),
    # Fedora does not tell which vulnerabilities its kernel has.
    (module(), report(kernel_known=False), {}, YELLOW, "is unknown"),
    (ok(blocked=many()), report(kernel_known=False), {"tls": ["CVE-1"]}, RED, "is gone"),
    (module(loaded=True), report(finding()), {}, RED, "no effect"),
    (module(loaded=True), report(), {}, YELLOW, "not reported any more"),
    (ok(blocked=many()), report(finding()), {"tls": ["CVE-1"]}, RED, "is gone"),
    (ok(blocked=many()), None, {"tls": ["CVE-1"]}, RED, "is gone"),
    (ok(blocked=many()), report(), {"tls": ["CVE-1"]}, GREEN, "no workaround"),
    (ABSENT, None, {}, NOTHING, "no workaround"),
    (ABSENT, None, {"tls": ["CVE-1"]}, UNKNOWN, "not there"),
    (FAILED, None, {}, UNKNOWN, "broken"),
    (partly(blocked=many()), None, {}, UNKNOWN, "not allowed"),
]


@pytest.mark.parametrize(("block", "found", "made", "level", "text"), WORKAROUNDS)
def test_workarounds(block, found, made, level, text):
    answer = dataclasses.replace(state(modules=block), blocks=made)
    rating = rate(answer, found)["workarounds"]
    assert rating.level is level and text in str(rating.reasons[0].text)


def test_a_mitigated_vulnerability_no_longer_counts_as_urgent():
    urgent = {"severity": "CRITICAL", "exploited": True}
    assert rate(state(), report(finding(**urgent)))["cves"].level is RED
    assert rate(state(), report(finding(**urgent, workaround="tls")))["cves"].level is GREEN
    both = report(finding(**urgent, workaround="tls"), finding("CVE-2", exploited=True))
    (reason, *_) = rate(state(), both)["cves"].reasons
    assert "CVE-2" in str(reason.text) and "CVE-1" not in str(reason.text)


CVES = [
    (report(), GREEN),
    (report(finding(severity="HIGH")), GREEN),
    (report(finding(severity="HIGH", fixed="2")), YELLOW),
    (report(finding(severity="CRITICAL")), YELLOW),
    (report(finding(severity="CRITICAL", fixed="2")), RED),
    (report(finding(severity="CRITICAL", needs_reboot=True)), RED),
    (report(finding(severity="LOW", exploited=True)), RED),
    (report(finding(severity="CRITICAL", hint_from="Red Hat")), UNKNOWN),
    (report(finding(severity="HIGH", hint_from="Red Hat")), GREEN),
    (report(gaps=[Gap("The package list is empty.")]), UNKNOWN),
    (report(age=4), UNKNOWN),
    (None, UNKNOWN),
]


@pytest.mark.parametrize(("found", "level"), CVES)
def test_vulnerabilities(found, level):
    assert rate(state(), found)["cves"].level is level


REACHABLE = [
    (state(), GREEN),
    (silent("ssh_timeout"), RED),
    (silent("ssh_refused"), RED),
    (silent("probe_timeout"), YELLOW),
    (silent("ssh_auth"), UNKNOWN),
    (silent("dns"), UNKNOWN),
]


@pytest.mark.parametrize(("answer", "level"), REACHABLE)
def test_reachability(answer, level):
    assert rate(answer)["reachable"].level is level


def test_every_rule_is_tested_with_every_level():
    tested = {rule: {level for _, level in cases} for rule, (_, cases) in BLOCKS.items()}
    # These two reds depend on more than one block and have their own tests.
    tested["reboot"].add(RED)
    tested["cves"] = {level for _, level in CVES}
    tested["workarounds"] = {level for *_, level, _ in WORKAROUNDS}
    tested["reachable"] = {level for _, level in REACHABLE}
    assert set(tested) == set(RULES)
    for rule, levels in tested.items():
        assert {GREEN, YELLOW, RED, UNKNOWN} <= levels, rule


def test_a_reboot_that_waits_for_long_is_red():
    waiting = state(reboot=ok(required=True), identity=system("2030-01-01", uptime=91 * 86400))
    assert rate(waiting)["reboot"].level is RED


def test_basic_data_only_is_not_green():
    document = {"schema_version": 1, "probe_mode": "identity_only", "probes": {}}
    answer = State("h", NOW, parse_document(document, host="h"))
    assert rate(answer)["reachable"].level is YELLOW


def test_a_silent_or_unknown_server_is_never_green():
    for ratings in (rate(silent("ssh_timeout")), rate(None)):
        assert set(ratings) == set(RULES)
        assert not {GREEN, NOTHING} & {rating.level for rating in ratings.values()}


def test_a_silent_server_keeps_its_known_vulnerabilities():
    found = report(finding(severity="CRITICAL", fixed="2"))
    assert rate(silent("ssh_timeout"), found)["cves"].level is RED


def test_old_data_stays_bad_but_not_good():
    answer = state(memory=ok(used_percent=10), filesystems=ok(items=many(disk(95))))
    later = rate(answer, now=NOW + dt.timedelta(hours=25))
    assert later["memory"].level is UNKNOWN and later["disk"].level is RED
    assert "25 hours old" in str(later["memory"].reasons[0].text)


def test_time_passes_for_certificates():
    answer = state(certs=ok(items=many(cert(days=22))))
    later = NOW + dt.timedelta(days=16)
    assert rate(answer, now=later)["certificates"].level is RED


def test_reasons_name_the_value_and_the_threshold():
    ratings = rate(state(filesystems=ok(items=many(disk(12), disk(85), disk(95)))))
    worst, second, *rest = ratings["disk"].reasons
    assert (str(worst.text), worst.limit) == ("/ is 95 % full.", 90)
    assert (str(second.text), second.limit) == ("/ is 85 % full.", 80) and not rest
    below = rate(state(certs=ok(items=many(cert(days=6)))))["certificates"].reasons[0]
    assert below.below and below.limit == 7


def test_the_worst_rating_decides_and_unknown_outranks_green():
    def ratings(*levels):
        return [type("R", (), {"level": level}) for level in levels]

    assert overall(ratings(GREEN, UNKNOWN, YELLOW, RED)) is RED
    assert overall(ratings(GREEN, UNKNOWN, YELLOW)) is YELLOW
    assert overall(ratings(GREEN, UNKNOWN, NOTHING)) is UNKNOWN
    assert overall(ratings(GREEN, NOTHING)) is GREEN
    assert overall([]) is UNKNOWN


def test_thresholds_are_set_per_workspace(tmp_path):
    root = workspaces.create(tmp_path / "w", "W", production=False).root
    file = root / "workspace.yaml"
    before = file.read_text()
    assert workspaces.load(root).config.thresholds == Thresholds()

    file.write_text(
        before + "thresholds:\n  disk_percent: {red: 97}\n  backup_hours: {red: null}\n"
    )
    limits = workspaces.load(root).config.thresholds
    assert (limits.disk_percent.yellow, limits.disk_percent.red) == (80, 97)
    full = state(
        filesystems=ok(items=many(disk(95))), backup=ok(paths=[path(newest_at=ago(days=9))])
    )
    ratings = rate(full, limits=limits)
    assert ratings["disk"].level is YELLOW and ratings["backup"].level is YELLOW

    for wrong in (
        "disk_percnt: {red: 9}",
        "disk_percent: {red: 70}",
        "disk_percent: {rot: 95}",
        "certificate_days: {red: 40}",
        "data_hours: 0",
        "disk_percent: high",
    ):
        file.write_text(before + f"thresholds:\n  {wrong}\n")
        with pytest.raises(WorkspaceError, match="thresholds"):
            workspaces.load(root)
