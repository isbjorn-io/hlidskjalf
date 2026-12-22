# SPDX-License-Identifier: GPL-3.0-only
"""The state of a server in words."""

from __future__ import annotations

import datetime as dt
from html import escape

from hlidskjalf_core.change.models import Cve, End, Plan, Result
from hlidskjalf_core.collect.models import BLOCK_NAMES, ProbeStatus
from hlidskjalf_core.collect.service import State
from hlidskjalf_core.cve.models import Finding, Report
from hlidskjalf_core.rating.rules import Rating, Reason, overall
from hlidskjalf_core.rating.thresholds import Level
from hlidskjalf_core.text import Text
from PySide6.QtCore import QDateTime, QLocale

from hlidskjalf.i18n import say, tr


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


def describe_report(report: Report | None) -> tuple[str, str]:
    """The number of vulnerabilities, with the most urgent ones and all gaps as details."""
    if report is None:
        return tr("not checked yet"), ""
    parts = []
    if report.findings or not report.gaps:
        parts.append(tr("critical {count}", count=report.count("CRITICAL")))
        parts.append(tr("high {count}", count=report.count("HIGH")))
    if exploited := len(report.ids["exploited"]):
        parts.append(tr("exploited {count}", count=exploited))
    if report.gaps:
        parts.append(tr("not checked {count}", count=len(report.gaps)))
    lines = []
    for finding in [f for f in report.findings if not f.hint_from][:5]:
        where = f" ({finding.image})" if finding.image else ""
        lines.append(f"{finding.id} {finding.package}{where}: {remedy(finding)}")
    if hints := len(report.ids["hint"]):
        lines.append(tr("Affected according to Red Hat, to be verified: {count}", count=hints))
    lines += [f"{tr('Not checked')}: {tr(gap.template, **gap.params)}" for gap in report.gaps]
    return ", ".join(parts), _tooltip(lines)


def describe_rating(ratings: list[Rating]) -> tuple[Level, str, str]:
    """The overall level, how many rules led to it, and everything that is not green."""
    level = overall(ratings)
    shown = (Level.RED, Level.YELLOW, Level.UNKNOWN)
    counts = [
        f"{level_word(key)} {count}"
        for key in shown
        if (count := sum(rating.level is key for rating in ratings))
    ]
    # Rules with the same reason share a line, such as all of a silent server.
    lines: dict[str, list[str]] = {}
    for rating in sorted(ratings, key=lambda rating: list(Level).index(rating.level)):
        if rating.level in shown:
            reasons = " ".join(reason_text(reason) for reason in rating.reasons)
            text = f"({level_word(rating.level)}): {reasons}"
            lines.setdefault(text, []).append(area_title(rating.rule))
    details = [f"{', '.join(titles)} {text}" for text, titles in lines.items()]
    return level, ", ".join(counts) or level_word(level), _tooltip(details)


def level_word(level: Level) -> str:
    return {
        Level.RED: tr("red"),
        Level.YELLOW: tr("yellow"),
        Level.UNKNOWN: tr("unknown"),
        Level.GREEN: tr("green"),
        Level.NOTHING: tr("nothing to rate"),
    }[level]


def severity_word(severity: str) -> str:
    words = {
        "CRITICAL": tr("critical"),
        "HIGH": tr("high"),
        "MEDIUM": tr("medium"),
        "LOW": tr("low"),
    }
    return words.get(severity) or tr("unknown")


def reason_text(reason: Reason) -> str:
    text = say(reason.text)
    if reason.limit is None or reason.level not in (Level.RED, Level.YELLOW):
        return text
    limit = float(reason.limit)
    if reason.below:
        return f"{text} [{tr('limit: below {limit}', limit=limit)}]"
    return f"{text} [{tr('limit: from {limit}', limit=limit)}]"


def remedy(finding: Finding) -> str:
    """What can be done about a vulnerability, and whether a workaround prevents it for now."""
    if finding.workaround:
        found = _remedy(finding)
        return tr("mitigated, {name} is blocked: {remedy}", name=finding.workaround, remedy=found)
    return _remedy(finding)


def _remedy(finding: Finding) -> str:
    """As far as the distribution says."""
    if finding.needs_reboot:
        return tr("fixed after a reboot")
    if finding.fixed:
        return tr("update to {version}", version=finding.fixed)
    if finding.hint_fixed:
        return tr("fixed at Red Hat in {version}", version=finding.hint_fixed)
    states = {
        "will_not_fix": tr("no fix planned"),
        "end_of_life": tr("no longer supported"),
        "under_investigation": tr("still being examined"),
        "fix_deferred": tr("fix postponed"),
    }
    return states.get(finding.status) or tr("no update yet")


def check_title(name: str) -> str:
    """The name of something that is looked at before or after a change."""
    titles = {
        "rights": tr("Permissions"),
        "plan": tr("Plan"),
        "lock": tr("Lock"),
        "window": tr("Maintenance window"),
        "held": tr("Held packages"),
        "package_data": tr("Package data"),
        "busy": tr("Package manager"),
        "packages": tr("Package state"),
        "space": tr("Disk space"),
        "automation": tr("Automatic updates"),
        "module": tr("Kernel module"),
        "ports": tr("Open ports"),
        "config_files": tr("Configuration files"),
        "rating": tr("Rating"),
        "workaround": tr("Workaround"),
        "cluster": tr("Cluster"),
        "owner": tr("Origin"),
        "file": tr("File"),
        "branch": tr("Branch"),
        "gitops": tr("GitOps"),
        "merge_request": tr("Merge request"),
        "policies": tr("Lock"),
        "state": tr("State"),
        "diff": tr("Dry run"),
        "node": tr("Node"),
    }
    return titles.get(name) or area_title(name)


def result_word(result: Result) -> str:
    return {
        Result.PASSED: tr("passed"),
        Result.WARNING: tr("warning"),
        Result.BLOCKED: tr("blocked"),
        Result.UNKNOWN: tr("cannot be checked"),
        Result.FAILED: tr("failed"),
    }[result]


def result_level(result: Result) -> Level:
    return {
        Result.PASSED: Level.GREEN,
        Result.WARNING: Level.YELLOW,
        Result.UNKNOWN: Level.UNKNOWN,
    }.get(result, Level.RED)


def job_word(state: str) -> str:
    """How a change on one server stands, as in jobs.Status and protocol.ServerRecord."""
    words = {
        "untouched": tr("not started"),
        "open": tr("end unknown"),
        "running": tr("running"),
        "done": tr("carried out"),
        "failed": tr("failed"),
        "interrupted": tr("interrupted"),
        "outdated": tr("plan outdated, nothing changed"),
        "lost": tr("end unknown"),
        "unreachable": tr("no answer, the change may be running"),
    }
    return words.get(state) or tr("refused by the server, nothing changed")


def phase_word(phase: str) -> str:
    return {
        "checking": tr("checking"),
        "checked": tr("checked"),
        "draining": tr("draining the node"),
        "updating": tr("being changed"),
        "rebooting": tr("restarting"),
        "following_up": tr("comparing with the state before"),
        "followed_up": tr("compared"),
        "uncordoning": tr("uncordoning the node, waiting for its pods"),
        "unblocking": tr("removing the block"),
    }[phase]


def cve_reason(cve: Cve) -> str:
    """Why a vulnerability stays after a change."""
    words = {
        "no_update": tr("no update yet"),
        "not_offered": tr("update is not in the package sources of the server"),
        "not_planned": tr("update is not part of this plan"),
        "held": tr("package is held"),
        "hint": tr("only Red Hat says so"),
        "image": tr("in a container image"),
    }
    parts = [words[cve.reason]] if cve.reason else []
    if cve.accepted:
        parts.append(tr("risk accepted: {reason}", reason=cve.accepted))
    if cve.workaround:
        parts.append(tr("mitigated, {name} is blocked", name=cve.workaround))
    return ", ".join(parts)


def skip_word(reason: str) -> str:
    words = {
        "held": tr("held on the server"),
        "excluded": tr("held in policies.yaml"),
        "phased": tr("not released for this server yet"),
        "kept_back": tr("only possible by removing packages, or blocked by dependencies"),
    }
    return words.get(reason, reason)


def end_text(end: End) -> str:
    """How carrying out an approval ended."""
    if end.reason:
        params = dict(end.reason.params)
        if "state" in params:
            params["state"] = job_word(params["state"])
        return say(Text(end.reason.template, **params))
    if end.state == "done":
        return tr("All servers are finished and were checked afterwards.")
    if end.state == "cancelled":
        return tr("Stopped before {host}. Nothing was changed there.", host=end.host)
    return tr("The app was closed while {host} was being changed.", host=end.host)


def effect(plan: Plan) -> str:
    """What a plan does about vulnerabilities, in one line."""
    if plan.action != "update":
        return ", ".join(cve for module in plan.modules for cve in module.cves)
    if not plan.compared:
        return tr("effect unknown")
    return tr(
        "fixed {fixed}, after a reboot {later}, open {open}",
        fixed=len(plan.fixed),
        later=len(plan.after_reboot),
        open=len(plan.remaining),
    )


def plan_title(plan: Plan) -> str:
    """What a plan is about, in one line."""
    names = ", ".join(module.name for module in plan.modules)
    if plan.action == "block":
        return tr("Block kernel module {name}", name=names)
    if plan.action == "unblock":
        return tr("Remove block of {name}", name=names)
    if plan.problem:
        return tr("not possible")
    if not plan.changes:
        return tr("nothing to update")
    text = tr("Packages: {count}", count=len(plan.changes))
    if plan.removed:
        text += ", " + tr("removals: {count}", count=len(plan.removed))
    return text


def plan_notes(plan: Plan, *, reboot: bool = False) -> list[str]:
    """Everything about a plan that is not in one of its lists. `reboot`: it is approved."""
    lines = [tr("Created: {time}", time=moment(plan.created_at))]
    if plan.problem:
        lines.append(tr("There is no executable plan: {reason}", reason=plan.problem))
    if plan.action == "block":
        lines.append(tr("If the module is in use, the block only takes effect after a reboot."))
    if plan.action != "update":
        return lines
    scopes = {
        "security": tr("Security updates"),
        "all": tr("All updates"),
        "packages": tr("Only these packages: {names}", names=", ".join(plan.names)),
    }
    lines[0] = f"{scopes[plan.scope]}. {lines[0]}"
    sizes = QLocale()
    if plan.download is not None:
        size = sizes.formattedDataSize(plan.download)
        lines[0] += ". " + tr("Download: {size}", size=size)
    if plan.refresh_problem:
        text = tr("The package data may be outdated: {reason}", reason=plan.refresh_problem)
        lines.append(text)
    lines += [say(gap) for gap in plan.gaps]
    if plan.after_reboot and not reboot:
        lines.append(
            tr(
                "Without a reboot, {count} vulnerabilities stay open although they are fixed.",
                count=len(plan.after_reboot),
            )
        )
    if plan.unblock:
        names = ", ".join(module.name for module in plan.unblock)
        lines.append(
            tr("After a reboot, the block of these modules is removed: {names}", names=names)
        )
    return lines


def moment(value: dt.datetime) -> str:
    shown = QDateTime.fromSecsSinceEpoch(int(value.timestamp()))
    return QLocale().toString(shown, QLocale.FormatType.ShortFormat)


def area_title(area: str) -> str:
    """The name of a rule, or of a data block that has no rule."""
    titles = {
        "reachable": tr("Reachability"),
        "disk": tr("Disk space"),
        "memory": tr("Memory"),
        "load": tr("Load"),
        "services": tr("Services"),
        "reboot": tr("Reboot"),
        "support": tr("End of support"),
        "backup": tr("Backup"),
        "certificates": tr("Certificates"),
        "containers": tr("Containers"),
        "updates": tr("Updates"),
        "cves": tr("Vulnerabilities"),
        "owners": tr("Origin"),
        "workarounds": tr("Workarounds"),
        "modules": tr("Kernel modules"),
        "update_automation": tr("Automatic updates"),
        "disk_health": tr("Disk health"),
        "sshd": tr("SSH service"),
        "sudo": tr("sudo rules"),
        "accounts": tr("Accounts"),
        "listening_sockets": tr("Open ports"),
        "firewall": tr("Firewall"),
        "mac": tr("SELinux and AppArmor"),
        "world_writable": tr("World-writable files"),
        "time_sync": tr("Time synchronization"),
        "dns": tr("Name resolution"),
        "logs": tr("Logs"),
        "nodes": tr("Nodes"),
        "workloads": tr("Applications"),
        "pods": tr("Pods"),
        "volumes": tr("Volumes"),
        "gitops": tr("GitOps"),
    }
    return titles.get(area, area)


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
