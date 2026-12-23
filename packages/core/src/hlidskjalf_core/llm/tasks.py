# SPDX-License-Identifier: Apache-2.0
"""The three tasks of the LLM: explain a vulnerability, classify a failed update, draft a
summary for the report.

Every request carries the facts the app has worked out and asks the model to stay within
them. Names of servers, clusters and the workspace are not sent: an explanation does not
need them, and the LLM may be a service outside the network. Whatever comes back is a draft.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable
from dataclasses import dataclass

from hlidskjalf_core.cve.overview import Entry
from hlidskjalf_core.report.models import Report
from hlidskjalf_core.text import Text

LANGUAGES = {"de": "German", "en": "English"}

# Stands in for every name of a server, a cluster or an address.
PLACE = "<server>"

# The last part of the output of a failed update: there the error usually is.
OUTPUT_TAIL = 6000

# How a failed update can be classified. The model chooses one of these words.
CATEGORIES = {
    "repository": Text("Package source not reachable or broken"),
    "dependency": Text("Package conflict or missing dependency"),
    "lock": Text("Package manager busy or locked"),
    "script": Text("A script of the package manager failed"),
    "space": Text("Not enough disk space"),
    "connection": Text("Connection to the server lost"),
    "permission": Text("Missing permission"),
    "service": Text("A service failed after the update"),
    "reboot": Text("Reboot did not finish"),
    "cancelled": Text("Stopped by the user or a time limit"),
    "unclear": Text("Unclear"),
}

_RULES = (
    "You help an administrator. Use only the facts in the message. Do not invent versions, "
    "dates, numbers, vulnerabilities or causes. If the facts do not suffice, say so. Do not "
    "advise steps beyond those the facts name. Answer in {language}, in plain text without "
    "Markdown, headings or lists."
)


@dataclass
class Draft:
    """What the LLM wrote. For a classification also the category it chose."""

    text: str
    category: str = ""


def _system(language: str) -> dict[str, str]:
    return {"role": "system", "content": _RULES.format(language=LANGUAGES.get(language, "English"))}


def hide(text: str, names: Iterable[str]) -> str:
    """Every given name replaced, the longest first, as a whole word."""
    for name in sorted({name for name in names if len(name) >= 2}, key=len, reverse=True):
        text = re.sub(rf"(?<![\w.-]){re.escape(name)}(?![\w-])", PLACE, text)
    return text


def explain_cve(entry: Entry, language: str) -> list[dict[str, str]]:
    finding = entry.finding
    fixed = {found.fixed for _, found in entry.where if found.fixed}
    facts = [
        f"Vulnerability: {finding.id}",
        f"Title from the vulnerability database: {finding.title or 'none'}",
        f"Severity: {finding.severity}",
        f"CVSS score: {finding.cvss or 'unknown'}",
        f"Known to be exploited (CISA list): {'yes' if finding.exploited else 'no'}",
        "Probability of exploitation in the next 30 days (EPSS): "
        + (f"{finding.epss:.1%}" if finding.epss is not None else "unknown"),
        f"Package: {finding.image or finding.package}",
        f"Installed versions: {', '.join(sorted({f.installed for _, f in entry.where}))}",
        f"Versions with the fix: {', '.join(sorted(fixed)) or 'no fix yet'}",
        f"Affected servers or clusters: {len(entry.hosts)}",
        f"At least one of them reachable from the internet: {'yes' if entry.exposed else 'no'}",
    ]
    if any(found.needs_reboot for _, found in entry.where):
        facts.append("The fix is installed on some servers, but they still run the old kernel.")
    if finding.workaround:
        facts.append(f"Kernel module blocked as a workaround: {finding.workaround}")
    if finding.hint_from:
        facts.append(f"Only {finding.hint_from} lists this; the distribution builds its own.")
    ask = (
        "Explain this vulnerability in at most six sentences: what it is, what an attacker "
        "needs to use it, and how urgent it is given these facts. Mention the fix or the "
        "workaround if there is one."
    )
    return [_system(language), {"role": "user", "content": "\n".join([*facts, "", ask])}]


def classify_failure(
    state: str, reason: str, output: str, names: Iterable[str], language: str
) -> list[dict[str, str]]:
    """`names` are those of all servers and clusters, taken out of the output."""
    tail = output[-OUTPUT_TAIL:]
    words = ", ".join(CATEGORIES)
    facts = [
        f"An update on {PLACE} ended as: {state}",
        f"Reason recorded by the app: {hide(reason, names) or 'none'}",
        "Last part of the output:",
        hide(tail, names) or "(no output)",
    ]
    ask = (
        f"Classify why the update failed. Start the first line with 'Category: ' and exactly "
        f"one of these words: {words}. Then explain in at most four sentences what the output "
        "shows. If the output does not show the cause, choose unclear."
    )
    return [_system(language), {"role": "user", "content": "\n".join([*facts, "", ask])}]


def category(answer: str) -> Draft:
    """The chosen category and the explanation. A word that is not offered counts as unclear."""
    lines = answer.strip().splitlines()
    found = (
        re.match(r"\s*\**\s*category\s*\**\s*:\s*\**\s*([a-z]+)", lines[0], re.I) if lines else None
    )
    if not found:
        return Draft(answer.strip(), "unclear")
    word = found.group(1).lower()
    return Draft("\n".join(lines[1:]).strip(), word if word in CATEGORIES else "unclear")


def draft_summary(report: Report, language: str) -> list[dict[str, str]]:
    summary = report.summary
    last = report.period.end - dt.timedelta(seconds=1)  # the end is the first moment after
    states = ", ".join(f"{name} {count}" for name, count in summary.changes.items() if count)
    severities = ", ".join(f"{name} {count}" for name, count in summary.open.items() if count)
    levels = ", ".join(f"{name} {count}" for name, count in summary.levels.items() if count)
    facts = [
        f"Period: {report.period.start:%Y-%m-%d} to {last:%Y-%m-%d}",
        "Kind of environment: "
        + ("production" if report.production else "test or development, not production"),
        f"Servers: {summary.servers}, clusters: {summary.clusters}",
        f"State now (green, yellow, red, unknown): {levels or 'none'}",
        f"Changes in the period by outcome: {states or 'none'}",
        f"Vulnerabilities fixed: {summary.fixed}, of them confirmed by a later check: "
        f"{summary.confirmed}",
        f"Vulnerabilities open now by severity: {severities or 'none'}",
        f"Open and known to be exploited: {summary.exploited}",
        f"Things that could not be checked: {summary.unchecked}",
    ]
    urgent = [v for v in report.open if v.exploited or v.severity == "CRITICAL"][:10]
    for vulnerability in urgent:
        fix = vulnerability.fix or ("reboot" if vulnerability.reboot else "no fix yet")
        facts.append(
            f"Open: {vulnerability.id}, {vulnerability.severity}, "
            f"exploited {'yes' if vulnerability.exploited else 'no'}, "
            f"places {len(vulnerability.places)}, fix: {fix}"
            + (", mitigated" if vulnerability.mitigated else "")
        )
    attention = sorted({item.area for item in report.attention})
    if attention:
        facts.append(f"Other things that need attention, by area: {', '.join(attention)}")
    ask = (
        "Write the summary for the start of this maintenance report: one paragraph of at "
        "most six sentences for a manager. Say what was done, what is open and what is most "
        "urgent. Use the numbers as given."
    )
    if not summary.servers and not summary.clusters:
        # Only then: small models apply such a sentence also where it does not fit.
        ask += " Say that nothing was monitored."
    return [_system(language), {"role": "user", "content": "\n".join([*facts, "", ask])}]
