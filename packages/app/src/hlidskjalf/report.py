# SPDX-License-Identifier: GPL-3.0-only
"""The maintenance report as one HTML page, which is also the source of the PDF.

The page is self-contained: no scripts, no files or addresses it loads, the logo
is embedded. Everything that comes from servers or files is escaped.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable
from html import escape

from hlidskjalf_core.report.models import Change, Report
from hlidskjalf_core.workspace import ReportDesign
from PySide6.QtCore import QDateTime, QLocale

from hlidskjalf.i18n import language, say, tr
from hlidskjalf.states import area_title, job_word, level_word, severity_word

# The PDF stays readable. All of them are in the raw data.
MOST_OPEN = 100
LANGUAGES = {"de": QLocale.Language.German, "en": QLocale.Language.English}

_STYLE = """
body { font-family: "Noto Sans", "DejaVu Sans", sans-serif; font-size: 10pt; color: #222;
  margin: 0; }
header { display: flex; justify-content: space-between; align-items: flex-start;
  border-bottom: 3px solid ACCENT; padding-bottom: 8px; margin-bottom: 14px; }
header img { max-height: 48px; max-width: 200px; }
h1 { font-size: 18pt; margin: 0 0 4px 0; color: ACCENT; }
h2 { font-size: 13pt; color: ACCENT; margin: 22px 0 6px 0; break-after: avoid; }
h3 { font-size: 11pt; margin: 14px 0 4px 0; break-after: avoid; }
.meta { color: #555; }
.production { color: #a40000; font-weight: bold; }
.tiles { display: flex; flex-wrap: wrap; gap: 8px; }
.tile { border: 1px solid #ccc; border-left: 4px solid ACCENT; padding: 6px 10px;
  min-width: 140px; break-inside: avoid; }
.tile .number { font-size: 16pt; font-weight: bold; }
.tile .label { color: #555; }
.tile .detail { font-size: 9pt; color: #555; }
table { border-collapse: collapse; width: 100%; margin-top: 4px; }
th, td { text-align: left; vertical-align: top; padding: 3px 6px; border-bottom: 1px solid #ddd; }
th { background: #f2f2f2; font-weight: 600; }
tr { break-inside: avoid; }
.nowrap { white-space: nowrap; }
.red { color: #a40000; font-weight: 600; }
.yellow { color: #8a6100; font-weight: 600; }
.unknown { color: #555; font-weight: 600; }
.green { color: #2c6e2f; }
.note { color: #555; font-style: italic; }
.notes { white-space: pre-wrap; border-left: 3px solid #ccc; padding-left: 8px; }
"""


def render(report: Report, code: str, design: ReportDesign, logo: str = "", notes: str = "") -> str:
    """The page in the language `code`, "de" or "en". `notes` is text written by the user."""
    locale = QLocale(LANGUAGES[code])
    with language(code):
        parts = [
            _header(report, design, logo, locale),
            _summary(report, notes),
            _done(report.done, locale),
            _open(report, locale),
            _attention(report),
            _unchecked(report),
            _appendix(report, locale),
        ]
        title = tr("Maintenance report")
    style = _STYLE.replace("ACCENT", design.color)
    return (
        f'<!DOCTYPE html>\n<html lang="{code}"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "img-src data:; style-src 'unsafe-inline'\">"
        f"<title>{escape(title)} – {escape(report.workspace)}</title>"
        f"<style>{style}</style></head><body>\n" + "\n".join(parts) + "\n</body></html>\n"
    )


# Four digits for the year: a report is kept for years.
_FORMATS = {"de": ("dd.MM.yyyy", "dd.MM.yyyy HH:mm"), "en": ("yyyy-MM-dd", "yyyy-MM-dd HH:mm")}


def _when(moment: dt.datetime | None, locale: QLocale, *, day: bool = False) -> str:
    if moment is None:
        return "–"
    shown = QDateTime.fromSecsSinceEpoch(int(moment.timestamp()))
    code = "de" if locale.language() == QLocale.Language.German else "en"
    return shown.toString(_FORMATS[code][0 if day else 1])


def _table(headers: Iterable[str], rows: Iterable[Iterable[str]]) -> str:
    """Cells are HTML already."""
    head = "".join(f"<th>{escape(text)}</th>" for text in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _nowrap(text: str) -> str:
    return f'<span class="nowrap">{escape(text)}</span>'


def _level(level: str) -> str:
    return f'<span class="{escape(level)}">{escape(level_word(level))}</span>'


def _header(report: Report, design: ReportDesign, logo: str, locale: QLocale) -> str:
    last = report.period.end - dt.timedelta(microseconds=1)
    period = tr(
        "Period: {start} to {end}",
        start=_when(report.period.start, locale, day=True),
        end=_when(last, locale, day=True),
    )
    production = (
        f' <span class="production">{escape(tr("PRODUCTION"))}</span>' if report.production else ""
    )
    company = f"<div>{escape(design.company)}</div>" if design.company else ""
    image = f'<img src="{escape(logo)}" alt="">' if logo else ""
    created = tr("Created: {moment}", moment=_when(report.created_at, locale))
    return (
        f"<header><div><h1>{escape(tr('Maintenance report'))}</h1>"
        f"<div><b>{escape(report.workspace)}</b>{production}</div>"
        f'<div class="meta">{escape(period)}</div>'
        f'<div class="meta">{escape(created)}</div>'
        f"</div><div>{image}{company}</div></header>"
    )


def _tile(number: int, label: str, detail: str = "") -> str:
    extra = f'<div class="detail">{escape(detail)}</div>' if detail else ""
    return (
        f'<div class="tile"><div class="number">{number}</div>'
        f'<div class="label">{escape(label)}</div>{extra}</div>'
    )


def _counts(counts: dict[str, int], words: dict[str, str]) -> str:
    return ", ".join(f"{words[key]} {counts[key]}" for key in words if counts.get(key))


def _summary(report: Report, notes: str) -> str:
    s = report.summary
    levels = _counts(
        s.levels, {level: level_word(level) for level in ("red", "yellow", "unknown", "green")}
    )
    changes = _counts(s.changes, {state: _state_word(state) for state in _STATES})
    open_count = sum(s.open.values())
    severities = _counts(
        s.open,
        {name: severity_word(name) for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")},
    )
    tiles = [
        _tile(s.servers + s.clusters, tr("Servers and clusters"), levels),
        _tile(sum(s.changes.values()), tr("Changes"), changes),
        _tile(
            s.fixed,
            tr("Vulnerabilities fixed"),
            tr("confirmed by a later check: {count}", count=s.confirmed),
        ),
        _tile(open_count, tr("Vulnerabilities open"), severities),
        _tile(s.exploited, tr("Open and exploited")),
        _tile(s.unchecked, tr("Not checked")),
    ]
    text = (
        f'<h3>{escape(tr("Notes"))}</h3><div class="notes">{escape(notes)}</div>'
        if notes.strip()
        else ""
    )
    return f'<h2>{escape(tr("Summary"))}</h2><div class="tiles">{"".join(tiles)}</div>{text}'


_STATES = ("done", "failed", "interrupted", "cancelled", "closed", "open", "untouched")


def _state_word(state: str) -> str:
    if state == "cancelled":
        return tr("cancelled")
    if state == "closed":
        return tr("closed in GitLab")
    return job_word(state)


def _kind_word(change: Change) -> str:
    return {
        "update": tr("Update"),
        "block": tr("Block"),
        "unblock": tr("Unblock"),
        "merge_request": tr("Merge request"),
        "direct": tr("In the cluster"),
    }[change.kind]


def _done(changes: list[Change], locale: QLocale) -> str:
    title = f"<h2>{escape(tr('Done'))}</h2>"
    if not changes:
        return title + f'<p class="note">{escape(tr("No changes in this period."))}</p>'
    rows = []
    for change in changes:
        place = escape(change.place)
        if change.node:
            place += "<br>" + escape(
                tr("Node {node} in {cluster}", node=change.node, cluster=change.cluster)
            )
        what = escape(say(change.what))
        if change.rebooted:
            what += "<br>" + escape(tr("restarted"))
        if change.url:
            what += "<br>" + escape(change.url)
        state = escape(_state_word(change.state))
        if change.state not in ("done", "open"):
            state = f'<span class="red">{state}</span>'
        if change.reason:
            state += "<br>" + escape(say(change.reason))
        fixed = str(len(change.fixed)) if change.fixed else "–"
        if change.fixed and not change.confirmed:
            fixed += "<br>" + escape(tr("planned, not confirmed"))
        rows.append(
            (
                _nowrap(_when(change.started_at or change.approved_at, locale)),
                place,
                escape(_kind_word(change)) + "<br>" + what,
                state,
                fixed,
                escape(change.approved_by),
            )
        )
    headers = (tr("When"), tr("Where"), tr("What"), tr("Result"), tr("Fixed"), tr("Approved by"))
    return title + _table(headers, rows)


def _open(report: Report, locale: QLocale) -> str:
    title = f"<h2>{escape(tr('Open vulnerabilities'))}</h2>"
    note = tr(
        "As at the time the report was made. Vulnerability data from {moment}.",
        moment=_when(report.database_at, locale),
    )
    if not report.open:
        return title + f'<p class="note">{escape(note)}</p><p>{escape(tr("None known."))}</p>'
    exposed = {server.name for server in report.servers if server.exposed}
    rows = []
    for entry in report.open[:MOST_OPEN]:
        severity = escape(severity_word(entry.severity))
        if entry.exploited:
            severity += '<br><span class="red">' + escape(tr("exploited")) + "</span>"
        if entry.reboot:
            fix = tr("fixed after a reboot")
        elif entry.fix:
            fix = tr("update to {version}", version=entry.fix)
        else:
            fix = tr("no fix yet")
        if entry.mitigated:
            fix += "; " + tr("mitigated by a workaround")
        places = ", ".join(
            f"{place} ({tr('reachable from the internet')})" if place in exposed else place
            for place in entry.places
        )
        rows.append(
            (
                escape(entry.id) + (f"<br>{escape(entry.title)}" if entry.title else ""),
                severity,
                escape(fix),
                escape(", ".join(entry.packages)),
                escape(places),
            )
        )
    headers = (tr("Vulnerability"), tr("Severity"), tr("Remedy"), tr("Packages"), tr("Where"))
    more = ""
    if len(report.open) > MOST_OPEN:
        more = (
            '<p class="note">'
            + escape(
                tr(
                    "The {shown} most urgent of {count}. All of them are in the raw data (JSON).",
                    shown=MOST_OPEN,
                    count=len(report.open),
                )
            )
            + "</p>"
        )
    return title + f'<p class="note">{escape(note)}</p>' + _table(headers, rows) + more


def _attention(report: Report) -> str:
    title = f"<h2>{escape(tr('Needs attention'))}</h2>"
    if not report.attention:
        return title + f"<p>{escape(tr('Nothing apart from the vulnerabilities.'))}</p>"
    order = {"red": 0, "yellow": 1}
    entries = sorted(report.attention, key=lambda entry: (order.get(entry.level, 2), entry.place))
    rows = [
        (escape(e.place), _level(e.level), escape(_area(e.area)), escape(say(e.text)))
        for e in entries
    ]
    return title + _table((tr("Where"), tr("Rating"), tr("Area"), tr("Finding")), rows)


def _area(area: str) -> str:
    return tr("Node") if area == "node" else area_title(area)


def _unchecked(report: Report) -> str:
    title = f"<h2>{escape(tr('Not checked'))}</h2>"
    if not report.unchecked:
        return title + f"<p>{escape(tr('Everything was checked.'))}</p>"
    rows = [(escape(e.place), escape(_area(e.area)), escape(say(e.text))) for e in report.unchecked]
    intro = tr("What could not be checked is as important as what was found.")
    return (
        title
        + f'<p class="note">{escape(intro)}</p>'
        + _table((tr("Where"), tr("Area"), tr("Reason")), rows)
    )


def _appendix(report: Report, locale: QLocale) -> str:
    parts = [f"<h2>{escape(tr('Technical appendix'))}</h2>"]
    if report.servers:
        rows = [
            (
                escape(s.name) + (f"<br>{escape(s.address)}" if s.address else ""),
                escape(s.system or "–") + (f"<br>{escape(s.kernel)}" if s.kernel else ""),
                _level(s.level),
                escape(_when(s.collected_at, locale)) if s.reachable else escape(tr("no answer")),
                escape(_when(s.matched_at, locale)),
            )
            for s in report.servers
        ]
        headers = (tr("Server"), tr("System"), tr("Rating"), tr("Last query"), tr("Last CVE check"))
        parts.append(f"<h3>{escape(tr('Servers'))}</h3>" + _table(headers, rows))
    if report.clusters:
        rows = [
            (
                escape(c.name),
                escape(c.version or "–"),
                str(c.nodes),
                _level(c.level),
                escape(_when(c.collected_at, locale)) if c.reachable else escape(tr("no answer")),
                escape(_when(c.matched_at, locale)),
            )
            for c in report.clusters
        ]
        headers = (
            tr("Cluster"), tr("Version"), tr("Nodes"), tr("Rating"),
            tr("Last query"), tr("Last CVE check"),
        )  # fmt: skip
        parts.append(f"<h3>{escape(tr('Clusters'))}</h3>" + _table(headers, rows))
    approvals = list(dict.fromkeys(change.approval for change in report.done))
    if approvals:
        parts.append(f"<h3>{escape(tr('Approvals in the protocol'))}</h3>")
        parts.append(f'<p class="note">{escape(", ".join(approvals))}</p>')
    about = tr(
        "Made by Hlidskjalf from its protocol and latest results. Raw data schema {version}.",
        version=report.schema_version,
    )
    parts.append(f'<p class="note">{escape(about)}</p>')
    return "".join(parts)
