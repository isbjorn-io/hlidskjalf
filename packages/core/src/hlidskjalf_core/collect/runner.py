# SPDX-License-Identifier: Apache-2.0
"""Runs the probe on servers through Ansible, which is only started as a program.

Every requested server gets a result. One that did not answer is reported with
a reason and never left out.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import re
import tempfile
import threading
import zlib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from hlidskjalf_core import playbook
from hlidskjalf_core.credentials import Credentials
from hlidskjalf_core.workspace import Workspace

PARALLEL = 10
PROBE_SECONDS = 120
# Above the probe's own limit, so that a slow server answers with what it has.
HOST_SECONDS = PROBE_SECONDS + 60
# Expensive, and not needed for the health overview every few minutes.
SKIP = ("logs", "world_writable")

_DOCUMENT = re.compile(r'\{\s*"schema_version"')


@dataclass(frozen=True)
class Result:
    host: str
    document: dict[str, Any]
    # The installed packages as sent by the probe, or None if they are missing.
    packages: dict[str, Any] | None = None


def collect(
    workspace: Workspace,
    hosts: Iterable[str],
    on_result: Callable[[Result], None],
    *,
    credentials: Mapping[str, Credentials] | None = None,
    cancel: threading.Event | None = None,
    parallel: int = PARALLEL,
    skip: Iterable[str] = SKIP,
) -> None:
    """Ask all hosts and pass on each result as soon as it is there.

    After cancelling, servers without an answer get no result at all.
    """
    waiting = {hashlib.sha256(host.encode()).hexdigest(): host for host in hosts}
    if not waiting:
        return
    cancel = cancel or threading.Event()
    with tempfile.TemporaryDirectory(prefix="hlidskjalf-") as folder:
        work = Path(folder)
        results = work / "results"
        results.mkdir()
        (work / "launcher.sh").write_text(launcher(), encoding="utf-8")
        (work / "limit").write_text("\n".join(waiting.values()) + "\n", encoding="utf-8")
        variables = {
            "hlid_launcher": str(work / "launcher.sh"),
            "hlid_results": str(results),
            "hlid_skip": ",".join(skip),
            "hlid_timeout": HOST_SECONDS,
        }
        (work / "variables.json").write_text(json.dumps(variables), encoding="utf-8")

        def pick_up() -> None:
            for path in results.glob("*.json"):
                if host := waiting.pop(path.stem, None):
                    on_result(_result(host, path.read_text(encoding="utf-8")))

        rounds = -(-len(waiting) // parallel)
        problem = playbook.run(
            resources.files(__package__).joinpath("collect.yml"),
            workspace,
            work,
            credentials or {},
            parallel=parallel,
            seconds=rounds * (HOST_SECONDS + playbook.CONNECT_SECONDS + 15) + 60,
            cancel=cancel,
            tick=pick_up,
        )
        pick_up()
    if cancel.is_set():
        return
    for host in waiting.values():
        on_result(unreachable(host, "not_run", problem or "Ansible did not report a result"))


def launcher() -> str:
    """A shell script that carries both probes and starts the one that works there."""
    here = resources.files(__package__)
    packed = base64.b64encode(zlib.compress(here.joinpath("probe.py").read_bytes(), 9)).decode()
    code = f'import base64,zlib;exec(zlib.decompress(base64.b64decode("{packed}")))'
    minimal = here.joinpath("probe_min.sh").read_text(encoding="utf-8")
    return (
        f"for c in {playbook.INTERPRETERS}; do\n"
        'p=$(command -v "$c" 2>/dev/null) || continue\n'
        "\"$p\" -c 'import sys; sys.exit(sys.version_info[:2] < (3, 6))' "
        ">/dev/null 2>&1 || continue\n"
        f'exec "$p" -c \'{code}\' --deadline {PROBE_SECONDS} "$@"\n'
        "done\n"
    ) + minimal


# --- interpreting the answers -------------------------------------------------


def _result(host: str, text: str) -> Result:
    try:
        answer = json.loads(text)
    except ValueError as exc:
        return unreachable(host, "output_invalid", f"unreadable result: {exc}")
    message = str(answer.get("msg") or "")
    if answer.get("unreachable"):
        return unreachable(host, playbook.kind(message), message)
    output = str(answer.get("stdout") or "")
    # Login scripts may print something first.
    start = _DOCUMENT.search(output)
    if not start:
        details = str(answer.get("stderr") or "").strip() or output.strip() or message
        kind = playbook.kind(message)
        return unreachable(host, kind if kind != "unknown" else "probe_crash", details[-500:])
    try:
        document, _ = json.JSONDecoder().raw_decode(output, start.start())
    except ValueError as exc:
        return unreachable(host, "output_invalid", f"the answer is not valid JSON: {exc}")
    document["host"] = host
    packages = document.pop("package_list", None) or {}
    if "gzip" in packages:
        return Result(host, document, packages)
    document["packages_missing"] = str(packages.get("error") or "no package list was sent")
    return Result(host, document)


def package_text(packages: Mapping[str, Any]) -> str:
    """The package list in the format named by `packages["format"]`."""
    return zlib.decompress(base64.b64decode(packages["gzip"]), wbits=31).decode("utf-8", "replace")


def unreachable(host: str, kind: str, reason: str) -> Result:
    return Result(
        host,
        {
            "schema_version": 1,
            "probe_mode": "unreachable",
            "host": host,
            "collected_at": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "error": {"kind": kind, "reason": " ".join(reason.split())[:500]},
            "probes": {},
        },
    )
