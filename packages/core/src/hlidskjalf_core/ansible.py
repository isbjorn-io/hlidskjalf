# SPDX-License-Identifier: Apache-2.0
"""Starting Ansible programs. Ansible itself is never imported (see README)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from hlidskjalf_core.errors import InventoryError

TIMEOUT_SECONDS = 60


def find_program(name: str) -> str:
    """Prefer the version next to our own Python, which is the one packages ship."""
    bundled = Path(sys.executable).parent / name
    if os.access(bundled, os.X_OK):
        return str(bundled)
    found = shutil.which(name)
    if not found:
        raise InventoryError("{program} was not found. Is Ansible installed?", program=name)
    return found


def inventory(source: Path, *, cwd: Path, export: bool = False) -> dict[str, Any]:
    """Let Ansible read an inventory, so that every format it knows works here too."""
    command = [find_program("ansible-inventory"), "-i", str(source), "--list"]
    if export:
        command.append("--export")
    # Without this, Ansible only warns about a broken file and returns no hosts.
    env = os.environ | {
        "ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED": "True",
        "ANSIBLE_NOCOLOR": "1",
        "PYTHONWARNINGS": "ignore",
    }
    try:
        done = subprocess.run(
            command,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise InventoryError(
            "Reading {path} took longer than {seconds} seconds.",
            path=source,
            seconds=TIMEOUT_SECONDS,
        ) from exc
    except OSError as exc:
        raise InventoryError("{path} cannot be read: {reason}", path=source, reason=exc) from exc
    if done.returncode != 0:
        raise InventoryError(
            "Ansible cannot read {path}: {reason}", path=source, reason=_reason(done.stderr)
        )
    try:
        return json.loads(done.stdout)
    except ValueError as exc:
        raise InventoryError(
            "Ansible cannot read {path}: {reason}", path=source, reason=exc
        ) from exc


def _reason(stderr: str) -> str:
    """The part of Ansible's output that says what is wrong, and where."""
    lines = [re.sub(r"^\[\w+\]: ", "", line).strip() for line in stderr.splitlines()]
    lines = list(dict.fromkeys(line for line in lines if line and not line.startswith("<<<")))
    origins = [line.removeprefix("Origin: ") for line in lines if line.startswith("Origin: ")]
    if origins:
        # Later ones only repeat the problem without the line number.
        cause = lines[lines.index(f"Origin: {origins[0]}") - 1]
        return f"{cause} ({origins[0]})"
    return " ".join(lines)[:600]
