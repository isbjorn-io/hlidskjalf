# SPDX-License-Identifier: Apache-2.0
"""The only place that starts kubectl and helm."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import threading
from collections.abc import Sequence
from pathlib import Path

from hlidskjalf_core import programs
from hlidskjalf_core.errors import ClusterError

SECONDS = 30
# Of the user's own settings for kubectl, none may change results here. The file
# "kuberc" can for example set another namespace for every query.
_SETTINGS = ("KUBECONFIG", "KUBERC", "KUBECTL_", "KUBE_", "HELM_")


class Cancelled(Exception):
    pass


def call(
    arguments: Sequence[str],
    cancel: threading.Event | None = None,
    *,
    accept: tuple[int, ...] = (0,),
    program: str = "kubectl",
    seconds: float = SECONDS,
) -> str:
    """Start kubectl or helm with exactly these arguments and return what it prints."""
    found = programs.find(program)
    if not found:
        if program == "helm":
            raise ClusterError("helm was not found.", kind="program")
        raise ClusterError("kubectl was not found.", kind="program")
    env = {key: value for key, value in os.environ.items() if not key.startswith(_SETTINGS)}
    env |= {"KUBERC": "off", "LC_ALL": "C.UTF-8"}
    with tempfile.TemporaryDirectory(prefix="hlidskjalf-") as folder:
        # Helm gets its own empty settings: no repositories or logins of the user.
        for name in ("CACHE", "CONFIG", "DATA"):
            env[f"HELM_{name}_HOME"] = str(Path(folder) / "helm" / name.lower())
        output, errors = Path(folder) / "stdout", Path(folder) / "stderr"
        with output.open("wb") as stdout, errors.open("wb") as stderr:
            process = subprocess.Popen(
                [found, *arguments],
                cwd=folder,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
            )
            _wait(process, cancel or threading.Event(), seconds)
        text = output.read_text(encoding="utf-8", errors="replace")
        message = errors.read_text(encoding="utf-8", errors="replace")
    # An accepted exit code other than 0 is an answer only if there is one.
    if process.returncode not in accept or (process.returncode and not text.strip()):
        raise _error(message)
    return text


def _wait(process: subprocess.Popen, cancel: threading.Event, seconds: float) -> None:
    # Longer than kubectl's own limit, which does not cover the login program.
    remaining = seconds + 15.0
    try:
        while remaining > 0:
            try:
                process.wait(timeout=0.1)
                return
            except subprocess.TimeoutExpired:
                remaining -= 0.1
            if cancel.is_set():
                raise Cancelled
        raise ClusterError("The cluster does not answer.", kind="timeout")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def _error(message: str) -> ClusterError:
    # kubectl drain retries until its timeout. Then it names the last pod it was refused.
    refused = re.findall(r'evicting pods/"([^"]+)" -n "([^"]+)".*disruption budget', message)
    if refused:
        name, namespace = refused[-1]
        return ClusterError(
            "A PodDisruptionBudget did not allow to evict {pod} in time.",
            kind="budget",
            pod=f"{namespace}/{name}",
        )
    lines = [line for line in message.splitlines() if line.strip()]
    reason = lines[-1][-500:] if lines else "?"
    for pattern, kind, build in _ERRORS:
        if re.search(pattern, message, re.I):
            return build(kind, reason)
    return ClusterError("The cluster cannot be queried: {reason}", kind="unknown", reason=reason)


# The first match counts. A missing permission for "certificates" is not a problem with TLS.
_ERRORS = (
    (
        r"doesn't have a resource type|could not find the requested resource",
        "absent",
        lambda kind, reason: ClusterError(
            "The cluster does not know this: {reason}", kind=kind, reason=reason
        ),
    ),
    (
        r"forbidden",
        "forbidden",
        lambda kind, reason: ClusterError(
            "A permission is missing in the cluster: {reason}", kind=kind, reason=reason
        ),
    ),
    (
        r"x509|certificate|tls:",
        "certificate",
        lambda kind, reason: ClusterError(
            "The certificate of the cluster is not valid: {reason}", kind=kind, reason=reason
        ),
    ),
    (
        r"executable .* (failed|not found)|getting credentials|exec plugin",
        "login",
        lambda kind, reason: ClusterError(
            "The program that logs in to the cluster failed: {reason}", kind=kind, reason=reason
        ),
    ),
    (
        r"unauthorized|must be logged in",
        "unauthorized",
        lambda kind, _: ClusterError("The cluster rejected the login.", kind=kind),
    ),
    (
        r"timed? ?out|deadline exceeded|i/o timeout",
        "timeout",
        lambda kind, _: ClusterError("The cluster does not answer.", kind=kind),
    ),
    (
        r"refused|no route|no such host|unable to connect|network is unreachable",
        "unreachable",
        lambda kind, reason: ClusterError(
            "The cluster cannot be reached: {reason}", kind=kind, reason=reason
        ),
    ),
)
