# SPDX-License-Identifier: Apache-2.0
"""Queries one cluster. Kubectl can only read, Writer can also change workloads and releases.

Every call names the kubeconfig and the context. The context that is active in a
terminal is never used, so that nothing ends up in the wrong cluster.
"""

from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from typing import Any

from hlidskjalf_core.cluster import kubeconfig
from hlidskjalf_core.cluster.clusters import Trust
from hlidskjalf_core.cluster.command import SECONDS, call
from hlidskjalf_core.cluster.kubeconfig import Context
from hlidskjalf_core.errors import ClusterError

# Commands that cannot change anything.
READING = (("get",), ("version",), ("auth", "can-i"))
# Options that would lead to another cluster or another user, or weaken the connection.
_CHOICES = ("--kubeconfig", "--context", "--cluster", "--server", "-s", "--tls", "--insecure")
_CHOICES += ("--user", "--token", "--password", "--as", "--certificate", "--client")
_SECRETS = re.compile(r"(^|[,/])secrets?\b", re.I)


class Kubectl:
    """One context of one kubeconfig."""

    allowed: tuple[tuple[str, ...], ...] = READING

    def __init__(
        self,
        path: Path,
        context: str,
        trust: Trust,
        cancel: threading.Event | None = None,
    ) -> None:
        if not context:
            raise ValueError("a cluster is never used without naming its context")
        self._path = path.absolute()
        self._context = context
        self._trust = trust
        self._known: tuple[object, Context] | None = None
        self._cancel = cancel or threading.Event()

    def get(self, what: str, *arguments: str) -> dict[str, Any]:
        """Objects as kubectl returns them. `what` is a resource or an address of the API."""
        if what.startswith("/"):
            return self.json("get", "--raw", what, *arguments)
        return self.json("get", what, *arguments, "--output", "json")

    def json(self, *arguments: str) -> dict[str, Any]:
        try:
            return json.loads(self.run(*arguments))
        except ValueError as exc:
            raise ClusterError("The answer of the cluster is unreadable.", kind="answer") from exc

    def can(self, verb: str, resource: str, namespace: str = "") -> bool:
        """Whether these credentials may do this in all namespaces, or in this one."""
        where = ("--namespace", namespace) if namespace else ("--all-namespaces",)
        answer = self.run("auth", "can-i", verb, resource, *where, accept=(0, 1)).strip()
        if answer not in ("yes", "no"):
            raise ClusterError("The answer of the cluster is unreadable.", kind="answer")
        return answer == "yes"

    def run(self, *arguments: str, accept: tuple[int, ...] = (0,), seconds: float = SECONDS) -> str:
        if any(argument.startswith(_CHOICES) for argument in arguments):
            raise ValueError("the cluster and the login are not chosen here")
        if any(argument.startswith("--disable-eviction") for argument in arguments):
            raise ValueError("PodDisruptionBudgets are never bypassed")
        if not any(arguments[: len(allowed)] == allowed for allowed in self.allowed):
            raise ValueError(f"kubectl {arguments[0]} is not allowed")
        if arguments[0] in ("get", "patch") and any(_SECRETS.search(a) for a in arguments):
            raise ValueError("secrets are never read")
        options = [*self._chosen(), f"--request-timeout={SECONDS}s"]
        return call([*arguments, *options], self._cancel, accept=accept, seconds=seconds)

    def _chosen(self, context_option: str = "--context") -> list[str]:
        # Asked again if the file changed since the user agreed.
        entry = self._entry()
        if not self._trust.allows(entry):
            raise ClusterError(
                "The kubeconfig starts a program to log in that was not agreed to: {command}",
                kind="untrusted",
                command=entry.shown_command,
            )
        return ["--kubeconfig", str(self._path), context_option, self._context]

    def _entry(self) -> Context:
        try:
            status = self._path.stat()
        except OSError:
            status = None
        state = status and (status.st_mtime_ns, status.st_size, status.st_ino)
        if state is None or self._known is None or self._known[0] != state:
            self._known = (state, kubeconfig.context(self._path, self._context))
        return self._known[1]


class Writer(Kubectl):
    """Changes, as far as a plan for one application needs them, and nothing else."""

    allowed = (*READING, ("patch",), ("cordon",), ("uncordon",), ("drain",))

    def drain(self, node: str, seconds: int) -> str:
        """Evict the pods of a node. PodDisruptionBudgets are kept, so this can wait."""
        return self.run(
            "drain",
            node,
            "--ignore-daemonsets",
            # Both only after the plan has named the pods.
            "--delete-emptydir-data",
            "--force",
            f"--timeout={seconds}s",
            seconds=seconds + 30,
        )

    def patch(
        self, kind: str, namespace: str, name: str, body: dict[str, Any], *, dry_run: bool
    ) -> dict[str, Any]:
        """A strategic merge patch. A resourceVersion in the body makes it fail on any change."""
        arguments = ["patch", kind, name, "--namespace", namespace, "--type", "strategic"]
        arguments += ["--patch", json.dumps(body), "--output", "json"]
        if dry_run:
            arguments.append("--dry-run=server")
        try:
            return json.loads(self.run(*arguments))
        except ValueError as exc:
            raise ClusterError("The answer of the cluster is unreadable.", kind="answer") from exc

    def helm(self, *arguments: str, seconds: float = SECONDS) -> str:
        """Helm, with the cluster chosen here. Only reading, and upgrades of a release."""
        if arguments[:2] not in (("get", "metadata"), ("get", "values"), ("get", "manifest")) and (
            arguments[:1] not in (("upgrade",), ("show",))
        ):
            raise ValueError(f"helm {arguments[0]} is not allowed")
        if any(
            a.startswith(("--kube", "--context", "--insecure", "--post-renderer"))
            for a in arguments
        ):
            raise ValueError("the cluster and the login are not chosen here")
        options = [] if arguments[0] == "show" else self._chosen("--kube-context")
        return call([*arguments, *options], self._cancel, program="helm", seconds=seconds)
