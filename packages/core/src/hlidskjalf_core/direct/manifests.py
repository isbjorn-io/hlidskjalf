# SPDX-License-Identifier: Apache-2.0
"""Kubernetes objects as a diff that a person can read, without anything from secrets."""

from __future__ import annotations

import copy
import difflib
import io
from typing import Any

from ruamel.yaml import YAML, YAMLError

from hlidskjalf_core.errors import ClusterError

# Fields the cluster writes itself. They differ with every answer and say nothing about the change.
_OWN_FIELDS = ("managedFields", "resourceVersion", "uid", "generation", "creationTimestamp")
_OWN_ANNOTATIONS = (
    "kubectl.kubernetes.io/last-applied-configuration",
    "deployment.kubernetes.io/revision",
)
# Kinds whose contents are never shown or kept.
SECRET_KINDS = ("Secret",)
WORKLOADS = ("Deployment", "StatefulSet", "DaemonSet")


def cleaned(item: dict[str, Any]) -> dict[str, Any]:
    """The object as somebody would write it, without what the cluster adds."""
    found = copy.deepcopy(item)
    found.pop("status", None)
    meta = found.get("metadata") or {}
    for name in (*_OWN_FIELDS, "selfLink"):
        meta.pop(name, None)
    annotations = meta.get("annotations") or {}
    for name in _OWN_ANNOTATIONS:
        annotations.pop(name, None)
    if "annotations" in meta and not annotations:
        del meta["annotations"]
    return found


def key(item: dict[str, Any], namespace: str = "") -> str:
    meta = item.get("metadata") or {}
    where = meta.get("namespace") or namespace
    name = f"{where}/{meta.get('name', '')}" if where else str(meta.get("name", ""))
    return f"{item.get('kind', '')} {name}"


def documents(text: str, namespace: str) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """The objects in a manifest by kind and name, and the names of the secrets left out."""
    yaml = YAML(typ="safe", pure=True)
    found: dict[str, dict[str, Any]] = {}
    secrets: list[str] = []
    try:
        parts = list(yaml.load_all(text))
    except YAMLError as exc:
        raise ClusterError("The manifest of the release is unreadable.", kind="answer") from exc
    for item in parts:
        if not isinstance(item, dict) or "kind" not in item:
            continue
        if item["kind"] in SECRET_KINDS:
            secrets.append(key(item, namespace))
            continue
        found[key(item, namespace)] = cleaned(item)
    return found, sorted(secrets)


def shown(item: dict[str, Any]) -> str:
    yaml = YAML(typ="safe", pure=True)
    yaml.default_flow_style = False
    yaml.width = 4096
    out = io.StringIO()
    yaml.dump(item, out)
    return out.getvalue()


def diff(before: dict[str, dict[str, Any]], after: dict[str, dict[str, Any]]) -> str:
    """A unified diff over all objects, sorted by kind and name. Secrets never get here."""
    lines: list[str] = []
    for name in sorted(before.keys() | after.keys()):
        old = shown(before[name]).splitlines(keepends=True) if name in before else []
        new = shown(after[name]).splitlines(keepends=True) if name in after else []
        if old == new:
            continue
        lines += difflib.unified_diff(old, new, f"a/{name}", f"b/{name}", n=3)
    return "".join(line if line.endswith("\n") else line + "\n" for line in lines)


def changed(before: dict[str, dict[str, Any]], after: dict[str, dict[str, Any]]) -> list[str]:
    return sorted(n for n in before.keys() | after.keys() if before.get(n) != after.get(n))
