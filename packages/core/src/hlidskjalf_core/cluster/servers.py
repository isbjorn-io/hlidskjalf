# SPDX-License-Identifier: Apache-2.0
"""The nodes of a cluster as servers of the workspace, to update them by SSH."""

from __future__ import annotations

import re
from collections.abc import Iterable

from hlidskjalf_core.cluster.models import Node
from hlidskjalf_core.inventory import Host
from hlidskjalf_core.text import Text

_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")


def server_of(node: Node, hosts: Iterable[Host]) -> str:
    """The server that already is this node, found as the update of nodes finds it."""
    mine = {node.name, node.name.split(".", 1)[0], *node.addresses} - {""}
    for host in hosts:
        if {host.name, host.name.split(".", 1)[0], host.address} & mine:
            return host.name
    return ""


def address(node: Node) -> str:
    """The internal address first: SSH to nodes usually goes through the private network."""
    return node.internal or node.external or ""


def obstacle(node: Node) -> Text | None:
    """Why a node cannot become a server, if it cannot."""
    if node.os and node.os != "linux":
        return Text("Not a Linux node ({os}).", os=node.os)
    if not _NAME.fullmatch(node.name):
        return Text("The name cannot be used as the name of a server.")
    return None


def group(cluster: str) -> str:
    """A group for the nodes of a cluster, with the characters Ansible allows."""
    name = re.sub(r"[^A-Za-z0-9_]", "_", cluster).strip("_") or "cluster"
    return name if name[0].isalpha() else f"k8s_{name}"
