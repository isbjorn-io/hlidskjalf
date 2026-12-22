# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from pydantic import BaseModel, Field


class NodeRef(BaseModel):
    """The node that a server of the inventory is, as found when the plan was made."""

    cluster: str
    # The id of the cluster, so that another cluster of the same name is noticed.
    cluster_id: str
    node: str
    # Nodes of the cluster at that time. With one there is nowhere to move pods to.
    nodes: int


class Drained(BaseModel):
    """What the drain did, and what has to run again before the next node may start."""

    # Skipped: the cluster has only this node.
    skipped: bool = False
    # Cordoned by somebody else before. Then it stays cordoned.
    was_cordoned: bool = False
    # The workloads whose pods had to move, as "Deployment web/shop".
    workloads: list[str] = Field(default_factory=list)
    # Pods that were deleted without coming back: without controller.
    lost: list[str] = Field(default_factory=list)
    # The boot of the node before, to know that a restart is over.
    boot: str = ""
