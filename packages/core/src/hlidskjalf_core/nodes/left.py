# SPDX-License-Identifier: Apache-2.0
"""Nodes that an update cordoned and did not uncordon, also after a crash of the app."""

from __future__ import annotations

import datetime as dt

from hlidskjalf_core.change import protocol
from hlidskjalf_core.cluster import clusters, service
from hlidskjalf_core.storage import Database
from hlidskjalf_core.workspace import Workspace


def cordoned(workspace: Workspace, database: Database) -> list[tuple[str, str, dt.datetime]]:
    """Cluster, node and since when. Left out once a newer look found the node schedulable."""
    found = protocol.cordoned(database)
    if not found:
        return []
    states = service.states(database, clusters.load(workspace))
    left = []
    for cluster, node, since in found:
        state = states.get(cluster)
        seen = next((n for n in state.snapshot.nodes if n.name == node), None) if state else None
        if seen is not None and state.collected_at > since and not seen.cordoned:
            continue
        left.append((cluster, node, since))
    return left
