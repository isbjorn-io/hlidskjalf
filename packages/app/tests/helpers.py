# SPDX-License-Identifier: GPL-3.0-only
import time

from hlidskjalf_core.errors import SecretsUnavailable


class Store(dict):
    broken = False

    def names(self, workspace_id):
        return {name for owner, name in self if owner == workspace_id}

    def get(self, workspace_id, name):
        if self.broken:
            raise SecretsUnavailable("The desktop keyring is locked.")
        return super().get((workspace_id, name))

    def set(self, workspace_id, name, value):
        self[workspace_id, name] = value

    def delete(self, workspace_id, name):
        self.pop((workspace_id, name), None)


def until(app, condition, seconds=20):
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, "timed out"
        app.processEvents()
        time.sleep(0.005)


def idle(window):
    return not window.background.busy and not window.collector.running
