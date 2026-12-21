# SPDX-License-Identifier: Apache-2.0
import datetime as dt

from hlidskjalf_core import credentials
from hlidskjalf_core.collect import runner, service
from hlidskjalf_core.credentials import Credentials
from hlidskjalf_core.inventory import Host


class Store(dict):
    def get(self, workspace_id, name):
        return super().get((workspace_id, name))

    def set(self, workspace_id, name, value):
        self[workspace_id, name] = value

    def delete(self, workspace_id, name):
        self.pop((workspace_id, name), None)


def test_the_closest_match_applies(workspace):
    store = Store()
    for name in ("ssh:all", "ssh:group:web", "ssh:host:web1", "sudo:group:db"):
        workspace = credentials.save(workspace, store, name, name.upper())
    hosts = [Host("web1", groups=("web",)), Host("web2", groups=("web",)), Host("x")]
    hosts.append(Host("db", groups=("db",)))
    found = credentials.for_hosts(workspace, store, hosts)
    assert found == {
        "web1": Credentials("SSH:HOST:WEB1"),
        "web2": Credentials("SSH:GROUP:WEB"),
        "x": Credentials("SSH:ALL"),
        "db": Credentials("SSH:ALL", "SUDO:GROUP:DB"),
    }


def test_the_folder_only_contains_names(workspace):
    store = Store()
    file = workspace.root / "workspace.yaml"
    file.write_text("# Kommentar\n" + file.read_text())
    for _ in range(2):
        workspace = credentials.save(workspace, store, "sudo:all", "streng-geheim")
    assert workspace.config.secrets == ["sudo:all"]
    texts = [p.read_text() for p in workspace.root.rglob("*") if p.is_file()]
    assert "streng-geheim" not in "".join(texts) and file.read_text().startswith("# Kommentar")
    workspace = credentials.remove(workspace, store, "sudo:all")
    assert workspace.config.secrets == [] and not store


def test_the_keyring_is_left_alone_without_entries(workspace):
    assert credentials.for_hosts(workspace, None, [Host("a")]) == {}


def test_rejected_logins_are_not_repeated_automatically(registry, workspace, monkeypatch):
    workspace.hosts_file.write_text("all:\n  hosts:\n    a:\n    b:\n    c:\n")
    asked = []

    def collect(workspace, hosts, on_result, **_):
        asked.append(hosts)
        for host in hosts:
            on_result(
                runner.unreachable(host, {"a": "ssh_auth", "b": "dns", "c": "sudo"}[host], "x")
            )

    monkeypatch.setattr(runner, "collect", collect)
    states = []
    with registry.database(workspace) as database:
        for automatic in (True, True, False):
            service.refresh(workspace, database, Store(), states.append, automatic=automatic)
        known = service.states(database, ["a", "b", "never"])
    assert asked == [["a", "b", "c"], ["b"], ["a", "b", "c"]]
    assert set(known) == {"a", "b"} and known["a"].snapshot.error_kind == "ssh_auth"
    assert dt.datetime.now(dt.UTC) - known["b"].collected_at < dt.timedelta(minutes=1)
    assert len(states) == 7
