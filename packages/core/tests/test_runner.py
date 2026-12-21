# SPDX-License-Identifier: Apache-2.0
"""Collecting with the real Ansible, on hosts that are only a local shell."""

import json
import threading
import time
from pathlib import Path

import pytest
from hlidskjalf_core.collect import runner
from hlidskjalf_core.credentials import Credentials

ANSWER = """printf 'Welcome!\\n{"schema_version": 1, "probe_mode": "full", "probes": {}, "args": "'
printf '%s|' "$@" | base64 | tr -d '\\n'
printf '", "package_list": {"error": "none here"}}\\n'
"""


@pytest.fixture
def local(workspace, monkeypatch):
    """A workspace whose hosts are this computer, and a harmless launcher."""

    def prepare(hosts, script=ANSWER):
        inventory = {"all": {"vars": {"ansible_connection": "local"}, "hosts": hosts}}
        workspace.hosts_file.write_text(json.dumps(inventory))
        monkeypatch.setattr(runner, "launcher", lambda: script)
        return workspace

    return prepare


def collect(workspace, hosts, **options):
    results = {}
    runner.collect(workspace, hosts, lambda r: results.setdefault(r.host, r), **options)
    return results


def arguments(result):
    import base64

    return base64.b64decode(result.document["args"]).decode().split("|")


def test_answers_and_settings(local):
    path = '/srv/it\'s "here" $HOME'
    workspace = local({"a": {"hlid_backup_paths": [path]}, "b": {}, "ignored": {}})
    results = collect(workspace, ["a", "b"])
    assert set(results) == {"a", "b"}
    assert results["a"].document["host"] == "a"
    assert results["a"].document["packages_missing"] == "none here"
    assert json.loads(arguments(results["a"])[3]) == [path]
    assert arguments(results["b"])[:4] == ["--skip", "logs,world_writable", "--backup-paths", "[]"]


def test_passwords_reach_ansible_unchanged_and_stay_out_of_sight(local):
    password = "Ge heim\"$1{{ x }}'"
    script = f"sleep 1\n{ANSWER}"
    workspace = local({"a": {"hlid_backup_paths": ["{{ ansible_password }}"]}}, script)
    seen, stop = [], threading.Event()

    def watch():
        while not stop.is_set():
            for file in [*Path("/proc").glob("[0-9]*/cmdline"), *Path("/proc").glob("*/environ")]:
                try:
                    if b"Ge heim" in file.read_bytes() and b"--backup" not in file.read_bytes():
                        seen.append(file)
                except OSError:
                    continue
            time.sleep(0.05)

    watcher = threading.Thread(target=watch)
    watcher.start()
    results = collect(workspace, ["a"], credentials={"a": Credentials(ssh=password)})
    stop.set()
    watcher.join()
    assert json.loads(arguments(results["a"])[3]) == [password]
    assert seen == []
    assert password not in repr(Credentials(ssh=password))


def test_become_in_the_inventory_needs_a_stored_password(local):
    workspace = local({"a": {"ansible_become": True, "ansible_become_method": "su"}})
    assert collect(workspace, ["a"])["a"].document["probe_mode"] == "full"


@pytest.mark.parametrize(
    ("script", "kind", "reason"),
    [
        ("echo broken >&2; exit 3", "probe_crash", "broken"),
        ('echo \'{"schema_version": 1, "probes"\'', "output_invalid", "not valid JSON"),
        ("true", "probe_crash", ""),
    ],
)
def test_unusable_answers_have_a_reason(local, script, kind, reason):
    document = collect(local({"a": {}}, script), ["a"])["a"].document
    assert document["probe_mode"] == "unreachable"
    assert document["error"]["kind"] == kind and reason in document["error"]["reason"]


def test_every_server_gets_a_result_even_if_ansible_fails(local):
    workspace = local({"a": {}})
    (workspace.root / "ansible.cfg").write_text("[defaults]\nforks = viele\n")
    # "gone" is not in the inventory.
    for result in collect(workspace, ["a", "gone"]).values():
        assert result.document["error"]["kind"] == "not_run"
        assert result.document["error"]["reason"]


def test_cancelling_stops_everything(local):
    workspace = local({"a": {}, "b": {}}, "case $4 in *slow*) sleep 60;; esac\n" + ANSWER)
    inventory = json.loads(workspace.hosts_file.read_text())
    inventory["all"]["hosts"]["b"] = {"hlid_backup_paths": ["slow"]}
    workspace.hosts_file.write_text(json.dumps(inventory))
    cancel, results = threading.Event(), []

    def arrived(result):
        results.append(result.host)
        cancel.set()

    started = time.monotonic()
    runner.collect(workspace, ["a", "b"], arrived, cancel=cancel)
    assert results == ["a"], "answers arrive one by one, and none is invented"
    assert time.monotonic() - started < 30


@pytest.mark.parametrize(
    ("message", "kind"),
    [
        ("ssh: connect to host h port 22: Connection timed out", "ssh_timeout"),
        ("ssh: connect to host h port 22: Connection refused", "ssh_refused"),
        ("ssh: connect to host h port 22: No route to host", "no_route"),
        ("u@h: Permission denied (publickey,password).", "ssh_auth"),
        ("Host key verification failed.", "ssh_host_key"),
        ("ssh: Could not resolve hostname h: Name or service not known", "dns"),
        ("Task failed: Incorrect sudo password", "sudo"),
        ("something else", "unknown"),
    ],
)
def test_reasons(message, kind):
    text = json.dumps({"unreachable": True, "msg": message})
    assert runner._result("h", text).document["error"] == {"kind": kind, "reason": message}
