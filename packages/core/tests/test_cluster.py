# SPDX-License-Identifier: Apache-2.0
"""Clusters with a kubectl that only answers what is prepared. None is contacted."""

import json
import os
import re
import sys
import threading
import time
from pathlib import Path

import hlidskjalf_core
import pytest
from hlidskjalf_core.cluster import clusters, command, connection, kubeconfig
from hlidskjalf_core.cluster.clusters import Cluster, Trust
from hlidskjalf_core.cluster.kubectl import Kubectl, Writer
from hlidskjalf_core.errors import ClusterError, WorkspaceError
from hlidskjalf_core.files import YamlFile
from hlidskjalf_core.registry import Registry

UID = "11111111-2222-3333-4444-555555555555"
KUBECTL = """#!{python}
import json, os, pathlib, sys, time
base = pathlib.Path({base!r})
args = sys.argv[1:]
with (base / "calls").open("a") as file:
    settings = {{k: v for k, v in os.environ.items() if k.startswith("KUBE")}}
    file.write(json.dumps([args, settings]) + "\\n")
if args[:2] == ["config", "view"]:
    print(pathlib.Path(args[args.index("--kubeconfig") + 1]).read_text())
    sys.exit()
answers = json.loads((base / "answers.json").read_text())
if "slow" in answers:
    time.sleep(60)
if "error" in answers:
    print(answers["error"], file=sys.stderr)
    sys.exit(1)
if args[0] == "version":
    print(json.dumps({{k + "Version": {{"gitVersion": answers[k]}} for k in ("client", "server")}}))
elif args[:2] == ["auth", "can-i"]:
    yes = args[3] not in answers["denied"]
    print("Warning: resource is not namespace scoped", file=sys.stderr)
    print("yes" if yes else "no")
    sys.exit(0 if yes else 1)
else:
    print(json.dumps({{"metadata": {{"uid": answers["uid"]}}}}))
"""


class Fake:
    def __init__(self, folder):
        self.folder = folder
        self.answers = {"client": "v1.36.7", "server": "v1.37.4+k3s1", "uid": UID, "denied": []}
        self.kubeconfig = folder / "kubeconfig"
        self.save()
        self.config()

    def save(self, **answers):
        self.answers |= answers
        (self.folder / "answers.json").write_text(json.dumps(self.answers))

    def config(self, **user):
        cluster = {"server": "https://10.0.0.1:6443"} | user.pop("cluster", {})
        data = {
            "clusters": [{"name": "c", "cluster": cluster}],
            "contexts": [{"name": "ctx", "context": {"cluster": "c", "user": "u"}}],
            "users": [{"name": "u", "user": user}],
            "current-context": "ctx",
        }
        self.kubeconfig.write_text(json.dumps(data))

    def calls(self):
        lines = (self.folder / "calls").read_text().splitlines()
        return [json.loads(line) for line in lines]


@pytest.fixture
def fake(tmp_path, monkeypatch):
    folder = tmp_path / "fake"
    (folder / "bin").mkdir(parents=True)
    program = folder / "bin/kubectl"
    program.write_text(KUBECTL.format(python=sys.executable, base=str(folder)))
    program.chmod(0o755)
    monkeypatch.setenv("PATH", f"{folder / 'bin'}:{os.environ['PATH']}")
    return Fake(folder)


@pytest.fixture
def trust(tmp_path):
    return Trust(tmp_path / "data/programs.json")


def add(workspace, fake, trust, name="prod", **more):
    return connection.add(workspace, name, str(fake.kubeconfig), "ctx", trust, **more)


# --- the way to a cluster -----------------------------------------------------


def test_every_call_names_the_cluster(workspace, fake, trust, monkeypatch):
    for name in ("KUBECONFIG", "KUBERC", "KUBECTL_KUBERC", "KUBECTL_EXTERNAL_DIFF"):
        monkeypatch.setenv(name, "/somewhere/else")
    add(workspace, fake, trust)
    connection.open_cluster(workspace, clusters.load(workspace)[0], trust)
    calls = fake.calls()
    assert len(calls) > 15
    for arguments, settings in calls:
        assert arguments[arguments.index("--kubeconfig") + 1] == str(fake.kubeconfig)
        assert settings == {"KUBERC": "off"}, "own settings of the user do not count"
        if arguments[0] != "config":
            assert arguments[arguments.index("--context") + 1] == "ctx"


def test_only_one_module_starts_kubectl():
    package = Path(hlidskjalf_core.__file__).parent
    starts = [
        str(file.relative_to(package))
        for file in package.rglob("*.py")
        if re.search(r"find\(\s*([\"'](kubectl|helm)[\"']|program\))", file.read_text())
    ]
    assert starts == ["cluster/command.py"]
    users = [
        str(file.relative_to(package))
        for file in package.rglob("*.py")
        if "cluster.command import" in file.read_text() and "call" in file.read_text()
    ]
    assert sorted(users) == ["cluster/kubeconfig.py", "cluster/kubectl.py"]


def test_what_is_never_asked(fake, trust):
    with pytest.raises(ValueError, match="context"):
        Kubectl(fake.kubeconfig, "", trust)
    kubectl = Kubectl(fake.kubeconfig, "ctx", trust)
    for arguments in (
        ("delete", "pod", "x"),
        ("apply", "-f", "x"),
        ("auth", "reconcile", "-f", "x"),
        ("get", "pods", "--context=other"),
        ("get", "pods", "--as", "admin"),
        ("get", "pods", "--insecure-skip-tls-verify"),
        ("get", "pods", "-shttps://other"),
        ("get", "secrets"),
        ("get", "--namespace", "x", "--output", "json", "secret/x"),
        ("get", "pods,secret"),
        ("get", "--raw", "/api/v1/namespaces/default/secrets"),
        ("config", "use-context", "other"),
    ):
        with pytest.raises(ValueError, match="not allowed|not chosen|never read"):
            kubectl.run(*arguments)
    assert not (fake.folder / "calls").exists()


def test_the_writer_changes_workloads_and_releases_and_nothing_else(fake, trust):
    writer = Writer(fake.kubeconfig, "ctx", trust)
    for arguments in (
        ("delete", "pod", "x"),
        ("apply", "-f", "x"),
        ("patch", "secret", "x", "-p", "{}"),
        ("patch", "deploy", "x", "--context=other"),
    ):
        with pytest.raises(ValueError, match="not allowed|not chosen|never read"):
            writer.run(*arguments)
    for arguments in (
        ("install", "x", "y"),
        ("uninstall", "x"),
        ("rollback", "x"),
        ("get", "all", "x"),
        ("upgrade", "x", "y", "--kube-context", "other"),
        ("upgrade", "x", "y", "--post-renderer", "/bin/sh"),
    ):
        with pytest.raises(ValueError, match="not allowed|not chosen"):
            writer.helm(*arguments)
    assert not (fake.folder / "calls").exists()


def test_errors_are_told_apart(fake, trust):
    kubectl = Kubectl(fake.kubeconfig, "ctx", trust)
    for message, kind in (
        ("The connection to the server 10.0.0.1:6443 was refused - did you …", "unreachable"),
        ("Unable to connect to the server: dial tcp: lookup x: no such host", "unreachable"),
        (
            "Unable to connect to the server: tls: failed to verify certificate: x509: …",
            "certificate",
        ),
        ("error: You must be logged in to the server (Unauthorized)", "unauthorized"),
        ('Error from server (Forbidden): pods is forbidden: User "x" cannot list …', "forbidden"),
        (
            "Unable to connect to the server: net/http: request canceled (Client.Timeout …",
            "timeout",
        ),
        (
            "Unable to connect to the server: getting credentials: exec: executable x failed",
            "login",
        ),
        ('error: the server doesn\'t have a resource type "certificates"', "absent"),
        (
            "Error from server (Forbidden): certificates.cert-manager.io is forbidden: User …",
            "forbidden",
        ),
        (
            'error when evicting pods/"web-1" -n "shop" (will retry after 5s): Cannot evict pod '
            "as it would violate the pod's disruption budget.\nerror: unable to drain node "
            '"n1" due to error: global timeout reached: 30s',
            "budget",
        ),
        ("something new", "unknown"),
    ):
        fake.save(error=message)
        with pytest.raises(ClusterError) as caught:
            kubectl.get("pods")
        assert caught.value.kind == kind, message


def test_waiting_can_be_ended(fake, trust, monkeypatch):
    fake.save(slow=True)
    cancel = threading.Event()
    threading.Timer(0.3, cancel.set).start()
    began = time.monotonic()
    with pytest.raises(command.Cancelled):
        Kubectl(fake.kubeconfig, "ctx", trust, cancel).get("pods")
    assert time.monotonic() - began < 5
    monkeypatch.setattr(command, "SECONDS", -14.5)
    with pytest.raises(ClusterError, match="does not answer"):
        Kubectl(fake.kubeconfig, "ctx", trust).get("pods")


# --- login programs -----------------------------------------------------------


def login(fake, *arguments, **values):
    program = {"command": "aws", "args": ["eks", *arguments], "env": None} | values
    fake.config(exec=program)


def test_a_login_program_needs_consent(workspace, fake, trust):
    login(fake, "get token", env=[{"name": "TOKEN", "value": "geheim"}])
    with pytest.raises(ClusterError) as caught:
        add(workspace, fake, trust)
    assert caught.value.kind == "untrusted" and "aws eks 'get token'" in str(caught.value)
    assert "TOKEN=…" in str(caught.value) and "geheim" not in str(caught.value)
    assert {arguments[0] for arguments, _ in fake.calls()} == {"config"}, "only the file was read"
    assert clusters.load(workspace) == []
    trust.add(kubeconfig.context(fake.kubeconfig, "ctx"))
    add(workspace, fake, trust)
    assert "geheim" not in trust._path.read_text()


def test_a_changed_login_program_needs_new_consent(workspace, fake, trust):
    login(fake)
    trust.add(kubeconfig.context(fake.kubeconfig, "ctx"))
    kubectl = Kubectl(fake.kubeconfig, "ctx", trust)
    kubectl.get("pods")
    for change in (
        {"command": "/tmp/aws"},
        {"args": ["eks", "--other"]},
        {"env": [{"name": "AWS_PROFILE", "value": "x"}]},
    ):
        login(fake, **change)
        with pytest.raises(ClusterError, match="not agreed"):
            kubectl.get("pods")
    login(fake)
    kubectl.get("pods")


def test_consent_is_not_part_of_the_workspace(workspace, fake, tmp_path):
    trust = Registry(tmp_path / "base").trust(workspace)
    login(fake)
    trust.add(kubeconfig.context(fake.kubeconfig, "ctx"))
    assert not trust._path.is_relative_to(workspace.root)
    assert trust._path.stat().st_mode & 0o777 == 0o600


# --- the list of clusters -----------------------------------------------------


def test_adding_and_removing_keeps_the_file_of_the_user(workspace, fake, trust):
    file = workspace.root / "clusters.yaml"
    assert clusters.load(workspace) == []
    add(workspace, fake, trust)
    file.write_text("# Kommentar\n" + file.read_text())
    found = add(workspace, fake, trust, "zwei", helm=True)
    assert (found.version, found.id, found.gaps) == ("v1.37.4+k3s1", UID, ())
    assert [(c.name, c.helm, c.id) for c in clusters.load(workspace)] == [
        ("prod", False, UID),
        ("zwei", True, UID),
    ]
    with pytest.raises(ClusterError, match="already in the list"):
        add(workspace, fake, trust)
    clusters.remove(workspace, "prod")
    assert [cluster.name for cluster in clusters.load(workspace)] == ["zwei"]
    assert file.read_text().startswith("# Kommentar")
    with pytest.raises(ClusterError, match="not in the list"):
        clusters.remove(workspace, "prod")


@pytest.mark.parametrize(
    "text",
    [
        "version: 2\nclusters: []\n",
        "version: 1\nclusters: [{name: a, kubeconfig: k, context: c, id: i, token: x}]\n",
        "version: 1\nclusters: [{name: a, kubeconfig: k, context: c}]\n",
        "version: 1\nclusters:\n" + "  - {name: a, kubeconfig: k, context: c, id: i}\n" * 2,
    ],
)
def test_mistakes_in_the_file_are_errors(workspace, text):
    (workspace.root / "clusters.yaml").write_text(text)
    with pytest.raises(WorkspaceError, match="invalid"):
        clusters.load(workspace)


def test_a_kubeconfig_in_the_workspace_is_refused(workspace, fake, trust):
    inside = workspace.root / "kubeconfig"
    inside.write_text(fake.kubeconfig.read_text())
    for path in (str(inside), "kubeconfig"):
        with pytest.raises(ClusterError, match="holds credentials"):
            connection.add(workspace, "a", path, "ctx", trust)


def test_another_cluster_behind_the_same_name_is_noticed(workspace, fake, trust):
    add(workspace, fake, trust)
    cluster = clusters.load(workspace)[0]
    assert connection.open_cluster(workspace, cluster, trust)[1].id == UID
    fake.save(uid="99999999-0000-0000-0000-000000000000")
    with pytest.raises(ClusterError) as caught:
        connection.open_cluster(workspace, cluster, trust)
    assert caught.value.kind == "other"


def test_what_is_wrong_with_a_kubeconfig(workspace, fake, trust, tmp_path):
    with pytest.raises(ClusterError, match="does not exist"):
        kubeconfig.contexts(tmp_path / "none")
    with pytest.raises(ClusterError, match="is not in"):
        kubeconfig.context(fake.kubeconfig, "other")
    fake.kubeconfig.write_text("[]")
    with pytest.raises(ClusterError, match="not a kubeconfig"):
        kubeconfig.contexts(fake.kubeconfig)


# --- what the credentials allow -------------------------------------------------


def test_missing_rights_and_other_gaps_are_named(workspace, fake, trust):
    fake.save(denied=["nodes", "jobs.batch"], server="v1.33.1")
    fake.config(cluster={"insecure-skip-tls-verify": True})
    found = add(workspace, fake, trust)
    assert found.missing == ("nodes", "jobs.batch")
    texts = [str(gap) for gap in found.gaps]
    assert len(texts) == 3 and "nodes, jobs.batch" in texts[0]
    assert "v1.36.7" in texts[1] and "certificate" in texts[2]


def test_versions_of_kubectl():
    distances = [("v1.36.7", "v1.37.4+k3s1", 1), ("v1.30.1-eks-abc", "v1.36.0", 6)]
    for client, server, expected in distances:
        assert connection._distance(server, client) == expected
    assert connection._distance("v2.0.0", "v1.36.0") is None
    assert connection._distance("?", "v1.36.0") is None


def test_the_offered_role_only_reads_and_covers_what_is_needed(tmp_path):
    file = tmp_path / "role.yaml"
    file.write_text(connection.role())
    rules = YamlFile(file).data["rules"]
    assert {verb for rule in rules for verb in rule["verbs"]} == {"get", "list"}
    allowed = {
        f"{name}.{group}" if group else name
        for rule in rules
        for group in rule["apiGroups"]
        for name in rule["resources"]
    }
    assert allowed.issuperset(connection.NEEDED)
    assert not [name for name in allowed if name.startswith(("secrets", "*", "nodes/"))]


def test_a_cluster_is_only_described_by_its_file():
    fields = set(Cluster.model_fields)
    assert fields == {"name", "kubeconfig", "context", "id", "helm"}, "no place for credentials"
