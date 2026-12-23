# SPDX-License-Identifier: Apache-2.0
"""These tests run the real ansible-inventory."""

import json
import os
import subprocess

import pytest
from hlidskjalf_core import ansible, inventory
from hlidskjalf_core.errors import InventoryError
from hlidskjalf_core.inventory import Host

HAND_WRITTEN = """\
# Server von Beispiel
all:
    hosts:
        web1:  # nicht vor 18 Uhr neu starten
            ansible_host: "10.0.0.1"
        alt1:
    children:
        db:
            hosts:
                alt1:
            vars:
                # Reihenfolge ist wichtig
                ports:
                    - 5432
                    - 5433
"""


def ansible_view(workspace):
    """What Ansible sees without any help from our code."""
    done = subprocess.run(
        [ansible.find_program("ansible-inventory"), "-i", workspace.inventory_dir, "--list"],
        capture_output=True,
        text=True,
        check=True,
        env=os.environ | {"ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED": "True"},
    )
    return json.loads(done.stdout)


def test_a_new_workspace_is_empty(workspace):
    assert inventory.read_hosts(workspace) == []


def test_ansible_reads_what_we_write(workspace):
    host = Host("web1", address="fe80::1", user="ops", port=2222, groups=("prod", "web"))
    inventory.add_host(workspace, host)
    inventory.add_host(workspace, Host("web2"))
    assert inventory.read_hosts(workspace) == [host, Host("web2")]
    seen = ansible_view(workspace)
    assert seen["_meta"]["hostvars"] == {
        "web1": {"ansible_host": "fe80::1", "ansible_user": "ops", "ansible_port": 2222}
    }
    assert seen["web"]["hosts"] == ["web1"]


def test_saving_only_adds_lines_to_a_hand_written_file(workspace):
    workspace.hosts_file.write_text(HAND_WRITTEN)
    inventory.add_host(workspace, Host("neu", address="10.0.0.9", groups=("db",)))
    after = workspace.hosts_file.read_text().splitlines()
    before = HAND_WRITTEN.splitlines()
    assert [line for line in after if line in before] == before
    assert sorted(line.strip() for line in after if line not in before) == [
        "ansible_host: 10.0.0.9",
        "neu:",
        "neu:",
    ]
    inventory.remove_host(workspace, "neu")
    assert workspace.hosts_file.read_text() == HAND_WRITTEN


def test_remove_takes_the_host_out_of_every_group(workspace):
    workspace.hosts_file.write_text(HAND_WRITTEN)
    inventory.remove_host(workspace, "alt1")
    assert [host.name for host in inventory.read_hosts(workspace)] == ["web1"]


def test_hosts_from_other_files_are_read_but_not_removed(workspace):
    (workspace.inventory_dir / "extra.ini").write_text("[mail]\nmx1 ansible_user=root\n")
    assert inventory.read_hosts(workspace) == [Host("mx1", user="root", groups=("mail",))]
    with pytest.raises(InventoryError, match="by hand"):
        inventory.remove_host(workspace, "mx1")
    with pytest.raises(InventoryError, match="already exists"):
        inventory.add_host(workspace, Host("mx1"))


def test_a_broken_inventory_is_an_error_and_not_empty(workspace):
    workspace.hosts_file.write_text("all:\n  hosts: [\n")
    with pytest.raises(InventoryError, match=r"parsing failed.*hosts\.yaml:\d+") as caught:
        inventory.read_hosts(workspace)
    assert "Warning" not in str(caught.value)


@pytest.mark.parametrize(
    "host",
    [
        Host("-oProxyCommand=x"),
        Host("web[1:3]"),
        Host("a b"),
        Host(""),
        Host("ok", address="-x"),
        Host("ok", user="-x"),
        Host("ok", port=70000),
        Host("ok", groups=("all",)),
        Host("ok", groups=("my-group",)),
    ],
)
def test_invalid_input_is_refused(workspace, host):
    before = workspace.hosts_file.read_text()
    with pytest.raises(InventoryError):
        inventory.add_host(workspace, host)
    assert workspace.hosts_file.read_text() == before


def test_ssh_aliases(workspace):
    first = inventory.add_ssh_aliases(workspace, ["a", "b", "a"])
    second = inventory.add_ssh_aliases(workspace, ["b", "c"])
    assert (first.added, second.added, second.already_present) == (["a", "b"], ["c"], ["b"])
    assert inventory.read_hosts(workspace) == [Host("a"), Host("b"), Host("c")]


@pytest.fixture
def foreign(tmp_path):
    folder = tmp_path / "foreign"
    (folder / "group_vars").mkdir(parents=True)
    (folder / "hosts.ini").write_text(
        "solo\n"
        "[web]\n"
        "web1 ansible_host=10.0.0.1 ansible_password=GEHEIM1\n"
        "web2 ansible_ssh_private_key_file=~/.ssh/web\n"
        "[prod:children]\nweb\n"
        "[all:vars]\nansible_user=ops\n"
    )
    (folder / "group_vars" / "web.yml").write_text(
        "http_port: 80\n"
        "db_url: postgres://app:GEHEIM2@db/app\n"
        "app:\n  api_token: GEHEIM3\n  workers: 4\n"
        "ansible_become_pass: \"{{ lookup('env', 'BECOME') }}\"\n"
        "key: |\n  -----BEGIN OPENSSH PRIVATE KEY-----\n  GEHEIM4\n"
        "vaulted: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  6162\n"
    )
    return folder


def test_import_keeps_structure_and_leaves_secrets_out(workspace, foreign):
    result = inventory.import_inventory(workspace, foreign)
    assert result.added == ["solo", "web1", "web2"]
    assert sorted(result.secrets_left_out) == [
        "web1: ansible_password",
        "web: app.api_token",
        "web: db_url",
        "web: key",
        "web: vaulted",
    ]
    everything = "".join(path.read_text() for path in workspace.root.rglob("*") if path.is_file())
    assert "GEHEIM" not in everything and "ANSIBLE_VAULT" not in everything

    seen = ansible_view(workspace)
    assert seen["prod"]["children"] == ["web"]
    assert (seen["web"]["hosts"], seen["ungrouped"]["hosts"]) == (["web1", "web2"], ["solo"])
    web2 = seen["_meta"]["hostvars"]["web2"]
    assert web2 == {
        "ansible_user": "ops",
        "ansible_ssh_private_key_file": "~/.ssh/web",
        "http_port": 80,
        "app": {"workers": 4},
        "ansible_become_pass": "{{ lookup('env', 'BECOME') }}",
    }


def test_import_never_overwrites(workspace, foreign):
    inventory.add_host(workspace, Host("web1", address="192.0.2.1"))
    workspace.hosts_file.write_text(
        workspace.hosts_file.read_text() + "  vars:\n    ansible_user: admin\n"
    )
    result = inventory.import_inventory(workspace, foreign)
    assert result.already_present == ["web1"]
    assert result.kept_group_vars == ["all: ansible_user"]
    web1 = {host.name: host for host in inventory.read_hosts(workspace)}["web1"]
    assert (web1.address, web1.user) == ("192.0.2.1", "admin")
    text = workspace.hosts_file.read_text()
    inventory.import_inventory(workspace, foreign)
    assert workspace.hosts_file.read_text() == text


def test_the_terminal_uses_the_connection_settings_of_the_inventory(workspace):
    workspace.hosts_file.write_text(
        """all:
  vars:
    ansible_ssh_common_args: -o ProxyJump="jump host"
  hosts:
    web1:
      ansible_host: 10.0.0.1
      ansible_port: 2222
      ansible_user: ops
      ansible_ssh_private_key_file: keys/id
      ansible_password: geheim
    alias:
    vorlage:
      ansible_host: "{{ address }}"
    lokal:
      ansible_connection: local
    kaputt:
      ansible_ssh_extra_args: "'"
"""
    )
    jump = ["-o", "ProxyJump=jump host"]
    assert inventory.ssh_command(workspace, "alias") == ["ssh", *jump, "--", "alias"]
    command = inventory.ssh_command(workspace, "web1")
    assert command == (["ssh", *jump, "-p", "2222", "-l", "ops", "-i", "keys/id", "--", "10.0.0.1"])
    for name in ("vorlage", "lokal", "kaputt", "fehlt"):
        with pytest.raises(InventoryError, match=name):
            inventory.ssh_command(workspace, name)


def test_exposed_servers(workspace):
    workspace.hosts_file.write_text(
        """all:
  hosts:
    a:  # bleibt
  children:
    web:
      hosts:
        b:
          ansible_host: 10.0.0.2
    more:
      hosts:
        b:
"""
    )
    (workspace.inventory_dir / "other.yaml").write_text("all:\n  hosts:\n    c:\n")
    for name in ("a", "b"):
        inventory.set_exposed(workspace, name, True)
    assert {h.name: h.exposed for h in inventory.read_hosts(workspace)} == {
        "a": True,
        "b": True,
        "c": False,
    }
    assert "# bleibt" in workspace.hosts_file.read_text()
    inventory.set_exposed(workspace, "b", False)
    assert not inventory.read_hosts(workspace)[1].exposed
    with pytest.raises(InventoryError, match="hlid_exposed"):
        inventory.set_exposed(workspace, "c", True)


def test_key_is_written_as_a_path_and_checked(workspace, tmp_path):
    key = tmp_path / "id_node"
    key.write_text("not read")
    key.chmod(0o600)
    inventory.add_host(workspace, Host("web1", key=str(key)))
    assert ansible_view(workspace)["_meta"]["hostvars"]["web1"] == {
        "ansible_ssh_private_key_file": str(key)
    }
    assert inventory.read_hosts(workspace)[0].key == str(key)
    assert inventory.ssh_command(workspace, "web1")[-4:] == ["-i", str(key), "--", "web1"]

    key.chmod(0o644)
    for path, reason in (
        (str(key), "Others can read"),
        (str(tmp_path / "missing"), "no key"),
        (f"{key}.pub", "public key"),
        ("-oProxyCommand=x", "not a valid path"),
    ):
        with pytest.raises(InventoryError, match=reason):
            inventory.add_host(workspace, Host("web2", key=path))
    assert [host.name for host in inventory.read_hosts(workspace)] == ["web1"]


def test_relative_key_belongs_to_the_workspace(workspace):
    (workspace.root / "keys").mkdir()
    (workspace.root / "keys" / "node").write_text("x")
    (workspace.root / "keys" / "node").chmod(0o600)
    inventory.add_host(workspace, Host("web1", key="keys/node"))


def test_several_hosts_at_once(workspace):
    inventory.add_host(workspace, Host("n1"))
    result = inventory.add_hosts(
        workspace, [Host("n1", address="10.0.0.1"), Host("n2", address="10.0.0.2", groups=("k8s",))]
    )
    assert (result.added, result.already_present) == (["n2"], ["n1"])
    assert inventory.read_hosts(workspace) == [
        Host("n1"),
        Host("n2", address="10.0.0.2", groups=("k8s",)),
    ]
    with pytest.raises(InventoryError, match="valid group"):
        inventory.add_hosts(workspace, [Host("n3"), Host("n4", groups=("all",))])
    assert len(inventory.read_hosts(workspace)) == 2, "nothing written if one is wrong"
