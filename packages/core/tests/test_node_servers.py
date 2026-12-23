# SPDX-License-Identifier: Apache-2.0
from hlidskjalf_core.cluster import servers
from hlidskjalf_core.cluster.models import Node
from hlidskjalf_core.inventory import Host


def test_finds_the_server_of_a_node_like_the_update_of_nodes():
    node = Node(
        name="n1.example.org", addresses=["10.0.0.5", "n1.example.org"], internal="10.0.0.5"
    )
    assert servers.server_of(node, [Host("web"), Host("n1")]) == "n1"
    assert servers.server_of(node, [Host("x", address="10.0.0.5")]) == "x"
    assert servers.server_of(node, [Host("n2", address="10.0.0.6")]) == ""


def test_address_prefers_the_internal_one():
    assert (
        servers.address(Node(name="a", internal="10.0.0.5", external="203.0.113.5")) == "10.0.0.5"
    )
    assert servers.address(Node(name="a", external="203.0.113.5")) == "203.0.113.5"
    assert servers.address(Node(name="a")) == ""


def test_only_linux_nodes_with_usable_names():
    assert servers.obstacle(Node(name="a", os="linux")) is None
    assert servers.obstacle(Node(name="a")) is None
    assert "Linux" in servers.obstacle(Node(name="w", os="windows")).template
    assert servers.obstacle(Node(name="-x")) is not None


def test_group_names_are_valid_for_ansible():
    assert servers.group("prod-cluster.eu") == "prod_cluster_eu"
    assert servers.group("1st") == "k8s_1st"
    assert servers.group("---") == "cluster"
