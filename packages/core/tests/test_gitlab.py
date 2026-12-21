# SPDX-License-Identifier: Apache-2.0
"""The stand-in for GitLab has to behave like GitLab where later tests rely on it."""

import base64
import json
import subprocess
import urllib.error
import urllib.request

import pytest
from gitlab import GitLab

PROJECT = "/api/v4/projects/group%2Fproject"


@pytest.fixture
def gitlab(tmp_path):
    server = GitLab(tmp_path / "gitlab", {"app/values.yaml": "tag: 1.0\n", "other": "x\n"})
    yield server
    server.close()


def ask(gitlab, method, path, token="token", **body):
    request = urllib.request.Request(
        gitlab.url + PROJECT + path,
        method=method,
        data=json.dumps(body).encode() if body else None,
        headers={"PRIVATE-TOKEN": token},
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as answer:
            return answer.status, json.load(answer)
    except urllib.error.HTTPError as exc:
        with exc:
            return exc.code, json.load(exc)


def change(gitlab, content, last, branch="update"):
    action = {"action": "update", "file_path": "app/values.yaml", "content": content}
    return ask(
        gitlab,
        "POST",
        "/repository/commits",
        branch=branch,
        start_branch="main",
        commit_message="Update",
        actions=[action | {"last_commit_id": last}],
    )


def test_from_a_file_to_a_merged_request(gitlab, tmp_path):
    status, file = ask(gitlab, "GET", "/repository/files/app%2Fvalues.yaml?ref=main")
    assert (status, base64.b64decode(file["content"])) == (200, b"tag: 1.0\n")
    assert change(gitlab, "tag: 1.1\n", file["last_commit_id"])[0] == 201
    wanted = {"source_branch": "update", "target_branch": "main", "title": "Update"}
    status, request = ask(gitlab, "POST", "/merge_requests", **wanted)
    assert (status, request["iid"], request["state"]) == (201, 1, "opened")
    assert ask(gitlab, "POST", "/merge_requests", **wanted)[0] == 409
    assert len(ask(gitlab, "GET", "/merge_requests?state=opened")[1]) == 1
    assert gitlab.read("app/values.yaml") == "tag: 1.0\n"
    gitlab.merge(1)
    assert ask(gitlab, "GET", "/merge_requests/1")[1]["state"] == "merged"
    clone = tmp_path / "clone"
    address = f"{gitlab.url}/group/project.git"
    subprocess.run(["git", "clone", "--quiet", address, str(clone)], check=True, timeout=30)
    assert (clone / "app/values.yaml").read_text() == "tag: 1.1\n"
    assert (clone / "other").read_text() == "x\n"


def test_what_gitlab_refuses(gitlab):
    assert ask(gitlab, "GET", "", token="wrong")[0] == 401
    assert ask(gitlab, "GET", "/repository/files/none?ref=main")[0] == 404
    assert ask(gitlab, "GET", "/merge_requests/1")[0] == 404
    assert change(gitlab, "tag: 2\n", "0" * 40)[0] == 400, "changed in the meantime"
    assert change(gitlab, "tag: 2\n", None)[0] == 201
    assert change(gitlab, "tag: 2\n", None)[0] == 400, "the branch exists"


def test_the_app_cannot_merge(gitlab):
    change(gitlab, "tag: 2\n", None)
    ask(gitlab, "POST", "/merge_requests", source_branch="update", target_branch="main", title="x")
    assert ask(gitlab, "PUT", "/merge_requests/1/merge")[0] == 405
    assert gitlab.read("app/values.yaml") == "tag: 1.0\n"
