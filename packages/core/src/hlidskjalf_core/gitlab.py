# SPDX-License-Identifier: Apache-2.0
"""Talks to GitLab, also self-hosted. The token is sent as a header only.

Reading needs the scope read_api. Writing is limited to what a plan needs: a
branch with one commit, and a merge request. Merging is not offered at all,
that stays with the user in GitLab.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from hlidskjalf_core.errors import GitLabError

SECONDS = 15
# More open merge requests in one project are not read.
PER_PAGE = 100


@dataclass(frozen=True)
class Access:
    # For example https://gitlab.example.com
    address: str
    token: str = field(repr=False)


def address_of(host: str, address: str = "") -> str:
    """The address of the API. Usually the same host as in the URL of the repository."""
    return (address or f"https://{host}").rstrip("/")


def project(access: Access, path: str) -> dict[str, Any]:
    return _get(access, f"/projects/{_id(path)}")


def file(access: Access, path: str, name: str, ref: str) -> dict[str, Any]:
    """Content (base64), commit_id and last_commit_id of one file on a branch."""
    query = urllib.parse.urlencode({"ref": ref})
    return _get(access, f"/projects/{_id(path)}/repository/files/{_id(name)}?{query}")


def tree(access: Access, path: str, folder: str, ref: str) -> list[dict[str, Any]]:
    """The files below a folder, at most PER_PAGE."""
    query = {"ref": ref, "recursive": "true", "per_page": PER_PAGE}
    if folder:
        query["path"] = folder
    return _get(access, f"/projects/{_id(path)}/repository/tree?{urllib.parse.urlencode(query)}")


def branch_exists(access: Access, path: str, name: str) -> bool:
    try:
        _get(access, f"/projects/{_id(path)}/repository/branches/{_id(name)}")
    except GitLabError as exc:
        if exc.params.get("status") == 404:
            return False
        raise
    return True


def scopes(access: Access) -> list[str] | None:
    """What the token may do. None if this GitLab does not say."""
    try:
        return list(_get(access, "/personal_access_tokens/self").get("scopes", []))
    except GitLabError as exc:
        if exc.params.get("status") == 404:
            return None
        raise


def merge_request(access: Access, path: str, iid: int) -> dict[str, Any]:
    return _get(access, f"/projects/{_id(path)}/merge_requests/{iid}")


def commit(access: Access, path: str, body: dict[str, Any]) -> dict[str, Any]:
    """A new branch with one commit. GitLab refuses it if the file changed meanwhile."""
    return _send(access, f"/projects/{_id(path)}/repository/commits", body)


def open_merge_request(access: Access, path: str, body: dict[str, Any]) -> dict[str, Any]:
    return _send(access, f"/projects/{_id(path)}/merge_requests", body)


def open_merge_requests(access: Access, path: str) -> list[dict[str, Any]]:
    query = urllib.parse.urlencode({"state": "opened", "per_page": PER_PAGE})
    return _get(access, f"/projects/{_id(path)}/merge_requests?{query}")


def changes(access: Access, path: str, iid: int) -> list[dict[str, Any]]:
    """The changed files of a merge request, with their diffs."""
    query = urllib.parse.urlencode({"per_page": PER_PAGE})
    return _get(access, f"/projects/{_id(path)}/merge_requests/{iid}/diffs?{query}")


def _id(path: str) -> str:
    return urllib.parse.quote(path, safe="")


def _refused(status: int, message: str = "") -> GitLabError:
    if status in (400, 409) and message:
        return GitLabError("GitLab refused it: {reason}", reason=message, status=status)
    if status == 401:
        return GitLabError("GitLab does not accept the token.", status=status)
    if status == 403:
        return GitLabError("The token has no right to read this project.", status=status)
    if status == 404:
        return GitLabError(
            "GitLab does not know this project, or the token may not see it.", status=status
        )
    return GitLabError("GitLab answered with an error: {status}", status=status)


def _message(error: urllib.error.HTTPError) -> str:
    try:
        found = json.loads(error.read() or b"{}").get("message", "")
    except (ValueError, OSError, AttributeError):
        return ""
    return found if isinstance(found, str) else json.dumps(found)[:300]


def _get(access: Access, part: str) -> Any:
    return _ask(access, part, None)


def _send(access: Access, part: str, body: dict[str, Any]) -> Any:
    return _ask(access, part, json.dumps(body).encode())


def _ask(access: Access, part: str, body: bytes | None) -> Any:
    headers = {"PRIVATE-TOKEN": access.token, "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        f"{access.address}/api/v4{part}",
        data=body,
        headers=headers,
        method="GET" if body is None else "POST",
    )
    try:
        with urllib.request.urlopen(
            request, timeout=SECONDS, context=ssl.create_default_context()
        ) as answer:
            return json.load(answer)
    except urllib.error.HTTPError as exc:
        raise _refused(exc.code, _message(exc).replace(access.token, "***")) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = str(getattr(exc, "reason", exc)).replace(access.token, "***")
        raise GitLabError("GitLab is not reachable: {reason}", reason=reason) from None
    except ValueError:
        raise GitLabError("The answer of GitLab is unreadable.") from None
