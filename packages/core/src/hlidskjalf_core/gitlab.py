# SPDX-License-Identifier: Apache-2.0
"""Reads open merge requests from GitLab, also self-hosted. Nothing here writes.

The token is sent as a header only and never appears in a message.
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


def open_merge_requests(access: Access, path: str) -> list[dict[str, Any]]:
    query = urllib.parse.urlencode({"state": "opened", "per_page": PER_PAGE})
    return _get(access, f"/projects/{_id(path)}/merge_requests?{query}")


def changes(access: Access, path: str, iid: int) -> list[dict[str, Any]]:
    """The changed files of a merge request, with their diffs."""
    query = urllib.parse.urlencode({"per_page": PER_PAGE})
    return _get(access, f"/projects/{_id(path)}/merge_requests/{iid}/diffs?{query}")


def _id(path: str) -> str:
    return urllib.parse.quote(path, safe="")


def _refused(status: int) -> GitLabError:
    if status == 401:
        return GitLabError("GitLab does not accept the token.")
    if status == 403:
        return GitLabError("The token has no right to read this project.")
    if status == 404:
        return GitLabError("GitLab does not know this project, or the token may not see it.")
    return GitLabError("GitLab answered with an error: {status}", status=status)


def _get(access: Access, part: str) -> Any:
    request = urllib.request.Request(
        f"{access.address}/api/v4{part}",
        headers={"PRIVATE-TOKEN": access.token, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(
            request, timeout=SECONDS, context=ssl.create_default_context()
        ) as answer:
            return json.load(answer)
    except urllib.error.HTTPError as exc:
        raise _refused(exc.code) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = str(getattr(exc, "reason", exc)).replace(access.token, "***")
        raise GitLabError("GitLab is not reachable: {reason}", reason=reason) from None
    except ValueError:
        raise GitLabError("The answer of GitLab is unreadable.") from None
