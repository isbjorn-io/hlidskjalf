# SPDX-License-Identifier: Apache-2.0
"""Which addresses an LLM may have.

Any service with an OpenAI-compatible API, local, self-hosted or in the cloud, at the
choice and on the responsibility of whoever sets up the workspace.
"""

from __future__ import annotations

import ipaddress
import socket
import urllib.parse

from hlidskjalf_core.errors import LlmError


def check(url: str) -> str:
    """The address without a trailing slash, or an error that says what is wrong with it.

    Plain HTTP only goes to this computer or a private network: the requests contain
    names and versions of servers.
    """
    parts = urllib.parse.urlsplit(url.strip())
    host = (parts.hostname or "").lower().rstrip(".")
    if parts.scheme not in ("http", "https") or not host:
        raise LlmError("The address of the LLM must start with http:// or https://.")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise LlmError("The address of the LLM must not contain a login, query or fragment.")
    if parts.scheme == "http" and not private(host):
        raise LlmError(
            "{host} is not on this computer or in a private network. Use https:// for it.",
            host=host,
        )
    return urllib.parse.urlunsplit(parts._replace(path=parts.path.rstrip("/")))


def host_of(url: str) -> str:
    return (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")


def private(host: str) -> bool:
    """Whether every address of the host is on this computer or in a private network."""
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            found = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except OSError:
            return False
        addresses = {ipaddress.ip_address(entry[4][0].split("%")[0]) for entry in found}
    return bool(addresses) and all(
        a.is_loopback or a.is_private or a.is_link_local for a in addresses
    )
