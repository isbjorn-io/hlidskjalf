# SPDX-License-Identifier: Apache-2.0
"""Asking the LLM of a workspace, with credentials taken out and every request recorded."""

from __future__ import annotations

import datetime as dt
import json
import time
from collections.abc import Iterable, Iterator

from hlidskjalf_core import redact
from hlidskjalf_core.credentials import LLM
from hlidskjalf_core.errors import LlmError
from hlidskjalf_core.llm.address import check, host_of, private
from hlidskjalf_core.llm.client import Client
from hlidskjalf_core.secrets import SecretStore
from hlidskjalf_core.storage import Database
from hlidskjalf_core.text import Text
from hlidskjalf_core.workspace import LlmSettings, Workspace

# A test of the connection: short, and it shows that the model answers at all.
_PING = [{"role": "user", "content": "Answer with the single word OK."}]


def token(workspace: Workspace, store: SecretStore) -> str | None:
    """The keyring is only opened if the workspace lists a token."""
    return store.get(workspace.id, LLM) if LLM in workspace.config.secrets else None


def known_secrets(workspace: Workspace, store: SecretStore) -> list[str]:
    """Every password and token of the workspace, also those inside logins."""
    found: list[str] = []
    for name in workspace.config.secrets:
        value = store.get(workspace.id, name)
        if value:
            found.append(value)
            found.extend(_inner(value))
    return [value for value in dict.fromkeys(found) if len(value) >= redact.SHORTEST]


def _inner(value: str) -> Iterator[str]:
    """Logins for registries and GitLab are stored as JSON."""
    try:
        data = json.loads(value)
    except ValueError:
        return
    if isinstance(data, dict):
        yield from (str(entry) for entry in data.values() if isinstance(entry, str) and entry)


def clean(text: str, secrets: Iterable[str]) -> str:
    """Known values first, the longest first in case one contains another, then patterns."""
    for value in sorted(secrets, key=len, reverse=True):
        text = text.replace(value, redact.HIDDEN)
    return redact.clean(text)


def quick(model: str, messages: list[dict[str, str]]) -> list[dict[str, str]]:
    """Qwen3 thinks before it answers unless told not to: minutes on a processor, and the
    facts it needs are in the request anyway. Its instruct models do not think at all."""
    name = model.lower()
    if not name.startswith("qwen3") or "instruct" in name or not messages:
        return messages
    first, *rest = messages
    if first["role"] != "system":
        return [{"role": "system", "content": "/no_think"}, *messages]
    return [{"role": "system", "content": first["content"] + " /no_think"}, *rest]


def test(settings: LlmSettings, secret: str | None) -> Text:
    """Whether the address answers, knows the model, and the model answers. Raises otherwise."""
    if not settings.url or not settings.model:
        raise LlmError("The LLM needs an address and a model.")
    address = check(settings.url)
    client = Client(address, secret, settings.timeout_seconds)
    try:
        models = client.models()
    except LlmError as exc:
        if exc.params.get("status") in (401, 403):
            raise
        models = []  # not every service lists its models; asking shows whether it works
    if models and settings.model not in models and f"{settings.model}:latest" not in models:
        raise LlmError(
            "The LLM does not offer the model {model}. It offers: {models}",
            model=settings.model,
            models=", ".join(models[:20]),
        )
    answer = client.chat(settings.model, _PING)
    seconds = round(answer.seconds, 1)
    if private(host_of(address)):
        return Text(
            "The LLM answered in {seconds} seconds with {model}.",
            seconds=seconds,
            model=answer.model,
        )
    return Text(
        "The LLM answered in {seconds} seconds with {model}. Requests leave this computer "
        "and the private network for {host}.",
        seconds=seconds,
        model=answer.model,
        host=host_of(address),
    )


def ask(
    workspace: Workspace,
    database: Database,
    store: SecretStore,
    task: str,
    messages: list[dict[str, str]],
) -> str:
    """The answer to `messages`. `task` names what it is for, as in "cve" or "report"."""
    settings = workspace.config.llm
    if not settings.enabled:
        raise LlmError("No LLM is switched on for this workspace.")
    if not settings.url or not settings.model:
        raise LlmError("The LLM needs an address and a model.")
    address = check(settings.url)
    secret = token(workspace, store)
    secrets = known_secrets(workspace, store)
    cleaned = [{"role": m["role"], "content": clean(m["content"], secrets)} for m in messages]
    cleaned = quick(settings.model, cleaned)
    entry = {
        "task": task,
        "address": address,
        "model": settings.model,
        "sent": sum(len(m["content"]) for m in cleaned),
    }
    started = time.monotonic()
    try:
        answer = Client(address, secret, settings.timeout_seconds).chat(settings.model, cleaned)
    except LlmError as exc:
        database.add_llm_request(
            _now(),
            **entry,
            received=0,
            seconds=round(time.monotonic() - started, 2),
            outcome="failed",
            problem=str(exc),
        )
        raise
    database.add_llm_request(
        _now(),
        **entry,
        received=len(answer.text),
        seconds=round(answer.seconds, 2),
        outcome="answered",
        problem="",
    )
    return answer.text


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)
