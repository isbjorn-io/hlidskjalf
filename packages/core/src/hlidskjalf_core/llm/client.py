# SPDX-License-Identifier: Apache-2.0
"""Requests to an OpenAI-compatible API, as offered by Ollama, llama.cpp, vLLM or LocalAI."""

from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from hlidskjalf_core.errors import LlmError

# Models that think aloud put it between these tags. Only the answer counts.
_THINKING = re.compile(r"<think>.*?(?:</think>|\Z)", re.S)
# A proxy from the environment would send the texts somewhere else than the address.
_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ssl.create_default_context()),
)


@dataclass(frozen=True)
class Answer:
    text: str
    model: str
    seconds: float


class Client:
    def __init__(self, address: str, token: str | None, timeout: float) -> None:
        self.address, self.token, self.timeout = address, token or "", timeout

    def models(self) -> list[str]:
        found = self._ask("/models", None)
        try:
            return sorted(str(entry["id"]) for entry in found["data"])
        except (KeyError, TypeError) as exc:
            raise LlmError("The answer of the LLM is unreadable.") from exc

    def chat(self, model: str, messages: list[dict[str, str]]) -> Answer:
        # No temperature: some services refuse every value but their default.
        body = {"model": model, "messages": messages, "stream": False}
        started = time.monotonic()
        found = self._ask("/chat/completions", body)
        try:
            text = found["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError) as exc:
            raise LlmError("The answer of the LLM is unreadable.") from exc
        text = _THINKING.sub("", str(text)).strip()
        if not text:
            raise LlmError("The LLM gave an empty answer.")
        return Answer(text, str(found.get("model") or model), time.monotonic() - started)

    def _ask(self, part: str, body: dict[str, Any] | None) -> Any:
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            self.address + part,
            data=None if body is None else json.dumps(body).encode(),
            headers=headers,
            method="GET" if body is None else "POST",
        )
        try:
            with _OPENER.open(request, timeout=self.timeout) as answer:
                return json.load(answer)
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise LlmError("The LLM refused the token ({status}).", status=exc.code) from None
            if exc.code == 404:
                raise LlmError(
                    "The LLM does not know this address or model (404). The address usually "
                    "ends with /v1."
                ) from None
            raise LlmError("The LLM answered with an error: {status}", status=exc.code) from None
        except TimeoutError:
            raise LlmError(
                "The LLM did not answer within {seconds} seconds.", seconds=int(self.timeout)
            ) from None
        except (urllib.error.URLError, OSError) as exc:
            reason = str(getattr(exc, "reason", exc))
            if self.token:
                reason = reason.replace(self.token, "•••")
            if "timed out" in reason:
                raise LlmError(
                    "The LLM did not answer within {seconds} seconds.", seconds=int(self.timeout)
                ) from None
            raise LlmError("The LLM is not reachable: {reason}", reason=reason) from None
        except ValueError:
            raise LlmError("The answer of the LLM is unreadable.") from None
