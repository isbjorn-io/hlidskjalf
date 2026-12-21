# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class Text(BaseModel):
    """A sentence for the user. Template and parameters stay separate for translation."""

    template: str
    params: dict[str, Any] = Field(default_factory=dict)

    def __init__(self, template: str, **params: Any) -> None:
        # Also called by pydantic with the stored form.
        super().__init__(template=template, params=params.pop("params", None) or params)

    def __str__(self) -> str:
        return self.template.format(**{k: _plain(v) for k, v in self.params.items()})


def sentences(value: Any) -> list[Text] | None:
    """The sentences that a parameter consists of, None if it is an ordinary value."""
    values = value if isinstance(value, list) and value else [value]
    found = []
    for entry in values:
        if isinstance(entry, dict) and set(entry) == {"template", "params"}:
            entry = Text.model_validate(entry)  # as it comes from the database
        if not isinstance(entry, Text):
            return None
        found.append(entry)
    return found


def _plain(value: Any) -> Any:
    found = sentences(value)
    return value if found is None else "; ".join(str(entry) for entry in found)
