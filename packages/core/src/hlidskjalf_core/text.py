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
        return self.template.format(**self.params)
