# SPDX-License-Identifier: Apache-2.0
"""From which value on something is yellow or red. Set per workspace in workspace.yaml."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Level(StrEnum):
    RED = "red"
    YELLOW = "yellow"
    # Not checked or not known. Never the same as green.
    UNKNOWN = "unknown"
    GREEN = "green"
    # There is nothing to rate, for example no containers.
    NOTHING = "nothing"


# The first one that occurs is the overall result.
ORDER = tuple(Level)


class Limit(BaseModel):
    """High values are bad. Without a value the level is never reached."""

    model_config = ConfigDict(extra="forbid")

    yellow: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    red: float | None = Field(default=None, ge=0, allow_inf_nan=False)

    @model_validator(mode="after")
    def _in_order(self) -> Limit:
        if self.yellow is not None and self.red is not None and self.reached(self.yellow, self.red):
            if self.yellow != self.red:
                raise ValueError("red must be worse than yellow")
        return self

    def reached(self, value: float, limit: float) -> bool:
        return value >= limit

    def rate(self, value: float) -> tuple[Level, float | None]:
        """The level and the limit that decided it. For green that is the next one."""
        if self.red is not None and self.reached(value, self.red):
            return Level.RED, self.red
        if self.yellow is not None and self.reached(value, self.yellow):
            return Level.YELLOW, self.yellow
        return Level.GREEN, self.yellow if self.yellow is not None else self.red


class LowerLimit(Limit):
    """Low values are bad, for example days that are left."""

    def reached(self, value: float, limit: float) -> bool:
        return value < limit


def _rising(yellow: float | None, red: float | None) -> Any:
    return Field(default_factory=lambda: Limit(yellow=yellow, red=red))


def _falling(yellow: float | None, red: float | None) -> Any:
    return Field(default_factory=lambda: LowerLimit(yellow=yellow, red=red))


class Thresholds(BaseModel):
    """Unknown keys are errors: a mistyped limit must not silently have no effect."""

    model_config = ConfigDict(extra="forbid")

    # Space and inodes of the fullest file system.
    disk_percent: Limit = _rising(80, 90)
    memory_percent: Limit = _rising(90, 95)
    # Average of 15 minutes, divided by the number of processors.
    load_per_cpu: Limit = _rising(1, 2)
    failed_services: Limit = _rising(1, 3)
    # Days since the last start while a reboot is pending.
    reboot_days: Limit = _rising(0, 90)
    # Days until the distribution ends its support.
    support_days: LowerLimit = _falling(180, 0)
    backup_hours: Limit = _rising(26, 72)
    certificate_days: LowerLimit = _falling(21, 7)
    # Restarts of a container that was started within the last hour.
    container_restarts: Limit = _rising(3, 10)
    # Days since the last update while security updates are pending.
    update_days: Limit = _rising(0, 30)
    # Number of vulnerabilities, by what can be done about them.
    critical_cves_fixable: Limit = _rising(None, 1)
    critical_cves_unfixed: Limit = _rising(1, None)
    high_cves_fixable: Limit = _rising(1, None)
    exploited_cves: Limit = _rising(None, 1)

    # Good news expires: older data can still be yellow or red, but no longer green.
    data_hours: float = Field(default=24, gt=0, allow_inf_nan=False)
    package_data_hours: float = Field(default=48, gt=0, allow_inf_nan=False)
    cve_data_days: float = Field(default=3, gt=0, allow_inf_nan=False)

    @model_validator(mode="before")
    @classmethod
    def _keep_the_other_default(cls, data: Any) -> Any:
        """Changing only `red` must not switch off `yellow`."""
        if not isinstance(data, dict):
            return data
        merged = dict(data)
        for name, given in data.items():
            field = cls.model_fields.get(name)
            if field and field.default_factory and isinstance(given, dict):
                merged[name] = field.default_factory().model_dump() | dict(given)
        return merged
