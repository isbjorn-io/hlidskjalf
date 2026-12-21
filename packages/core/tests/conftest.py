# SPDX-License-Identifier: Apache-2.0
import datetime as dt
import json
from pathlib import Path

import pytest
from hlidskjalf_core.collect import lifecycle
from hlidskjalf_core.collect.models import HostSnapshot
from hlidskjalf_core.collect.parse import parse_document
from hlidskjalf_core.registry import Registry

FIXTURE_DIR = Path(__file__).parent / "probes"

# Pinned so that "days until EOL" is a constant and not a slowly failing test.
TODAY = dt.date(2026, 8, 12)
NOW = dt.datetime(2026, 8, 12, 4, 0, tzinfo=dt.UTC)


def load_document(name: str) -> dict:
    return json.loads((FIXTURE_DIR / name).read_text())


@pytest.fixture
def documents() -> dict[str, dict]:
    return {path.stem: json.loads(path.read_text()) for path in sorted(FIXTURE_DIR.glob("*.json"))}


@pytest.fixture
def eol_table() -> lifecycle.EolTable:
    return lifecycle.load_table()


@pytest.fixture
def parse(eol_table):
    def _parse(name: str, **kwargs) -> HostSnapshot:
        kwargs.setdefault("table", eol_table)
        kwargs.setdefault("today", TODAY)
        return parse_document(load_document(name), **kwargs)

    return _parse


@pytest.fixture
def ubuntu(parse) -> HostSnapshot:
    return parse("ubuntu2404_full.json")


@pytest.fixture
def debian(parse) -> HostSnapshot:
    return parse("debian12_full.json")


@pytest.fixture
def rhel9(parse) -> HostSnapshot:
    return parse("rhel9_full.json")


@pytest.fixture
def rhel8_degraded(parse) -> HostSnapshot:
    return parse("rhel8_degraded.json")


@pytest.fixture
def centos7(parse) -> HostSnapshot:
    return parse("centos7_identity_only.json")


@pytest.fixture
def registry(tmp_path):
    return Registry(tmp_path / "data")


@pytest.fixture
def workspace(registry, tmp_path):
    return registry.create(tmp_path / "ws", "Beispiel", production=False)
