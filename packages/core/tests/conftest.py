# SPDX-License-Identifier: Apache-2.0
import pytest
from hlidskjalf_core.registry import Registry


@pytest.fixture
def registry(tmp_path):
    return Registry(tmp_path / "data")


@pytest.fixture
def workspace(registry, tmp_path):
    return registry.create(tmp_path / "ws", "Beispiel", production=False)
