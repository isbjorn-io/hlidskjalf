# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path


def find(name: str) -> str | None:
    """Prefer the version next to our own Python, which is the one packages ship."""
    bundled = Path(sys.executable).parent / name
    return str(bundled) if os.access(bundled, os.X_OK) else shutil.which(name)
