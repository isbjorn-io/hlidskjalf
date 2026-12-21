# SPDX-License-Identifier: Apache-2.0
"""Reduces the output of Trivy to what is used here, from 40 MB to 3 MB.

Runs as a process of its own: Python cannot do anything else while it reads JSON,
so a user interface in the same process would stop.
"""

from __future__ import annotations

import json
import sys

_PACKAGE = ("Name", "SrcName")
_FINDING = ("VulnerabilityID", "PkgName", "InstalledVersion", "FixedVersion", "Severity")
_FINDING += ("Status", "CVSS", "Title", "PrimaryURL")


def shorten(report: dict) -> dict:
    def only(entry: dict, keys: tuple[str, ...]) -> dict:
        return {key: entry[key] for key in keys if key in entry}

    return {
        "Results": [
            {
                "Class": result.get("Class"),
                "Packages": [only(entry, _PACKAGE) for entry in result.get("Packages") or []],
                "Vulnerabilities": [
                    only(entry, _FINDING) for entry in result.get("Vulnerabilities") or []
                ],
            }
            for result in report.get("Results") or []
        ]
    }


if __name__ == "__main__":
    json.dump(shorten(json.load(sys.stdin)), sys.stdout)
