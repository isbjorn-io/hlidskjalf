# SPDX-License-Identifier: Apache-2.0
"""Takes credentials out of text that comes from servers before it is stored or shown.

The passwords this app used are known and always found. Everything else is
recognised by typical patterns, so a password that a package script prints
without any label stays in the text.
"""

from __future__ import annotations

import re

from hlidskjalf_core.credentials import Credentials

HIDDEN = "•••"
# Replacing something shorter would mostly hit ordinary words, and give it away.
SHORTEST = 4

_PATTERNS = (
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S
        ),
        HIDDEN,
    ),
    # scheme://user:password@host, and tokens in the place of the user
    (re.compile(r"\b([a-z][a-z0-9+.-]*://)[^/\s@]+@", re.I), rf"\1{HIDDEN}@"),
    (re.compile(r"\b(authorization\s*:\s*(?:basic|bearer)\s+)\S+", re.I), rf"\1{HIDDEN}"),
    (
        re.compile(
            r"((?:pass(?:word|wd|phrase)|secret|token|api_?key|access_?key|private_?key)"
            # Not the package "passwd:amd64".
            r"(?!:(?:amd64|arm64|armhf|i386|ppc64el|riscv64|s390x|all|any)\b)"
            r"[\"']?\s*[=:]\s*)(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s\"',;]+)",
            re.I,
        ),
        rf"\1{HIDDEN}",
    ),
)


def clean(text: str, credentials: Credentials | None = None) -> str:
    known = (credentials.ssh, credentials.sudo) if credentials else ()
    # The longest first, in case one contains the other.
    for value in sorted((v for v in known if v and len(v) >= SHORTEST), key=len, reverse=True):
        text = text.replace(value, HIDDEN)
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text
