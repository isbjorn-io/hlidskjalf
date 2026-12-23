# Contributing

Issues and pull requests are welcome. Please open an issue first for larger changes, so that we
can agree on the way before work is spent.

## Licence

There is no contributor agreement. A contribution is licensed like the part it changes:
`packages/core` under Apache-2.0, `packages/app` and `packaging` under GPL-3.0-only. Every source
file names its licence in its first lines (`SPDX-License-Identifier`). New files do the same.

## Before a pull request

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/pytest -q
```

The tests need no screen, no keyring, no servers and no network. They must not touch the
personal keyring, `~/.kube` or any real system.

## Rules of the code

- `packages/core` imports neither Qt nor the app. A test checks this.
- Every change on a server or in a cluster goes through plan, preflight, approval, execution and
  follow-up. The LLM explains and drafts. It never decides or runs anything.
- What could not be checked is shown, never counted as fine.
- Texts in the interface are written in English in the code, with `tr(...)`. Every text needs a
  German translation in `packages/app/src/hlidskjalf/german.py`. `test_i18n` lists what is
  missing or no longer used.
- No real hostnames, addresses, credentials or data of customers in code, tests, documentation
  or commit messages. Use `example.org`, `example.internal` and the documentation ranges of IP
  addresses.

The concept in `docs/concept.md` explains why the app works the way it does.
