# Hlidskjalf

Desktop app for Linux with which one person manages Linux servers, Kubernetes clusters and later Windows servers in several environments. It needs no central server. The short command is `hlid`.

Status: workspaces can be created, opened and deleted, and servers can be entered, imported, queried, checked for known vulnerabilities and rated by fixed rules. There are also server details, a CVE list with a filter, a list of the areas that were not checked, a terminal and settings. Updates and blocks of kernel modules go through plan, preflight, approval and follow-up and are recorded in the protocol. There is an RPM for Fedora 43 and 44 and a DEB each for Ubuntu 24.04 and Debian 13, see [packaging/README.md](packaging/README.md).

- [Concept](docs/concept.md)
- [Implementation plan, step 1](docs/plan-step-1.md)
- [Implementation plan, step 2](docs/plan-step-2.md)
- [Implementation plan, step 3](docs/plan-step-3.md)
- [Implementation plan, step 4](docs/plan-step-4.md)

## Development

Python 3.12 or later is required. Ansible is installed along with it. For CVE matching, [Trivy](https://trivy.dev) must be in the search path. The tests do not need it.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt

.venv/bin/hlid                    # start the app
.venv/bin/pytest -q               # tests, no screen needed
.venv/bin/ruff check .            # Lint
.venv/bin/ruff format --check .   # formatting
```

The test against a real keyring runs only on request, in its own D-Bus session and without touching the personal keyring. It needs `dbus-run-session` and `gnome-keyring-daemon`:

```bash
packages/core/tests/with-keyring.sh .venv/bin/pytest -q packages/core/tests/test_keyring.py
```

Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md). Vulnerabilities: see [SECURITY.md](SECURITY.md).

## Licence

| Package | Licence |
|---|---|
| `packages/core` | [Apache 2.0](packages/core/LICENSE) |
| `packages/app` | [GPLv3](packages/app/LICENSE) |
