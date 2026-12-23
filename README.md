# Hlidskjalf

Desktop-App für Linux, mit der eine Person Linux-Server, Kubernetes-Cluster und später Windows-Server mehrerer Umgebungen verwaltet. Einen zentralen Server braucht sie nicht. Der Kurzbefehl ist `hlid`.

Stand: Arbeitsbereiche lassen sich anlegen, öffnen und löschen, Server eintragen, importieren, abfragen, auf bekannte Schwachstellen prüfen und nach festen Regeln bewerten. Dazu gibt es Serverdetails, eine CVE-Liste mit Filter, eine Liste der nicht geprüften Bereiche, ein Terminal und Einstellungen. Updates und Sperren von Kernel-Modulen laufen über Plan, Vorprüfung, Freigabe und Nachprüfung und stehen im Protokoll. Für Fedora 43 und 44 gibt es ein RPM, für Ubuntu 24.04 und Debian 13 je ein DEB, siehe [packaging/README.md](packaging/README.md).

- [Konzept](docs/konzept.md)
- [Umsetzungsplan Schritt 1](docs/plan-schritt-1.md)
- [Umsetzungsplan Schritt 2](docs/plan-schritt-2.md)
- [Umsetzungsplan Schritt 3](docs/plan-schritt-3.md)
- [Implementation plan, step 4](docs/plan-step-4.md)

## Entwicklung

Nötig ist Python ab 3.12. Ansible wird mit installiert. Für den CVE-Abgleich muss [Trivy](https://trivy.dev) im Suchpfad liegen, die Tests brauchen es nicht.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt

.venv/bin/hlid                    # App starten
.venv/bin/pytest -q               # Tests, ohne Bildschirm
.venv/bin/ruff check .            # Lint
.venv/bin/ruff format --check .   # Formatierung
```

Der Test gegen einen echten Schlüsselbund läuft nur auf Wunsch, in einer eigenen D-Bus-Sitzung und ohne den persönlichen Schlüsselbund zu berühren. Er braucht `dbus-run-session` und `gnome-keyring-daemon`:

```bash
packages/core/tests/with-keyring.sh .venv/bin/pytest -q packages/core/tests/test_keyring.py
```

## Lizenz

| Paket | Lizenz |
|---|---|
| `packages/core` | [Apache 2.0](packages/core/LICENSE) |
| `packages/app` | [GPLv3](packages/app/LICENSE) |
