# Umsetzungsplan Schritt 1: Linux, nur lesend

## Ergebnis

Ein RPM für Fedora. Nach der Installation legt man einen Arbeitsbereich an, sieht den Zustand seiner Linux-Server und Container, bekommt eine priorisierte CVE-Liste und öffnet ein SSH-Terminal. Die Abfragen verändern auf den Servern nichts. Im Terminal kann der Nutzer selbstverständlich alles tun.

## Vorhandene Bausteine

| Baustein | Verwendung |
|---|---|
| Heimdall: `heimdall_probe.py` und Kontrakt mit 20 Blöcken | Datenerfassung für die Gesundheit, Python 3.6 auf dem Zielsystem genügt |
| Heimdall: `transport/`, `snapshot/models.py`, `collectors/parse.py`, `collectors/lifecycle.py` | Anbindung an Ansible, Datenmodell, Supportende |
| Yggdrasil: `assessment/rules.py`, `schemas.py` | Vorbild für den Regelkatalog |
| `cve-triage.py` | Deduplizierung, Rangfolge, Vollständigkeitsprüfung |

Noch nicht vorhanden sind Linux-Regeln, Container-Bestand, Backup-Alter und Paketdatenbanken für den Abgleich.

## Technischer Vorabtest (2026-12-21)

Geprüft mit Trivy 0.69.3, jeweils `trivy rootfs` auf einem Ordner mit wenigen kopierten Dateien gegen den vollen Scan des Container-Images. Verglichen wurden nur OS-Pakete.

| System | Kopierte Dateien | Funde | Voller Scan | Abweichung |
|---|---|---|---|---|
| Ubuntu 24.04 | `/etc/lsb-release`, `/usr/lib/os-release`, `/var/lib/dpkg/status` | 51 | 51 | 0 |
| Debian 12.5 | `/etc/debian_version`, `/usr/lib/os-release`, `/var/lib/dpkg/status` | 366 | 366 | 0 |
| AlmaLinux 9.4 | `/etc/redhat-release`, `/usr/lib/os-release`, `/var/lib/rpm/rpmdb.sqlite` | 600 | 600 | 0 |
| Fedora 44 | wie Alma, Datenbank unter `/usr/lib/sysimage/rpm` | 0 | nicht geprüft | Trivy meldet „Unsupported os“ |

Folgen für den Plan:

- Der gewählte Weg funktioniert für Ubuntu, Debian und die RHEL-Familie.
- Fehlt `/etc/lsb-release`, erkennt Trivy Ubuntu nicht, endet aber mit Exit-Code 0 und null Funden. Ein leeres Ergebnis ist deshalb nur gültig, wenn Betriebssystem und Pakete erkannt wurden.
- Fedora braucht einen eigenen Weg über `dnf updateinfo`. Das zeigt nur CVEs, für die es schon ein Update gibt. Die App muss diese Einschränkung nennen.
- Eine RPM-Datenbank kann groß sein, auf einem Desktop mit 3.906 Paketen 271 MB. Sie wird komprimiert und nur nach Änderungen übertragen.

Noch offen: Kernel-Pakete auf echten Servern (Container haben keine), ältere RPM-Datenbanken (Berkeley DB) und eine konsistente Kopie, während auf dem Server Pakete installiert werden.

## Aufbau des Repositories

```text
packages/core/     hlidskjalf_core, Apache 2.0, ohne Qt und ohne Ansible-Import
packages/app/      hlidskjalf, GPLv3, PySide6
ansible/           Playbooks und Probe
packaging/         RPM, später DEB
tests/
```

Python ab 3.12, wie von Heimdall vorgegeben.

## Arbeitspakete

### 1. Grundgerüst

Repository-Struktur, Lizenztexte, Lint, Tests und GitLab-CI. `hlid` öffnet ein leeres Fenster.

Fertig, wenn CI grün ist und ein Test sicherstellt, dass der Kern weder Qt noch Ansible importiert.

### 2. Arbeitsbereiche und Zugangsdaten

Anlegen, Öffnen und Löschen. Server von Hand, aus `~/.ssh/config` oder aus einem vorhandenen Inventar. Schlüsselbund-Zugriff hinter einer Schnittstelle, SQLite mit Migrationen und Aufbewahrungsfrist.

Fertig, wenn `ansible-inventory` das erzeugte Inventar unverändert liest, Kommentare beim Speichern erhalten bleiben und kein Geheimnis im Ordner landet.

### 3. Datenerfassung

Heimdalls Probe und Transport in den Kern übernehmen und um Container, Backup-Alter und Paketdatenbank ergänzen. Abfragen laufen im Hintergrund, begrenzt parallel und abbrechbar.

Fertig, wenn Ubuntu, Debian und Alma auf Test-VMs vollständige Daten liefern und unerreichbare Server mit Grund erscheinen.

### 4. CVE-Abgleich

Trivy mit eigenem Datenbank-Cache, Fedora über `dnf updateinfo`, Images per Digest, dazu KEV und EPSS. Rangfolge und Vollständigkeitsprüfung aus `cve-triage.py`. Neue CVEs werden gegen den gespeicherten Bestand geprüft, ohne die Server zu kontaktieren.

Fertig, wenn der Abgleich auf jeder Test-VM denselben Befund liefert wie ein Scan direkt auf ihr, einschließlich Kernel, und jede Lücke mit Grund aufgeführt ist.

### 5. Bewertung

Regeln für alle Werte aus dem Konzept, jeweils mit Grund und Schwelle. Schwellen sind pro Arbeitsbereich einstellbar.

Fertig, wenn jede Regel Tests für grün, gelb, rot und unbekannt hat.

### 6. Oberfläche

Übersicht mit Ampeln, Serverdetails, CVE-Liste mit Filter, Bereich „Nicht geprüft“, Terminal und Einstellungen. Der aktive Arbeitsbereich ist immer sichtbar, produktive sind farblich markiert. Deutsch und Englisch.

Fertig, wenn die Oberfläche während einer Abfrage von 20 Servern bedienbar bleibt und unter KDE und GNOME mit Wayland läuft.

### 7. RPM

Paket mit eigener Python-Umgebung, Qt, Ansible und Trivy in festen Versionen. Lizenzhinweise der mitgelieferten Programme liegen bei.

Fertig, wenn es sich auf einem frischen Fedora ohne weitere Schritte installieren und starten lässt.

## Reihenfolge

1 und 2 zuerst, danach 3. Die Pakete 4 und 5 bauen beide auf 3 auf und sind voneinander unabhängig. 6 wächst ab Paket 2 mit, 7 schließt ab.

Vor Paket 3 werden die offenen Punkte aus dem Vorabtest auf VMs geklärt. Scheitert der Kernel-Abgleich, muss der Weg für den CVE-Abgleich neu entschieden werden, denn die Abnahme von Version 1 hängt daran.

## Tests

- Unit-Tests mit aufgezeichneten Probe-Dokumenten, ohne Netz und ohne Server
- Integrationstests auf Wegwerf-VMs mit Ubuntu 24.04, Debian 13 und AlmaLinux 9
- Nachweis, dass nur gelesen wird: Dateilisten und Paketstand vor und nach der Abfrage vergleichen
- danach eigene Systeme, erst zum Schluss Kundensysteme

## Grenzen von Schritt 1

- Software außerhalb der Paketverwaltung wird nicht erkannt, auch keine Programme mit eingebauten Bibliotheken.
- Sehr alte Systeme ohne nutzbares Python 3 liefern nur Grunddaten.
- Ohne root oder passende sudo-Rechte fehlen einzelne Werte, etwa die sshd-Konfiguration. Die App nennt das fehlende Recht.
- Private Images lassen sich nur mit hinterlegten Registry-Zugangsdaten prüfen.
