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

### Kernel auf echten VMs

Geprüft am selben Tag auf VMs aus den offiziellen Cloud-Images: lokaler Abgleich mit Dateien, die ein Benutzer ohne besondere Rechte kopiert hat, gegen einen Trivy-Lauf direkt auf der VM.

| System | Kernel | Funde lokal | Funde auf der VM | Abweichung |
|---|---|---|---|---|
| Ubuntu 24.04.5 | 6.8.0-155 | 18.717 | 18.717 | 0 |
| Ubuntu 24.04.5, zweiter Kernel 6.8.0-31 | 6.8.0-155 | 31.160 | 31.160 | 0 |
| Debian 13.8 | 6.12.122 | 1.053 | 1.053 | 0 |
| AlmaLinux 9.9 | 5.14.0-741.27.1 | 1.335 | 1.335 | 0 |

AlmaLinux 8.10 mit dem älteren RPM-Format stimmt als Container ebenfalls überein (83 Funde). CentOS 7 wird gelesen (1.842 Funde), ein Vergleichslauf fehlt.

Gleiche Ergebnisse heißen nicht, dass sie vollständig sind. Daraus folgen feste Vorgaben für die Pakete 3 und 4:

1. **Debian-Kernel:** Trivy findet dort keine einzige Kernel-Lücke, auch nicht direkt auf der VM, weil das Kernelpaket den Quellnamen `linux-signed-amd64` trägt. Wird er in der lokalen Kopie durch `linux` ersetzt, erscheinen 402 Funde. Mit einer testweise auf 6.12.100-1 gesetzten Version wird auch CVE-2026-145930 mit Fix in 6.12.122-1 gemeldet.
2. **AlmaLinux:** Die Daten enthalten nur Lücken, für die es schon ein Update gibt. CVE-2026-145930 fehlt deshalb. Dieselben Pakete gegen die Daten von Red Hat geprüft ergeben „betroffen, kein Fix“. Für Rocky ist das nicht geprüft.
   Entscheidung: Bei AlmaLinux und Rocky läuft ein zweiter Abgleich gegen die Red-Hat-Daten. Was nur dort auftaucht, steht getrennt als „laut Red Hat betroffen, noch kein Fix“ und gilt als Hinweis, weil beide eigene Pakete bauen.
3. **Mehrere Kernel:** Trivy bewertet jeden installierten Kernel und jedes Kernel-Teilpaket einzeln. Gezählt wird nur der laufende Kernel laut `uname -r`, je CVE einmal. Im Ubuntu-Test werden so aus 30.713 Kernel-Zeilen 2.610. Ist ein neuerer Kernel installiert, aber nicht gestartet, meldet die App „Neustart nötig“.
4. **RPM-Datenbank:** `rpmdb.sqlite` und `rpmdb.sqlite-wal` werden zusammen kopiert. Trivy wertet die zweite Datei nicht aus, sie muss vorher lokal eingearbeitet werden. 60 Kopien während einer laufenden Installation waren alle konsistent. Ohne die zweite Datei fehlten bis zu 68 von 458 Paketen.
   Inzwischen überholt: Statt der Datenbank überträgt die App die Paketliste, die `rpm` auf dem Server ausgibt, gepackt etwa 8 statt 7.000 bis 11.000 KB. Als Stückliste (CycloneDX) an Trivy übergeben liefert sie dieselben Funde wie die Datenbank: AlmaLinux 9 (1.335), AlmaLinux 8 (83) und CentOS 7 (1.842), jeweils ohne Abweichung. Auf RPM-Systemen mit Modulen ist das noch nicht geprüft.
5. **Trivy im Paket:** Mitgeliefert wird das statisch gebaute Trivy des Herstellers. Die Datenbank belegt entpackt 2 GB.

Die Übertragung blieb mit 88 KB (Debian), 172 KB (Ubuntu) und 7 bis 11 MB (AlmaLinux) klein.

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

Umgesetzt mit diesen Festlegungen:

- Ohne sudo-Passwort läuft die Abfrage aus dem Arbeitsspeicher des Servers. Mit sudo-Passwort läuft sie als root und liegt kurz als Datei unter `/tmp`, weil sudo sonst bei jeder Abfrage das ganze Skript protokolliert.
- Eine `become`-Einstellung im Inventar gilt für Abfragen nicht, solange kein sudo-Passwort hinterlegt ist.
- Zugangsdaten gelten für einen Server, eine Gruppe oder alle. In `workspace.yaml` steht nur der Name, etwa `sudo:group:web`.
- Nach abgelehnter Anmeldung oder falschem sudo-Passwort fragt die App den Server nur noch auf Knopfdruck ab, damit kein Konto und keine Adresse gesperrt wird.
- Backup-Orte stehen im Inventar in der Variablen `hlid_backup_paths`. Bekannte Backup-Timer findet die App selbst.
- Von Containern werden Umgebungsvariablen, Befehle und Ausgaben nicht abgefragt, weil dort oft Passwörter stehen. Container einzelner Benutzer (rootless Podman) fehlen.
- Protokolle und weltweit beschreibbare Dateien fragt die App im 15-Minuten-Takt nicht ab, weil das teuer ist.
- Einzelwerte bleiben sieben Tage, danach der letzte Wert jedes Tages bis zur Aufbewahrungsfrist.

Nachweis auf den drei VMs, Dateilisten vor und nach Abfragen als einfacher Benutzer, mit freiem sudo und mit sudo-Passwort: Paketstand gleich, keine Konfiguration geändert. Es bleiben die Spuren einer normalen SSH-Anmeldung und von sudo (Protokolle, Zeitstempel), der letzte Zugriff auf Sperrdateien von `ufw` und `dnf` sowie auf die Begleitdateien der RPM-Datenbank. Die Zeitabfrage startet kurz den Dienst `systemd-timedated`.

### 4. CVE-Abgleich

Trivy mit eigenem Datenbank-Cache, Fedora über `dnf updateinfo`, Images per Digest, dazu KEV und EPSS. Rangfolge und Vollständigkeitsprüfung aus `cve-triage.py`. Neue CVEs werden gegen den gespeicherten Bestand geprüft, ohne die Server zu kontaktieren.

Fertig, wenn der Abgleich auf jeder Test-VM mindestens die Funde eines Scans direkt auf ihr liefert, die Vorgaben aus dem Vorabtest als Tests hinterlegt sind (vor allem der Debian-Kernel) und jede Lücke mit Grund aufgeführt ist.

Umgesetzt mit diesen Festlegungen:

- „CVEs prüfen“ lädt die Trivy-Datenbank, KEV, EPSS und die Inhalte der verwendeten Images. Nach jeder Abfrage gleicht die App selbst ab, sobald die Datenbank einmal da ist. Dann hält sie Datenbank und Listen täglich aktuell, lädt aber keine Images.
- Images untersucht der eigene Rechner, nicht der Server. Die App merkt sich je Digest eine Stückliste und prüft später nur noch diese. Für private Images gilt die Anmeldung aus `~/.docker/config.json`.
- Trivy läuft ohne Telemetrie und Versionsprüfung und ohne die persönlichen Trivy-Einstellungen des Nutzers. An fremde Dienste gehen keine Serverdaten. Registries erfahren, welche Images abgerufen werden.
- Ist ein Server nicht erreichbar, zählt sein letzter bekannter Stand.
- Rangfolge: bekannte Ausnutzung (KEV), Schweregrad, verfügbares Update, EPSS, CVSS. Hinweise nach den Daten von Red Hat stehen am Ende und zählen nicht mit.
- Ein Eintrag steht für eine CVE je Quellpaket. Beim Kernel zählt nur der laufende, ein bereits installierter Fix erscheint als „nach einem Neustart behoben“.
- Als Lücke gemeldet werden unter anderem fehlende Paketlisten, nicht unterstützte Systeme (auch CentOS Stream), abgelaufene Versionen, selbst gebaute Kernel und Images, nicht abrufbare Images, unsichtbare Container und veraltete Daten.
- Ergebnisse werden nur in der letzten Fassung gespeichert.

Vergleich vom 2026-12-21 mit einem Trivy-Lauf direkt auf den VMs, gezählt als Paare aus CVE und Paket:

| System | Auf der VM | In der App | Nur auf der VM | Nur in der App |
|---|---|---|---|---|
| Ubuntu 24.04 | 18.717 | 3.057 | 15.660 | 0 |
| Debian 13 | 1.053 | 1.455 | 0 | 402 |
| AlmaLinux 9 | 1.335 | 313 | 1.022 | 0 |

„Nur auf der VM“ sind ausschließlich Kernel-Teilpakete wie Header und Werkzeuge. Jede dieser CVEs steht in der App einmal beim laufenden Kernel, es fehlt also keine. Die 402 bei Debian sind die Kernel-Lücken, die Trivy dort sonst nicht findet. CVE-2026-145930 erscheint auf Ubuntu als betroffen und auf AlmaLinux als Hinweis nach den Daten von Red Hat.

Noch nicht geprüft: RPM-Systeme mit Modulen, Oracle Linux, ein echtes Rocky Linux und private Images mit Anmeldung.

### 5. Bewertung

Regeln für alle Werte aus dem Konzept, jeweils mit Grund und Schwelle. Schwellen sind pro Arbeitsbereich einstellbar.

Fertig, wenn jede Regel Tests für grün, gelb, rot und unbekannt hat.

Umgesetzt sind zwölf Regeln. Die Vorgaben lassen sich je Arbeitsbereich in `workspace.yaml` ändern:

| Regel | Schlüssel | Gelb | Rot |
|---|---|---|---|
| Speicherplatz und Inodes in Prozent | `disk_percent` | ab 80 | ab 90 |
| Arbeitsspeicher in Prozent | `memory_percent` | ab 90 | ab 95 |
| Last je Prozessor, Mittel über 15 Minuten | `load_per_cpu` | ab 1 | ab 2 |
| fehlgeschlagene oder ständig neu startende Dienste | `failed_services` | ab 1 | ab 3 |
| ausstehender Neustart, Tage seit dem letzten Start | `reboot_days` | sofort | ab 90 |
| Supportende in Tagen | `support_days` | unter 180 | abgelaufen |
| Alter des Backups in Stunden | `backup_hours` | ab 26 | ab 72 |
| Restlaufzeit von Zertifikaten in Tagen | `certificate_days` | unter 21 | unter 7 |
| Neustarts eines in der letzten Stunde gestarteten Containers | `container_restarts` | ab 3 | ab 10 |
| ausstehende Sicherheitsupdates, Tage seit dem letzten Update | `update_days` | sofort | ab 30 |
| ausgenutzte CVEs (KEV) | `exploited_cves` | – | ab 1 |
| kritische CVEs mit verfügbarem Fix | `critical_cves_fixable` | – | ab 1 |
| kritische CVEs ohne Update | `critical_cves_unfixed` | ab 1 | – |
| hohe CVEs mit verfügbarem Fix | `high_cves_fixable` | ab 1 | – |

```yaml
thresholds:
  disk_percent: {red: 95}      # Gelb bleibt bei 80
  backup_hours: {yellow: 170, red: 200}
  update_days: {red: null}     # nie rot
```

Ohne Schwelle gelten:

- Rot: Server antwortet nicht, Backup fehlt, ist leer oder fehlgeschlagen, Container startet ständig neu oder meldet „unhealthy“.
- Gelb: Container ist gestoppt, obwohl er laufen soll, oder endete mit einem Fehler. Ein Dateisystem ist nur lesbar eingehängt. Die Abfrage scheiterte auf dem Server.
- Unbekannt: Anmeldung abgelehnt, Hostschlüssel fremd, Name nicht auflösbar. Das sagt nichts über den Zustand des Servers.

Weitere Festlegungen:

- Das Gesamtergebnis ist das schlechteste Einzelergebnis in der Reihenfolge rot, gelb, unbekannt, grün. Was nicht prüfbar war, verhindert also grün.
- Gute Nachrichten veralten: Nach 24 Stunden (`data_hours`), bei Paketdaten nach 48 Stunden (`package_data_hours`) und bei Schwachstellendaten nach drei Tagen (`cve_data_days`) wird aus grün unbekannt. Gelb und rot bleiben.
- Unter Debian fehlt der Hinweis auf einen nötigen Neustart je nach installierten Paketen. Die App vergleicht deshalb zusätzlich den laufenden mit dem neuesten installierten Kernel.
- Zertifikate sucht die App unter `/etc/ssl`, `/etc/pki` und bei Let's Encrypt. Mitgelieferte Zertifizierungsstellen und abgelöste Let's-Encrypt-Zertifikate zählen nicht. Zertifikate an anderen Orten, etwa unter `/etc/nginx`, findet sie nicht. Den Ordner `/etc/pki/rsyslog` meldet sie nicht als gesperrt, weil er normalerweise leer ist.
- Dringende CVEs, die nur in den Daten von Red Hat stehen, ergeben unbekannt.

Noch offen: Regel für aktive Workarounds (kommt mit Schritt 2).

### 6. Oberfläche

Übersicht mit Ampeln, Serverdetails, CVE-Liste mit Filter, Bereich „Nicht geprüft“, Terminal und Einstellungen. Der aktive Arbeitsbereich ist immer sichtbar, produktive sind farblich markiert. Deutsch und Englisch.

Fertig, wenn die Oberfläche während einer Abfrage von 20 Servern bedienbar bleibt und unter KDE und GNOME mit Wayland läuft.

Festlegungen:

- Der Kopf mit Name und Kennzeichnung steht über allen Reitern, auch über einem Terminal. Bei produktiven Arbeitsbereichen hat er einen roten Rahmen.
- „Von außen erreichbar“ steht als `hlid_exposed` im Inventar. Solche Server stehen in der CVE-Liste bei gleichem Schweregrad oben. Die Ampel ändert sich dadurch nicht.
- Hinweise von Red Hat für AlmaLinux und Rocky Linux sind in der CVE-Liste zuerst ausgeblendet.
- Das Terminal startet das normale `ssh` mit den Verbindungsdaten aus dem Inventar. Hinterlegte Kennwörter gibt es nicht weiter, `ssh` fragt danach. Vorlagen in den Verbindungsdaten wertet es nicht aus und meldet das.
- Ein Terminal mit laufender Verbindung schließt erst nach Rückfrage.
- Einstellungen stehen in `workspace.yaml`. Von den Schwellen werden nur die abweichenden geschrieben.
- Die Ausgabe von Trivy kürzt ein eigener Prozess, weil Python beim Lesen großer JSON-Dateien die Oberfläche anhält.

Geprüft mit 20 Einträgen, die auf drei virtuelle Maschinen zeigen: Während der Abfrage stand die Oberfläche höchstens 25 ms still, während des CVE-Abgleichs höchstens 0,3 s und einmalig bis zu 0,7 s beim Öffnen des ersten Terminals. KDE und GNOME liefen dabei als eigene Wayland-Sitzung ohne Bildschirm.

### 7. RPM

Paket mit eigener Python-Umgebung, Qt, Ansible und Trivy in festen Versionen. Lizenzhinweise der mitgelieferten Programme liegen bei.

Fertig, wenn es sich auf einem frischen Fedora ohne weitere Schritte installieren und starten lässt.

Festlegungen:

- Die Umgebung liegt unter `/usr/lib/hlidskjalf` und nutzt Fedoras Python 3.14. Sicherheitsupdates für Python und OpenSSL kommen so von Fedora. Dafür passt ein Paket nur zu Fedora-Ausgaben mit dieser Python-Version, derzeit 43 und 44.
- Alle mitgelieferten Pakete sind mit Prüfsumme festgelegt.
- Von Qt bleiben nur die geladenen Teile im Paket. Es ist 177 MB groß und belegt installiert rund 550 MB.
- Python läuft abgeschirmt (`-I`), damit Pakete im Home-Verzeichnis nicht stören.

Noch offen: Signatur (kommt mit der Veröffentlichung in Schritt 4) und die Lizenztexte der Go-Bibliotheken in Trivy. Das Trivy-Projekt legt seinem Programm nur die eigene Lizenz bei.

## Reihenfolge

1 und 2 zuerst, danach 3. Die Pakete 4 und 5 bauen beide auf 3 auf und sind voneinander unabhängig. 6 wächst ab Paket 2 mit, 7 schließt ab.

Der Kernel-Abgleich wurde vor Paket 3 auf VMs geprüft und funktioniert, siehe Vorabtest. Der Weg für den CVE-Abgleich bleibt damit bestehen.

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
