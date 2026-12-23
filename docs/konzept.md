# Konzept

Stand: 2026-12-21

## Ziel

Hlidskjalf führt vorhandene Werkzeuge (Ansible, Trivy, kubectl, Helm, später OpenTofu) in einer Oberfläche zusammen. Version 1 deckt Schwachstellen und Updates ab: Bestand erfassen, CVEs abgleichen, Maßnahme empfehlen, nach Freigabe ausführen, nachprüfen und berichten.

Genutzt wird die App als Einzelplatz-Anwendung, auch bei Kunden. Jeder Nutzer hat seine eigenen Daten.

## Feste Regeln

1. Jede Änderung durchläuft Plan, Vorprüfung, Freigabe, Ausführung und Nachprüfung. Einzige Ausnahme: „Plan erstellen“ frischt die Paketdaten der gewählten Server auf (`apt-get update`, `dnf makecache`). Das installiert nichts, geschieht nur auf Klick und steht im Protokoll.
2. Bei produktiven Arbeitsbereichen wird zur Freigabe der Name eingetippt.
3. Beim ersten Fehler hält die Ausführung an.
4. Ob ein System betroffen ist, entscheidet Code. Das LLM erklärt und formuliert, es führt nichts aus.
5. Was nicht geprüft werden konnte, wird gleichrangig mit den Funden genannt. Nicht erreichbar zählt nie als grün.
6. Sperren pro Server werden in jedem Plan beachtet.
7. Keine Telemetrie. Zugangsdaten stehen nie im Klartext in Dateien, Protokollen, Berichten oder LLM-Anfragen.

## Technik

| Thema | Entscheidung |
|---|---|
| Sprache | Python |
| Oberfläche | PySide6. QtWebEngine zeigt Berichte, Terminal (xterm.js) und später Grafana |
| Eingriffe | Ansible, als eigenes Programm aufgerufen. Linux-Pakete spielt ein kleines eigenes Programm auf dem Server ein, siehe unten |
| Kern | eigene Bibliothek, die später auch Heimdall (Linux) und Yggdrasil (Kubernetes) nutzen |
| Dauerbetrieb | Heimdall und Yggdrasil laufen optional beim Kunden, die App liest ihre Berichte, sobald es sie gibt |
| Lizenz | Kern Apache 2.0, App GPLv3, keine Beitragsvereinbarung |
| Verteilung | signierte RPM- und DEB-Pakete mit allen Werkzeugen, x86_64, für Fedora, Ubuntu ab 24.04 und Debian 13 |

Der Kern importiert keinen Ansible-Code, weil Ansible unter der GPLv3 steht.

### Pakete einspielen ohne Ansible-Module

Ansible stellt die Verbindung her, nutzt Inventar und sudo-Passwort und übergibt den Auftrag. Das Einspielen übernimmt ein eigenes Programm, das als systemd-Einheit läuft und `apt-get` oder `dnf` aufruft. Die Module `apt` und `dnf` von Ansible kommen dafür nicht zum Einsatz:

- Ein Update darf nicht an der SSH-Verbindung hängen. Ansibles `async`-Modus löst das, beim Herunterfahren wartet der Server aber nicht gezielt auf solche Prozesse. Auf die systemd-Einheit wartet er.
- Nach einem Absturz des Servers muss ein Auftrag als unterbrochen erkennbar sein.
- Die Module der mitgelieferten Ansible-Version laufen nicht mit Python 3.6, das AlmaLinux 8 mitbringt.

Der Preis ist eigener Code, der als root läuft. Er kennt deshalb nur wenige fest eingebaute Aktionen und keine beliebigen Befehle.

## Arbeitsbereich

Ein Arbeitsbereich ist ein Ordner, der in Git liegen kann. Git bedient der Nutzer selbst.

```text
beispiel/
  workspace.yaml     Name, produktiv ja/nein, Takt, LLM-Adresse, Berichtsdesign
  inventory/         Ansible-Inventar
  clusters.yaml      kubeconfig-Pfad, Kontext, Kennung des Clusters
  policies.yaml      Sperren, akzeptierte Risiken, Wartungsfenster
  playbooks/         eigene Playbooks
```

Messwerte, Bestand und Protokolle liegen getrennt davon in einer SQLite-Datenbank pro Arbeitsbereich unter `~/.local/share`, voreingestellt für ein Jahr. Mit dem Arbeitsbereich werden auch sie gelöscht.

Das Inventar liest Ansible selbst. Ein Inventar kann ausführbare Skripte und eine eigene `ansible.cfg` enthalten, die dabei mitlaufen. Arbeitsbereiche aus fremder Quelle sollte man deshalb vor dem Öffnen ansehen, so wie jedes Ansible-Repository.

Beim Import eines Inventars lässt die App Werte weg, die nach Zugangsdaten aussehen, und listet sie auf. Die Erkennung stützt sich auf Namen und typische Muster und findet nicht jedes versteckte Passwort.

## Zugangsdaten

- SSH läuft über das OpenSSH des Systems mit `~/.ssh/config`, Agent, Jumphosts und Hardware-Schlüsseln. Private Schlüssel speichert die App nicht.
- kubeconfigs werden als Pfad und Kontext gemerkt, nicht kopiert.
- Passwörter und Tokens liegen im Schlüsselbund des Desktops (Secret Service).
- Der Zugriff ist gekapselt, damit externe Speicher später dazukommen können.
- Die App weist darauf hin, wenn ein SSH-Schlüssel in mehreren Arbeitsbereichen vorkommt.

## Version 1: Schwachstellen und Updates

### Gesundheit

Ampel mit Grund und Alter der Daten. Der aktive Arbeitsbereich wird alle 15 Minuten abgefragt, die übrigen auf Knopfdruck.

- Linux: Erreichbarkeit, Speicherplatz, RAM, Last, fehlgeschlagene Dienste, ausstehender Neustart, Supportende, Backup-Alter, Zertifikate
- Container-Hosts: gestoppte, ständig neu startende und als „unhealthy“ gemeldete Container
- Kubernetes: Nodes, fehlerhafte Pods, volle Volumes, Zertifikate, Abweichungen in ArgoCD
- Sicherheit: kritische CVEs, aktive Workarounds, ausstehende Updates

### CVE-Abgleich

Die App holt den Bestand per SSH und gleicht ihn lokal mit Trivy ab. Auf den Servern wird nichts installiert. Container-Images werden anhand des Digests geprüft. Priorisiert wird nach Schweregrad, verfügbarem Fix, KEV und EPSS. Ob ein System von außen erreichbar ist, trägt der Nutzer ein.

Workarounds haben einen eigenen Zustand: „abgemildert, wartet auf Fix“. Ist das Update da, erinnert die App daran und plant das Entfernen der Sperre mit ein.

### Updates in Clustern

| Ebene | Weg |
|---|---|
| Workload unter ArgoCD oder Flux | Merge Request, danach Sync verfolgen. Vorhandene Merge Requests von Renovate werden verwendet |
| Helm ohne GitOps | `helm upgrade` mit Diff |
| einfache Manifeste | API mit Diff |
| Betriebssystem der Nodes | Ansible, rollierend mit cordon und drain |
| Kubernetes selbst | nur Anzeige |

### LLM

Jedes LLM mit OpenAI-kompatibler Schnittstelle, lokal, selbst gehostet oder als Cloud-Dienst, nach Wahl und auf Verantwortung dessen, der den Arbeitsbereich einrichtet. Pro Arbeitsbereich einzuschalten, voreingestellt aus. Passwörter und Tokens werden vor jeder Anfrage entfernt, unverschlüsseltes HTTP geht nur an den eigenen Rechner oder ins private Netz. Aufgaben: CVE erklären, fehlgeschlagene Updates einordnen, Berichtstexte entwerfen. Ohne LLM bleibt die App voll nutzbar.

### Bericht

Ein Wartungsbericht pro Arbeitsbereich und Zeitraum mit Zusammenfassung, Erledigtem, Offenem, Nichtgeprüftem und technischem Anhang. Ausgabe als PDF und HTML, Rohdaten als JSON, auf Deutsch oder Englisch.

### Bauschritte

| Schritt | Ergebnis | Eingriffe |
|---|---|---|
| 1 | Arbeitsbereiche, Terminal, Gesundheit und CVEs für Linux samt Containern, RPM | keine |
| 2 | Plan, Freigabe, Updates, Workarounds, Protokoll | Linux |
| 3 | Cluster: Gesundheit, Image-CVEs, Merge Requests, Node-Updates | Kubernetes |
| 4 | Bericht, LLM, DEB, Veröffentlichung | keine neuen |

### Abnahme

Der Fall CVE-2026-145930 (kTLS) läuft über zwei Arbeitsbereiche vollständig durch: betroffene Systeme finden, nach Freigabe das Modul sperren, Kernel-Update melden und rollierend einspielen, Sperre entfernen, Bericht schreiben. Ist der echte Fall bis dahin erledigt, wird er auf Test-VMs nachgestellt.

## Spätere Versionen

**Version 2, Observability:** `kube-prometheus-stack` pro Arbeitsbereich, vorhandene Stacks werden weiterverwendet. Server senden per Grafana Alloy über HTTPS mit eigenen Zugangsdaten. Pro Server gibt es einen Alarm auf ausbleibende Werte. Alarme entstehen aus Vorlagen oder eigener PromQL und gehen denselben Weg wie Updates.

**Version 3, Windows:** Windows Server 2019, 2022 und 2025. Verwaltung über SSH und Ansible, Bildschirm über FreeRDP in einem eigenen Fenster. Fehlende Updates kommen von Windows Update oder WSUS, die CVEs dazu aus den Daten von Microsoft.

**Version 4, Aufbau:** k3s auf Ubuntu bei Hetzner und auf Proxmox, mit OpenTofu und Ansible. Ein Node oder drei Control-Plane-Nodes mit Workern. Kosten stehen im Plan, der State ist verschlüsselt, die erzeugten Dateien bleiben ohne die App nutzbar.

## Nicht enthalten

Teamserver, Weboberfläche, freier LLM-Chat, Änderungen ohne Freigabe, Mailversand von Berichten, Verwaltung von Active Directory, Exchange, SQL Server und Hyper-V.

Später möglich: Audit-Nachweis, externe Passwortspeicher, RKE2, Flatpak.

## Annahmen und offene Punkte

- Oberfläche auf Deutsch und Englisch, Code und technische Dokumentation auf Englisch.
- Entwicklung in einem privaten GitLab-Repository, Veröffentlichung nach Schritt 4 auf GitHub.
- Der Kern entsteht zunächst in diesem Repository. Heimdall und Yggdrasil bleiben unverändert, bis er stabil ist.
- Marken und Domains für den Namen sind noch nicht geprüft.
