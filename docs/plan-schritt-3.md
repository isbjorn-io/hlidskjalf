# Umsetzungsplan Schritt 3: Kubernetes

Stand: 2026-12-21

## Ergebnis

Ein Arbeitsbereich zeigt neben den Servern auch seine Cluster: Zustand, CVEs in den laufenden Images und wer eine Anwendung verwaltet. Updates gehen den Weg, der dazu passt: als Merge Request, wenn ArgoCD oder Flux zuständig ist, sonst mit `helm upgrade` oder über die API. Das Betriebssystem der Nodes aktualisiert die App rollierend mit cordon und drain. Plan, Vorprüfung, Freigabe, Nachprüfung und Protokoll sind dieselben wie in Schritt 2.

Nicht in Schritt 3: Upgrades von Kubernetes selbst (nur Anzeige), Aufbau von Clustern, Prometheus und Alarme, Verwaltung von ArgoCD oder Flux, Bauen von Images, Verwaltung von Rechten und Secrets.

## Vorhandene Bausteine

| Baustein | Verwendung |
|---|---|
| Yggdrasil: `collectors/k8s_api.py`, `snapshot/models.py` | Vorbild für Abfrage und Datenmodell. Zu ergänzen sind Image-Digests, Eigentümer (ArgoCD, Flux, Helm), Volumes und Zertifikate |
| Yggdrasil: `assessment/rules.py` | Regeln zu Nodes, fehlerhaften Pods und Neustarts |
| Yggdrasil: ClusterRole im Helm-Chart | Grundlage für ein Leserecht ohne Zugriff auf Secrets |
| Hlidskjalf: Stücklisten und Abgleich von Images | gilt unverändert, sobald der Digest bekannt ist |
| Hlidskjalf: Plan, Freigabe, Ablauf, Nachprüfung | wird für Cluster erweitert, die Regeln bleiben gleich |

## Noch nicht vorab geprüft

Für die ersten beiden Schritte gab es vor dem Plan einen Versuch auf VMs. Hier fehlt er, weil noch kein Test-Cluster zur Verfügung steht. Er ist deshalb Paket 1. Die Antworten können die folgenden Pakete ändern:

| Frage | Betrifft |
|---|---|
| Reicht ein Leserecht ohne Secrets für alle Punkte der Gesundheit? | Paket 2 |
| Steht zu jedem laufenden Image ein Digest fest, der sich in der Registry wiederfindet, auch bei Images für mehrere Architekturen? | Paket 3 |
| Lassen sich Eigentümer sicher erkennen, auch bei verschachtelten ArgoCD-Anwendungen und bei Helm unter ArgoCD? | Paket 4 |
| Zeigt ein Probelauf auf dem Server genau das, was später geschieht? | Paket 6 |
| Wie verhält sich drain bei PodDisruptionBudgets, lokalen Volumes und einem Cluster mit nur einem Node? | Paket 7 |
| Übersteht ein Update-Auftrag auf einem k3s-Node den Neustart von k3s? | Paket 7 |

## Festlegungen

- **Zugriff:** Die App ruft `kubectl` und `helm` als Programme auf, so wie Ansible und Trivy. Kontext und Pfad der kubeconfig gibt sie bei jedem Aufruf ausdrücklich an. Den gerade aktiven Kontext des Nutzers verwendet sie nie, damit kein Befehl im falschen Cluster landet.
- **Fremde kubeconfig:** Eine kubeconfig kann Programme starten (`exec`). Beim Eintragen zeigt die App, welche das sind, und fragt nach.
- **Secrets:** Die App liest keine Secrets. Schon das Auflisten liefert ihre Inhalte. Einzige Ausnahme ist Helm, siehe nächster Punkt.
- **Helm:** Helm legt den Stand seiner Releases in Secrets ab. Ohne dieses Recht bleibt der Bereich „nicht geprüft“. Ob die App Helm verwenden darf, stellt der Nutzer pro Cluster ein, voreingestellt ist nein. In Diffs sind Werte aus Secrets immer verdeckt.
- **GitOps:** Verwaltet ArgoCD oder Flux eine Anwendung, ändert die App sie nie direkt im Cluster. Sie öffnet einen Merge Request und führt ihn nicht zusammen. Das bleibt beim Nutzer in GitLab.
- **Git-Server:** Zuerst GitLab, auch selbst betrieben. GitHub kommt später. Das Token liegt im Schlüsselbund.
- **Unklarer Eigentümer:** Lässt sich nicht feststellen, wer eine Anwendung verwaltet, gibt es dafür keinen Plan.
- **Images:** Die App schlägt nur Versionen vor, die es in der Registry gibt, und vergleicht die CVEs vorher. Einen Sprung auf eine neue Hauptversion wählt der Nutzer selbst.
- **Nodes:** Ein Node nach dem anderen. Der nächste beginnt erst, wenn der vorige bereit ist und die verdrängten Pods wieder laufen. PodDisruptionBudgets umgeht die App nie.
- **Rechte:** Fehlt ein Recht, steht der Punkt unter „nicht geprüft“ oder blockiert die Vorprüfung. Die App legt im Cluster keine Rechte an, zeigt aber eine passende ClusterRole zum Kopieren.

## Arbeitspakete

### 1. Test-Cluster und Anbindung

k3s auf Wegwerf-VMs, einmal mit drei Nodes und einmal mit einem, dazu ArgoCD, Flux und ein kleines GitLab-kompatibles Gegenstück für Tests. Darauf die Fragen von oben klären und den Plan anpassen. Danach `clusters.yaml`, Prüfung der Verbindung, Umgang mit Versionsabstand zwischen `kubectl` und Cluster.

Fertig, wenn alle Fragen beantwortet sind und ein Test belegt, dass kein Aufruf ohne ausdrücklichen Kontext möglich ist.

### 2. Gesundheit

Nodes, fehlerhafte und ständig neu startende Pods, volle Volumes, ablaufende Zertifikate, Abweichungen in ArgoCD und Flux, Version und Supportende von Kubernetes. Ampel mit Grund wie bei den Servern, gleicher Takt.

Fertig, wenn jede Regel Tests für rot, gelb, grün und „nicht prüfbar“ hat und die Abfrage im Cluster nachweislich nichts verändert.

### 3. CVEs in Images

Laufende Images aller Pods samt Init-Containern nach Digest zusammenfassen, Stückliste einmal je Digest, Abgleich wie bisher. In der CVE-Liste stehen betroffene Anwendungen neben den Servern. Private Images mit Anmeldung gehören dazu, die Zugangsdaten kommen aus dem Schlüsselbund und nicht aus dem Cluster.

Fertig, wenn die Funde mit einem direkten Trivy-Lauf übereinstimmen und jedes nicht untersuchte Image genannt wird.

### 4. Herkunft und offene Merge Requests

Zu jeder Anwendung ermitteln, wer sie verwaltet: ArgoCD, Flux, Helm oder niemand. Bei GitOps auch Repository, Pfad und Zweig. Offene Merge Requests von Renovate zuordnen und neben der CVE zeigen.

Fertig, wenn die Zuordnung in allen Testfällen stimmt und zweideutige Fälle als unklar gemeldet werden.

### 5. Merge Requests

Plan für eine neue Image- oder Chart-Version: Änderung in der Datei als Diff, behobene CVEs, betroffene Cluster. Gibt es schon einen passenden Merge Request, wird er verwendet. Nach der Freigabe legt die App Zweig und Merge Request an, verfolgt danach Zusammenführung und Sync und prüft nach.

Fertig, wenn ein Image-Update über Merge Request und ArgoCD durchläuft, die CVE verschwindet und die App nur die geplante Zeile geändert hat.

### 6. Helm und einfache Manifeste

Für Anwendungen ohne GitOps: Probelauf auf dem Server, Diff, Vorprüfung (Rechte, Zustand der Anwendung, Sperren, Wartungsfenster), Ausführung und Warten auf den Rollout. Direkt vor der Ausführung wird der Diff neu berechnet. Weicht er ab, startet nichts.

Fertig, wenn ein fehlerhaftes Image den Ablauf anhält, der alte Stand weiterläuft und im Protokoll kein Wert aus einem Secret steht.

### 7. Betriebssystem der Nodes

Nodes den Servern im Inventar zuordnen. Je Node: Vorprüfung samt PodDisruptionBudgets, freien Kapazitäten und lokalen Volumes, dann cordon, drain, Update wie in Schritt 2, Neustart, uncordon, Nachprüfung. Bleibt etwas hängen, hält der Ablauf an und die App zeigt, welche Nodes noch gesperrt sind. Auch nach einem Absturz der App muss das erkennbar sein.

Fertig, wenn ein rollierendes Kernel-Update über drei Nodes läuft, während eine Testanwendung ununterbrochen antwortet, und ein blockierendes PodDisruptionBudget den Ablauf sauber anhält.

### 8. Oberfläche und Abnahme

Cluster in Übersicht, Details, CVE-Liste, Plänen und Protokoll. Die Oberfläche wächst ab Paket 2 mit, hier folgen Feinschliff und Abnahme.

Fertig, wenn der kTLS-Fall auf den Nodes eines Clusters und ein Image-Update per Merge Request allein in der Oberfläche durchlaufen, in zwei Arbeitsbereichen, einer davon produktiv.

## Reihenfolge

1 bis 4 lesen nur. Danach 5, 6 und 7. Jedes Paket ist für sich nutzbar. Drängen die Nodes, kann 7 direkt nach 2 kommen.

## Tests

- Einheitentests mit aufgezeichneten Antworten aus dem Test-Cluster
- Durchläufe auf k3s in VMs. Andere Distributionen wie RKE2 oder kubeadm gelten bis dahin als ungeprüft
- Störfälle: Verbindung getrennt, App beendet, Recht entzogen, drain hängt, Node kommt nicht zurück, Merge Request geschlossen, Sync schlägt fehl
- Echte Cluster erst nach allen Störfällen und zuerst nur lesend

## Grenzen

- Ob eine Anwendung nach dem Update fachlich richtig arbeitet, sieht die App nicht. Sie prüft Rollout, Pods und Neustarts.
- Software, die nicht über Pakete im Image installiert wurde, findet der Abgleich nur teilweise.
- Der Zustand externer Dienste wie Datenbanken oder Load Balancer beim Anbieter bleibt außen vor.
