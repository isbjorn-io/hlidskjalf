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

## Vorab geprüft

Versuch am 2026-12-21 mit k3s v1.37.4 auf VMs mit Ubuntu 24.04: ein Cluster mit drei Nodes samt ArgoCD 3.6.7 und einer mit einem Node samt Flux.

| Frage | Ergebnis |
|---|---|
| Reicht ein Leserecht ohne Secrets für die Gesundheit? | Für Nodes, Pods, Anwendungen, ArgoCD und Flux ja. Der Füllstand von Volumes braucht das Recht `nodes/proxy`, das auch Zugriff auf den Kubelet gibt. Zertifikate liegen in Secrets. |
| Steht zu jedem laufenden Image ein Digest fest? | Ja, sobald der Container gestartet ist. Der Digest gehört zur Liste aller Architekturen und ist in der Registry abrufbar. Welche Architektur läuft, steht am Node und muss Trivy mitgegeben werden. Ohne Digest bleiben nur Container, deren Image nicht geladen werden konnte. |
| Lassen sich Eigentümer sicher erkennen? | Ja, wenn die Reihenfolge stimmt: ArgoCD, dann Flux, dann Helm. ArgoCD schreibt `argocd.argoproj.io/tracking-id` an jedes Objekt, auch an verschachtelte Anwendungen. Ein Chart unter ArgoCD trägt zwar `managed-by: Helm`, aber keinen Release-Namen. Ein HelmRelease von Flux trägt beides. |
| Zeigt ein Probelauf genau das, was später geschieht? | Bei Manifesten ja, neun Objekte waren danach gleich. Nur an einem neu angelegten Pod ergänzt der Cluster noch Felder. `kubectl diff` verdeckt Werte aus Secrets von sich aus, `helm` nur mit `--hide-secret`. |
| Wie verhält sich drain in schwierigen Fällen? | Siehe unten. |
| Übersteht ein Auftrag den Neustart von k3s? | Ja, auf Servern und Agents. Der Node war nach einem Neustart in 22 Sekunden wieder bereit. |

Zu drain im Einzelnen:

- Blockiert ein PodDisruptionBudget, wiederholt `kubectl drain` den Versuch endlos, auch im Probelauf. Ein Zeitlimit ist deshalb Pflicht. Läuft es ab, bleibt der Node gesperrt.
- Pods ohne Controller und Pods mit `emptyDir` verweigert drain ohne eigene Schalter. Mit ihnen sind der Pod oder die Daten danach weg.
- Ein Pod mit lokalem Volume bleibt `Pending`, bis sein Node zurück ist. Danach startet er mit seinen Daten.
- In einem Cluster mit einem Node bleibt nach drain alles `Pending`. Dort bringt drain nichts.
- Auch bei eingehaltenem PodDisruptionBudget schlugen beim Räumen 2 von 200 Anfragen fehl. Der Pod wird beendet, bevor alle Nodes ihn aus der Verteilung genommen haben. Das muss die Anwendung selbst abfangen, zum Beispiel mit einem `preStop`-Hook.

Nebenbei fiel auf: `kubectl` liest eine persönliche Datei `kuberc`, die zum Beispiel jeder Abfrage unbemerkt einen anderen Namespace geben kann. Die App schaltet sie für ihre Aufrufe ab.

## Festlegungen

- **Zugriff:** Die App ruft `kubectl` und `helm` als Programme auf, so wie Ansible und Trivy. Kontext und Pfad der kubeconfig gibt sie bei jedem Aufruf ausdrücklich an. Den gerade aktiven Kontext des Nutzers verwendet sie nie, damit kein Befehl im falschen Cluster landet.
- **Fremde kubeconfig:** Eine kubeconfig kann Programme starten (`exec`). Beim Eintragen zeigt die App, welche das sind, und fragt nach. Ändert sich der Aufruf, fragt sie erneut. Die Zustimmung gilt nur auf diesem Rechner und steht nicht im Arbeitsbereich.
- **Verwechslung:** Die App merkt sich beim Eintragen die Kennung des Clusters. Führt der Kontext später zu einem anderen Cluster, fragt sie ihn nicht ab.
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

Umsetzung:

- `clusters.yaml` enthält Name, Pfad der kubeconfig, Kontext, Kennung des Clusters und die Erlaubnis für Helm. Das Git-Repository entfällt hier. Es steht in den Objekten von ArgoCD und Flux und wird in Paket 4 von dort gelesen.
- Eine kubeconfig im Ordner des Arbeitsbereichs lehnt die App ab, weil der Ordner zum Weitergeben gedacht ist.
- Nur ein Modul startet `kubectl`. Es lässt bisher ausschließlich lesende Befehle zu und keine Abfrage von Secrets. `helm` kommt mit Paket 6 dazu.
- Weicht `kubectl` um mehr als eine Nebenversion vom Cluster ab oder fehlt ein Leserecht, steht das unter „nicht geprüft“. Die ClusterRole zum Kopieren liegt bei.
- Das Gegenstück zu GitLab arbeitet auf einem echten Git-Repository und lehnt das Zusammenführen über die API ab.

Geprüft: Anbindung an beide Cluster mit Leserecht und als Administrator, dazu falscher Port, ungültiges Token, fehlendes CA-Zertifikat und ein Anmeldeprogramm mit und ohne Zustimmung. Ein Merge Request im Gegenstück kam über eine verschachtelte ArgoCD-Anwendung im Cluster an. Eine Oberfläche gibt es noch nicht, sie beginnt mit Paket 2.

### 2. Gesundheit

Nodes, fehlerhafte und ständig neu startende Pods, nicht gebundene Volumes, ablaufende Zertifikate (API-Server und cert-manager), Abweichungen in ArgoCD und Flux, Version und Supportende von Kubernetes. Ampel mit Grund wie bei den Servern, gleicher Takt. Der Füllstand von Volumes bleibt „nicht geprüft“, weil `nodes/proxy` dafür ein zu weites Recht ist. Er kommt in Schritt 4 aus Prometheus.

Fertig, wenn jede Regel Tests für rot, gelb, grün und „nicht prüfbar“ hat und die Abfrage im Cluster nachweislich nichts verändert.

Umsetzung:

- Die Abfrage läuft mit den Servern im selben Takt und parallel dazu. Gespeichert werden nur Auffälligkeiten und Zählwerte, wenige Kilobyte je Abfrage. Von jeder Art höchstens 500 Einträge, der Rest wird gezählt und als nicht aufgeführt gemeldet.
- Regeln: Erreichbarkeit, Nodes, Anwendungen, Pods, Volumes, Zertifikate, GitOps und Supportende. Schwellwerte gelten gemeinsam mit den Servern (Neustarts, Zertifikate, Supportende, Alter der Daten).
- Was gerade erst startet, zählt fünf Minuten lang nicht als Problem. Bei wiederholten Jobs zählt nur der letzte Lauf.
- Volumes sind nie grün, weil ihr Füllstand unbekannt ist. Ein Cluster mit Volumes steht deshalb ohne andere Befunde auf „unbekannt“.
- Zertifikate, die cert-manager rechtzeitig erneuert, bleiben grün, auch wenn sie nur Stunden gelten.
- Bei EKS, GKE und AKS gelten eigene Supportzeiten des Anbieters. Dort bleibt der Punkt „nicht geprüft“.
- Hat der Cluster eine Anmeldung abgelehnt, fragt die App ihn erst auf Knopfdruck wieder oder wenn sich die kubeconfig geändert hat.
- Oberfläche: eigener Reiter mit Liste und Details, Eintragen und Entfernen, Zustimmung zu Anmeldeprogrammen, ClusterRole zum Kopieren.
- `kubectl` ist kein Teil des Pakets und muss installiert sein. Fehlt es, steht das am Cluster.

Geprüft: beide Test-Cluster mit absichtlich defekten Anwendungen, dazu ein ausgeschalteter und ein gesperrter Node, fehlende und teilweise fehlende Rechte sowie ein gestoppter API-Server. Die mitgelieferte ClusterRole reicht für alle Abfragen. Bei der regelmäßigen Abfrage fielen nur GET-Anfragen an. Beim Eintragen kommt eine Rechteprüfung dazu, die im Cluster nichts speichert. Nicht geprüft: Anbieter-Cluster und sehr große Cluster.

### 3. CVEs in Images

Laufende Images aller Pods samt Init-Containern nach Digest und Architektur zusammenfassen, Stückliste einmal je Kombination, Abgleich wie bisher. In der CVE-Liste stehen betroffene Anwendungen neben den Servern. Private Images mit Anmeldung gehören dazu, die Zugangsdaten kommen aus dem Schlüsselbund und nicht aus dem Cluster.

Fertig, wenn die Funde mit einem direkten Trivy-Lauf übereinstimmen und jedes nicht untersuchte Image genannt wird.

Umsetzung:

- Die Images kommen aus der Abfrage der Pods, ohne weitere Anfrage an den Cluster. Gezählt werden laufende und wartende Pods mit Init- und ephemeren Containern, beendete nicht. Jedes Image erscheint einmal je Digest und Architektur, mit den Anwendungen, die es nutzen (höchstens 20 namentlich, der Rest gezählt). Der Name kommt aus der Pod-Definition, weil die Laufzeit ein Image manchmal nur mit seiner ID nennt.
- Der Digest im Cluster gehört bei Multi-Arch-Images zur Liste aller Architekturen. Trivy bekommt deshalb die Plattform des Nodes mit.
- Nicht untersucht und genannt werden: Images, die noch nicht geladen sind, Images, die es nur auf den Nodes gibt (zum Beispiel nach `k3s ctr images import`), und Images auf einem unbekannten Node.
- Zugangsdaten je Registry stehen im Schlüsselbund, im Arbeitsbereich nur ihr Name (`registry:ghcr.io`). Sie gelten für Images in Clustern und auf Servern. Trivy bekommt sie als Umgebungsvariablen, nicht als Argument. Die Anmeldungen von Docker und Podman auf diesem Rechner verwendet die App nicht.
- Eine Registry kann im Cluster unter einem anderen Namen erscheinen: Liegt derselbe Inhalt schon aus einer öffentlichen Quelle auf dem Node, nennt die Laufzeit diese. Für die Funde ist das gleich, weil der Digest gleich ist.
- Pakete, die nicht aus der Distribution des Images stammen (bei nginx etwa die Pakete von nginx.org), lässt Trivy bei einer direkten Prüfung weg. In der Stückliste fehlt diese Angabe. Die App fragt sie deshalb beim Erstellen der Stückliste mit ab, nimmt die Pakete heraus und nennt sie als nicht geprüft. Stücklisten aus Schritt 1 werden dafür einmal neu erstellt.
- Die Berichte der Cluster liegen getrennt von denen der Server, weil ein Cluster wie ein Server heißen darf. In der CVE-Liste steht ein Cluster als „Cluster NAME“, im Detail mit den Anwendungen, dem Image und der Architektur. Die Ampel des Clusters hat dafür den Punkt „Schwachstellen“ mit denselben Schwellwerten wie bei Servern.
- „CVEs prüfen“ geht auch in einem Arbeitsbereich ohne Server.

Geprüft im Drei-Node-Cluster mit 19 laufenden Images, darunter eines aus einer Registry mit Passwort und eines, das nur auf einem Node liegt: Für alle 17 untersuchbaren Images stimmen die Funde mit einem direkten `trivy image --platform` überein, CVE für CVE. Die beiden anderen sind genannt. Ohne oder mit falscher Anmeldung lehnt die Registry ab, das Passwort steht in keiner Meldung. Nicht geprüft: Nodes mit ARM (nur der Weg über `--platform` ist getestet), Windows-Nodes und Registries, die eine Anmeldung über einen Cloud-Anbieter verlangen.

### 4. Herkunft und offene Merge Requests

Zu jeder Anwendung ermitteln, wer sie verwaltet: ArgoCD, Flux, Helm oder niemand, in dieser Reihenfolge. Was k3s selbst mitbringt, wird eigens gekennzeichnet. Bei GitOps auch Repository, Pfad und Zweig. Offene Merge Requests von Renovate zuordnen und neben der CVE zeigen.

Fertig, wenn die Zuordnung in allen Testfällen stimmt und zweideutige Fälle als unklar gemeldet werden.

Umsetzung:

- Eine Anwendung ist ein Deployment, StatefulSet, DaemonSet oder CronJob, dazu Jobs und Pods ohne solchen Besitzer. Pods eines CronJobs zählen zum CronJob. Die Zuordnung braucht keine weitere Abfrage im Cluster außer den HelmCharts von k3s. Das Recht dafür steht in der ClusterRole zum Kopieren.
- ArgoCD erkennt die App an `argocd.argoproj.io/tracking-id`, ältere Installationen am Label `app.kubernetes.io/instance`, wenn es eine Application dieses Namens gibt. Flux erkennt sie an den Labels von Kustomization und HelmRelease. Helm erkennt sie an den Annotationen des Release. k3s erkennt sie an den Markierungen seines eigenen Deployers, Traefik und andere Charts von k3s an dessen HelmCharts.
- Zu jeder Application, Kustomization und jedem HelmRelease steht die Quelle mit Repository, Pfad oder Chart und Zweig, Tag oder Version. Ist das Objekt selbst aus Git verwaltet (App of Apps), steht auch das dabei, bis zu drei Ebenen tief.
- Unklar ist eine Anwendung, wenn mehrere Werkzeuge sie beanspruchen, wenn das genannte Objekt von ArgoCD oder Flux fehlt oder mehrfach vorkommt, oder wenn sie aus einem Helm-Chart stammt, aber kein Release ist. Unklare Anwendungen machen den neuen Punkt „Herkunft“ gelb.
- Offene Merge Requests liest die App aus GitLab, mit einem Token aus dem Schlüsselbund je Server (`gitlab:git.example.org`). Das Recht `read_api` reicht. Liegt die API woanders als die Repositories, steht ihre Adresse mit im Eintrag.
- Ein Merge Request gehört zu einer Anwendung, wenn er auf den ausgerollten Zweig zielt und eine Datei unter ihrem Pfad ändert. Bei Anwendungen aus einem Chart sucht die App in dem Repository, das sie festlegt, und verlangt zusätzlich den Namen des Charts im Diff. Ein Merge Request für einen anderen Zweig zählt nicht.
- Merge Requests stehen im neuen Reiter „Anwendungen“ des Clusters und in der CVE-Liste bei der Abhilfe, wenn die Anwendung das betroffene Image verwendet. Repositories, die die App nicht fragen konnte, stehen unter „Herkunft“ als nicht geprüft, auch solche auf GitHub.

Geprüft auf beiden Test-Clustern mit einem GitLab-Nachbau, aus dem ArgoCD und Flux ihre Anwendungen holen. Richtig erkannt: App of Apps mit Pfad in Git, App of Apps mit Chart, Application direkt im Cluster, Kustomization, HelmRelease, Helm-Release, Traefik und die übrigen Teile von k3s, CronJob, Pod ohne Besitzer, ArgoCD und Flux selbst als von niemandem verwaltet. Als unklar gemeldet: eine Anwendung, die ArgoCD und Flux beanspruchen, eine mit verschwundener Application und eine aus `helm template`. Von drei Merge Requests im Stil von Renovate landete jeder bei seiner Anwendung, einer für einen anderen Zweig bei keiner. An GitLab gingen nur lesende Anfragen. Nicht geprüft: ein echtes GitLab, Merge Requests mit mehr als 100 geänderten Dateien und Flux-Quellen aus OCI.

### 5. Merge Requests

Plan für eine neue Image- oder Chart-Version: Änderung in der Datei als Diff, behobene CVEs, betroffene Cluster. Gibt es schon einen passenden Merge Request, wird er verwendet. Nach der Freigabe legt die App Zweig und Merge Request an, verfolgt danach Zusammenführung und Sync und prüft nach.

Fertig, wenn ein Image-Update über Merge Request und ArgoCD durchläuft, die CVE verschwindet und die App nur die geplante Zeile geändert hat.

Umsetzung:

- `gitops/plan.py` erstellt den Plan für eine Anwendung, die ArgoCD oder Flux aus Git ausrollt. Geändert werden nur Zeilen der Form `image: NAME:TAG` in YAML-Dateien unter dem Pfad der Anwendung auf dem ausgerollten Zweig. Das neue Image untersucht Trivy vorab, der Vergleich mit dem laufenden ergibt behobene, verbleibende und neue CVEs. Andere Cluster, die denselben Pfad ausrollen, stehen im Plan. Ein offener Merge Request mit demselben Ziel wird verwendet, statt einen zweiten zu öffnen. Das vorgeschlagene Tag kommt aus einem passenden offenen Merge Request, wenn es einen gibt.
- Pläne liegen in der neuen Tabelle `merge_plans`, Freigabe und alle späteren Schritte im Protokoll des Arbeitsbereichs.
- Vorprüfung: Cluster antwortet und ist derselbe, Herkunft unverändert, Token darf schreiben (Recht `api`), Dateien unverändert seit dem Plan, Zweig frei, ArgoCD oder Flux ohne Fehler. Bei der Ausführung läuft sie erneut. Kommt etwas Neues hinzu, bricht die App ab.
- Ausführung: ein Commit mit `start_branch` und der Prüfsumme des letzten Commits, dann der Merge Request mit „Quellzweig nach dem Merge löschen". Danach liest die App die Änderung aus GitLab zurück und vergleicht sie mit dem Plan. Zusammenführen kann die App nicht, dafür gibt es keinen Aufruf.
- Nachverfolgung im Takt der regelmäßigen Abfrage: zusammengeführt, ausgerollt (neues Image läuft, altes nicht mehr), nach der nächsten CVE-Prüfung erledigt oder fehlgeschlagen mit den CVEs, die noch da sind. Läuft das neue Image zwei Stunden nach dem Merge nicht, gilt es als fehlgeschlagen, ein geschlossener Merge Request beendet die Verfolgung.
- Oberfläche: „Image per Merge Request aktualisieren…" in der Cluster-Ansicht unter „Anwendungen" und über „Abhilfe planen…" bei CVEs in Images. Der Reiter „Merge Requests" zeigt den Stand je Cluster.
- Noch nicht unterstützt und im Plan so begründet: Chart-Versionen, Images in Kustomize (`images:`), Helm-Werte und Images, die über ihren Digest festgelegt sind.

Geprüft im Drei-Node-Cluster mit dem GitLab-Nachbau: podinfo 6.7.0 auf 6.17.0 in einer Anwendung mit zwei Containern. Der Plan sagte 155 behobene Funde voraus (153 CVEs, manche in mehreren Paketen), 10 verbleibende und 21 neue. Nach dem Merge durch den Nutzer rollte ArgoCD das Image aus, die Nachprüfung fand alle 155 behoben und die 21 neuen wie vorhergesagt. Plan und Nachprüfung zählen je CVE und Paket, eine CVE kann also in einem Paket behoben sein und in einem anderen bleiben. Im Zweig der App änderte sich genau die geplante Zeile, der zweite Container und eine README mit demselben Image blieben unberührt. An GitLab gingen nur ein Commit und das Öffnen des Merge Requests, kein Merge. Ohne Namen des produktiven Arbeitsbereichs lehnt die Freigabe ab. Nicht geprüft: ein echtes GitLab und Flux mit einem echten Merge.

### 6. Helm und einfache Manifeste

Für Anwendungen ohne GitOps: Probelauf auf dem Server, Diff, Vorprüfung (Rechte, Zustand der Anwendung, Sperren, Wartungsfenster), Ausführung und Warten auf den Rollout. Direkt vor der Ausführung wird der Diff neu berechnet. Weicht er ab, startet nichts.

Fertig, wenn ein fehlerhaftes Image den Ablauf anhält, der alte Stand weiterläuft und im Protokoll kein Wert aus einem Secret steht.

Umsetzung:

- `direct/plan.py` plant für Anwendungen, die niemand oder Helm verwaltet, ein neues Image-Tag. Bei Helm geht auch eine neue Chart-Version. Unter ArgoCD oder Flux verweist der Plan auf den Merge Request, bei k3s und unklarem Eigentümer gibt es keinen Plan.
- Einfache Manifeste: ein Strategic-Merge-Patch auf Deployment, StatefulSet oder DaemonSet, nur für die Container mit dem alten Image. Den Probelauf rechnet der Server (`--dry-run=server`), der Diff vergleicht das Objekt vorher und nachher ohne die Felder, die der Cluster selbst schreibt. Wurde die Anwendung mit `kubectl apply` eingespielt, sagt der Plan, dass erneutes Einspielen die Änderung zurücknimmt.
- Helm: `helm upgrade --reset-then-reuse-values` mit `--set-string` nur für die Werte, die das Image setzen (`repository` und `tag`, mit oder ohne `registry`, oder ein ganzer `image`-Wert). Woher das Chart kommt, speichert Helm nicht. Der Nutzer gibt das Repository oder die `oci://`-Adresse einmal an, danach schlägt die App sie vor. Helm läuft mit leeren eigenen Einstellungen, Repositories und Anmeldungen des Nutzers gelten nicht. Erst wenn der Nutzer Helm für den Cluster erlaubt (Knopf „Helm erlauben"), liest die App Releases.
- Secrets: Im Probelauf verdeckt `--hide-secret` sie, im Diff fehlen Objekte der Art Secret ganz, und der Plan nennt nur ihre Namen. Von den Werten eines Release kommen nur die Pfade für das Image in den Plan.
- Vorprüfung: Cluster, Eigentümer, Sperre und Wartungsfenster aus `policies.yaml` (Cluster stehen dort mit ihrem Namen, wie Server), Rechte per `auth can-i` im Namespace, Zustand der betroffenen Workloads und ein neuer Probelauf, der denselben Diff ergeben muss.
- Ausführung: Unmittelbar davor läuft der Probelauf noch einmal. Weicht der Diff ab, startet nichts. Der Patch trägt die `resourceVersion` des gerade geprüften Objekts, eine Änderung dazwischen lehnt der Cluster ab. Danach fragt die App alle fünf Sekunden den Rollout ab: Pods, die seit der Änderung in `ImagePullBackOff`, `CrashLoopBackOff` oder ähnlichem hängen, beenden das Warten sofort als fehlgeschlagen. Zurückgenommen wird nichts, die alten Pods laufen weiter. Nach zehn Minuten ohne Abschluss gilt der Rollout als fehlgeschlagen. Fertig ist er, wenn alle Pods aktualisiert und verfügbar sind und das neue Image läuft, das alte nicht mehr.
- Wird die App während des Wartens beendet, prüft die regelmäßige Abfrage den Rollout zu Ende. Endete sie, bevor die Änderung gesendet war, steht im Protokoll, dass das Ergebnis unbekannt ist.
- Nach einem fehlgeschlagenen Update steht im Workload oder in den Werten das neue Tag, in den laufenden Pods das alte. Der nächste Plan ersetzt dann das Tag desselben Images, und der Diff zeigt, was wirklich dort steht.
- Oberfläche: derselbe Dialog wie in Paket 5, bei Helm mit Auswahl zwischen Image-Tag und Chart-Version und dem Feld für die Chart-Quelle. Der Reiter „Änderungen" zeigt Merge Requests und direkte Änderungen zusammen.

Geprüft im Drei-Node-Cluster mit einem eigenen Chart, dessen Secret ein bekanntes Passwort enthält:

- Ein Tag, das es nicht gibt, hielt das Helm-Upgrade nach 17 Sekunden an. Beide alten Pods liefen weiter, der neue hing in `ImagePullBackOff`. Dasselbe mit einem einfachen Deployment nach 43 Sekunden.
- Danach ließ sich vom laufenden Image aus ein gültiges Tag planen und ausrollen.
- Das Passwort stand weder im Klartext noch in Base64 in der Datenbank oder einer anderen Datei der App.
- Mit dem Lesezugang blockierten die fehlenden Rechte. Eine Sperre in `policies.yaml` blockierte, und ohne den Namen des produktiven Arbeitsbereichs gab es keine Freigabe.
- Die App wurde nach dem Senden der Änderung hart beendet. Die Nachverfolgung fand den Rollout danach fertig und schloss den Eintrag ab.
- Ein Upgrade von podinfo 6.7.0 auf 6.17.0 aus dem öffentlichen Chart-Repository lief in 13 Sekunden durch, eine neue Chart-Version ergab den erwarteten Diff mit Labels und Image.

Nicht geprüft: Charts mit Abhängigkeiten zu anderen Charts, Charts aus einer OCI-Registry mit Anmeldung, StatefulSets und DaemonSets im echten Cluster (nur in Tests) und Rollouts, die länger als zehn Minuten brauchen dürfen.

### 7. Betriebssystem der Nodes

Nodes den Servern im Inventar zuordnen. Je Node: Vorprüfung samt PodDisruptionBudgets, freien Kapazitäten und lokalen Volumes, dann cordon, drain, Update wie in Schritt 2, Neustart, uncordon, Nachprüfung. Bleibt etwas hängen, hält der Ablauf an und die App zeigt, welche Nodes noch gesperrt sind. Auch nach einem Absturz der App muss das erkennbar sein. Pods ohne Controller und Daten in `emptyDir`, die verloren gehen, nennt der Plan einzeln vor der Freigabe. Bei nur einem Node entfällt drain, der Plan nennt dann den Ausfall.

Fertig, wenn ein rollierendes Kernel-Update über drei Nodes läuft, während eine Testanwendung mit `preStop`-Hook ununterbrochen antwortet, und ein blockierendes PodDisruptionBudget den Ablauf sauber anhält.

Umsetzung:

- `nodes/drain.py` ordnet einen Server einem Node zu, wenn genau ein Node eines eingetragenen Clusters passt: über den Namen (auch ohne Domain) oder über eine Adresse, die der Node meldet, verglichen mit `ansible_host`. Die Zuordnung kommt beim Erstellen in den Plan, zusammen mit der Id des Clusters und der Zahl seiner Nodes. Ist der Cluster inzwischen ein anderer, startet nichts.
- Die Vorprüfung eines Updates aus Schritt 2 bekommt für solche Server den Prüfpunkt „Node": Sperre und Wartungsfenster des Clusters aus `policies.yaml`, Rechte für cordon und Räumung, PodDisruptionBudgets der Pods auf dem Node, freie Kapazität der übrigen Nodes nach Requests sowie Pods mit lokalem Volume (`local`, `hostPath` oder ein PersistentVolume mit Node-Affinität, etwa von local-path). Ein Budget, das nie eine Räumung erlaubt, blockiert. Eines, das gerade keine erlaubt, ist eine Warnung. Pods ohne Controller und Workloads mit `emptyDir` nennt die Vorprüfung einzeln, jeweils als eigener Punkt. Bei nur einem Node nennt sie den Ausfall, und drain entfällt.
- Ablauf je Node in `change/rollout.py`: Vorprüfung, Abgleich mit der Freigabe, Eintrag ins Protokoll, cordon, drain, Update, Neustart, Nachprüfung auf dem Server, uncordon. Danach wartet der Ablauf, bis der Node nach dem Neustart mit neuer Boot-ID bereit ist und alle Workloads, deren Pods umziehen mussten, wieder vollständig verfügbar sind. Erst dann beginnt der nächste Node. Antwortet die API zwischendurch nicht, weil der Node sie selbst trägt, wartet der Ablauf weiter, höchstens zehn Minuten.
- drain läuft mit `--ignore-daemonsets`, `--delete-emptydir-data` und `--force`, die beiden letzten nur, weil der Plan die betroffenen Pods vorher genannt hat, und mit einer Zeitgrenze von fünf Minuten. `--disable-eviction` lehnt die App ab, PodDisruptionBudgets gelten also immer. Hält ein Budget die Räumung bis zur Zeitgrenze auf, endet der Ablauf mit dem Namen des Pods, und der Node bleibt gesperrt. Ebenso, wenn die Nachprüfung scheitert oder der Node nicht wieder bereit wird. War ein Node schon vorher gesperrt, bleibt er es.
- Der Eintrag „gesperrt" steht im Protokoll, bevor cordon gesendet wird. Die Clusteransicht zeigt alle Nodes, die die App gesperrt und nicht wieder freigegeben hat, auch nach einem Absturz. Der Hinweis verschwindet, wenn eine spätere Abfrage des Clusters den Node frei findet, etwa nach einem `kubectl uncordon` von Hand. Selbst gibt die App einen Node nach einem Abbruch nicht frei.
- Zieht ein Workload beim drain des ersten Nodes auf den nächsten um, ist er dort nichts Neues, wenn er in derselben Freigabe bei einem Node desselben Clusters stand. Taucht etwas auf, das in keiner der Vorprüfungen stand, braucht es eine neue Freigabe.
- Die lesende Rolle darf zusätzlich PersistentVolumes lesen. Schreibend kommen `cordon`, `uncordon` und `drain` zum `Writer` hinzu.

Geprüft im Drei-Node-Cluster (ein Server, zwei Agents) mit einer Testanwendung aus drei Replikas mit Readiness-Probe, `preStop`-Hook und einem PodDisruptionBudget, das zwei verfügbare Pods verlangt, dazu ein Pod ohne Controller und eine Anwendung mit local-path-Volume:

- Rollierendes Kernel-Update über alle drei Nodes von 6.8.0-155 auf 6.8.0-163, je Node mit drain, Neustart und uncordon, zusammen gut sechs Minuten. Ein Client außerhalb des Clusters fragte dabei alle 50 Millisekunden über den NodePort ab, wie ein Load Balancer: Einen Node, der keine Verbindung annimmt, überspringt er. Ergebnis über 567 Sekunden: 10690 Antworten, keine fehlgeschlagen. 123 Mal nahm ein Node gerade keine Verbindung an, weil er neu startete. Ohne einen solchen Vorgänger, der Nodes überspringt, sehen Clients die Neustarts.
- Die Vorprüfung nannte den Pod ohne Controller, die Workloads mit `emptyDir` und die Anwendung mit lokalem Volume. Der Pod ohne Controller war danach weg, die Anwendung mit lokalem Volume lief wieder auf ihrem Node, nachdem er zurück war.
- Ein PodDisruptionBudget, das keinen Pod gehen lässt, blockierte die Vorprüfung, eine Freigabe war nicht möglich.
- Ein Budget, das gerade keine Räumung erlaubt, war eine Warnung. Nach Freigabe hielt drain an der Zeitgrenze an (für die Abnahme auf 30 Sekunden verkürzt). Das Update startete nicht, der Node blieb gesperrt, und die App nannte ihn als gesperrt, auch in einem neu gestarteten Prozess. Nach `kubectl uncordon` von Hand und einer neuen Abfrage verschwand der Hinweis.

Nicht geprüft: Cluster mit mehreren Servern für die API, Nodes, die nicht unter Ubuntu laufen, und Anbieter-Cluster, deren Nodes nicht per SSH erreichbar sind.

### 8. Oberfläche und Abnahme

Cluster in Übersicht, Details, CVE-Liste, Plänen und Protokoll. Die Oberfläche wächst ab Paket 2 mit, hier folgen Feinschliff und Abnahme.

Fertig, wenn der kTLS-Fall auf den Nodes eines Clusters und ein Image-Update per Merge Request allein in der Oberfläche durchlaufen, in zwei Arbeitsbereichen, einer davon produktiv.

Umsetzung:

- Serverdetails: Ist ein Server ein Node eines eingetragenen Clusters, steht dort „Node: k1 in drei“. Ein Update dieses Servers räumt den Node vorher.
- Protokoll: Bei Nodes stehen in den Einzelheiten Sperren und Räumen, Freigabe oder „noch gesperrt“, bei einem einzelnen Node, dass es kein drain gab.
- Fortschritt: „Node wird geräumt“ und „Node wird freigegeben“ erscheinen nur, wenn das auch geschieht. Ein einzelner Node wird weder gesperrt noch freigegeben.
- Merge-Plan: Die Zahlen zählen je CVE und Paket wie bisher. In der Liste darunter steht jede CVE nur einmal, auch wenn sie in mehreren Paketen behoben wird.
- Zugangsdaten: Der Hinweis zum GitLab-Token nennt jetzt beide Rechte. Zum Lesen reicht `read_api`, zum Öffnen von Merge Requests braucht es `api`.

Geprüft am 2026-12-22 nur über die Oberfläche, mit einem Skript, das Knöpfe, Felder und Dialoge der App bedient. Außerhalb der App liefen die Einrichtung der VMs und Cluster, die Arbeitsbereiche mit ihrem Inventar, ein GitLab-Nachbau mit einer ArgoCD-Anwendung und der Merge, den sonst der Nutzer in GitLab macht. Die Nodes liefen unter Debian 13 mit Kernel 6.12.38, weil es für Ubuntu 24.04 weiter keinen Kernel gibt, der CVE-2026-145930 behebt.

- Testumgebung mit dem Cluster „eins“ aus einem Node: Cluster über den Dialog eingetragen, CVE in der Liste gefunden, Modul `tls` gesperrt. Danach ein Update mit Neustart. Die Vorprüfung nannte den Ausfall, drain entfiel. Nach dem Neustart lief 6.12.122, und die App entfernte die Sperre selbst.
- Produktion mit dem Cluster „drei“ aus drei Nodes: Sperre auf allen drei, dann das Update rollierend mit drain, Neustart und uncordon, ein Node nach dem anderen, zusammen gut acht Minuten. Danach liefen alle drei mit 6.12.122, keiner war gesperrt, die Sperren waren entfernt, und die CVE stand nicht mehr in der Liste. Freigaben gingen nur mit dem Namen des Arbeitsbereichs. Die Leiste für Aufträge zeigte die Ergebnisse beider Arbeitsbereiche nebeneinander.
- Geplant waren in beiden Arbeitsbereichen die Sicherheitsupdates (69 Pakete, darunter der Kernel), nicht nur das Kernelpaket: Das Skript traf die Auswahl „Nur diese Pakete“ nicht, weil es in die Mitte des Knopfes neben die kurze Beschriftung klickte.
- Merge Request in der Produktion: GitLab-Token über den Dialog eingetragen, im Cluster die Anwendung gewählt und podinfo 6.7.0 auf 6.17.0 geplant. Der Plan nannte 155 behobene, 10 bleibende und 21 neue Funde. Freigabe nur mit Namen, im Zweig änderte sich genau die Zeile mit dem Image. Nach dem Merge in GitLab und dem Ausrollen durch ArgoCD zeigte der Reiter „Änderungen“ „erledigt, Schwachstellen behoben: 155“. Die App hat nichts zusammengeführt.

Nicht geprüft: ein Merge Request in einem nicht produktiven Arbeitsbereich mit Flux, ein echtes GitLab und eine Oberfläche mit echtem Bildschirm statt der Darstellung ohne Fenster.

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
