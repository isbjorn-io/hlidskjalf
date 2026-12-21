# Umsetzungsplan Schritt 2: Linux, Änderungen mit Freigabe

Stand: 2026-12-21

## Ergebnis

Aus der CVE-Liste oder der Übersicht entsteht ein Plan: welche Pakete auf welchem Server in welcher Version ankommen, welche Dienste betroffen sind und ob ein Neustart nötig ist. Nach der Freigabe spielt die App ihn Server für Server ein, hält beim ersten Fehler an, prüft nach und protokolliert alles. Gibt es noch kein Update, kann sie ein Kernel-Modul sperren und die Sperre später mit dem Update wieder entfernen.

Nicht in Schritt 2: Upgrades auf eine neue Ausgabe der Distribution, Updates von Container-Images, eigene Playbooks, zeitgesteuerte Ausführung, Kubernetes-Nodes. Betroffene Images zeigt die App weiter nur an.

## Technischer Vorabtest (2026-12-21)

Geprüft auf VMs mit Ubuntu 24.04.5, Debian 13 und AlmaLinux 9.9. Für Debian gab es an dem Tag keine Updates, dort ist nur die Modulsperre belegt.

| Frage | Ergebnis |
|---|---|
| Lässt sich ein Update vorab berechnen? | Ubuntu: ja, auch ohne root (`apt-get -s`). AlmaLinux: ja, aber nur mit root (`dnf --assumeno`) |
| Lassen sich Versionen festlegen? | Ja, auf beiden. Gibt es eine Version nicht mehr, bricht der Befehl ab |
| Reicht die Liste der gewählten Pakete? | Nein. Vier Pakete zogen unter Ubuntu sieben nach sich, `openssl` unter AlmaLinux drei |
| Übersteht ein Update das Ende der SSH-Verbindung? | Ja, als eigene systemd-Einheit (`systemd-run`). Ergebnis und Exit-Code bleiben abrufbar |
| Lässt sich ein Update zurücknehmen? | AlmaLinux: im Test ja (`dnf history undo`). Ubuntu: nicht verlässlich, die vorige Version stand nicht mehr in den Paketquellen |
| Wirkt die Sperre für `tls` (kTLS)? | Ja, auf allen drei. Das Modul ließ sich entladen, danach scheiterten `modprobe` und die Anforderung über einen Socket |

Folgen für den Plan:

1. Der Plan zeigt immer die ganze Transaktion mit allen Abhängigkeiten, nicht nur die ausgewählten Pakete.
2. Direkt vor der Ausführung berechnet die App sie noch einmal. Weicht sie vom freigegebenen Plan ab, startet nichts und der Server braucht eine neue Freigabe.
3. Updates laufen immer entkoppelt. Ein Verbindungsabbruch darf nie ein halb eingespieltes Paket hinterlassen.
4. Die App verspricht kein Zurückrollen. Der Plan nennt vorab, was sich zurücknehmen lässt, und fragt nach Backup oder Snapshot.
5. Während das Update läuft, meldet `dpkg` kurzzeitig offene Abhängigkeiten. Nachgeprüft wird deshalb erst nach dem Ende der Einheit.

Ein Modul, das gerade benutzt wird, ist seit Paket 6 geprüft. `dnf` 5, AlmaLinux 8, Debian mit Updates und voller Speicher sind seit Paket 1 geprüft.

## Ablauf

| Phase | Inhalt | Ändert den Server |
|---|---|---|
| Plan | Pakete, Versionen, Abhängigkeiten, behobene CVEs, Neustart, Reihenfolge | nur Paketdaten |
| Vorprüfung | siehe Paket 3 | nein |
| Freigabe | Zusammenfassung bestätigen, bei produktiven Arbeitsbereichen den Namen eintippen | nein |
| Ausführung | ein Server nach dem anderen, neu berechnen, vergleichen, einspielen | ja |
| Nachprüfung | Versionen, Dienste, Ampel und CVEs mit dem Stand davor vergleichen | nein |

Eine Freigabe gilt für genau einen Plan mit genau diesen Versionen und verfällt nach 24 Stunden. Sie lässt sich nicht für später oder für andere Server wiederverwenden.

## Festlegungen

- **Umfang:** Voreingestellt sind Sicherheitsupdates, wählbar sind alle Updates oder einzelne Pakete. Pakete, die ein Update entfernen würde, stehen hervorgehoben im Plan und müssen eigens angehakt werden.
- **Neustart:** Er ist ein eigener Haken im Plan und nie voreingestellt. Ohne Neustart bleibt eine Kernel-CVE als „nach einem Neustart behoben“ offen.
- **Reihenfolge:** Ein Server nach dem anderen in der Reihenfolge, die der Nutzer im Plan festlegt. Der nächste beginnt erst nach bestandener Nachprüfung.
- **Konfigurationsdateien:** Eigene Änderungen bleiben erhalten. Legt ein Paket daneben eine neue Fassung ab, nennt die Nachprüfung die Datei.
- **Rechte:** Änderungen brauchen root oder sudo. Fehlt das Recht, lässt sich kein Plan freigeben. Die App legt dafür keine sudo-Regeln an.
- **Automatische Updates des Servers:** Sind `unattended-upgrades` oder `dnf-automatic` aktiv, steht das im Plan. Abschalten wird die App sie nicht.

## Arbeitspakete

### 1. Ausführung auf dem Server

Ein kleines Programm wie die Probe (Python 3.6, ohne Installation) startet den Auftrag als systemd-Einheit, meldet Fortschritt und Ergebnis und erkennt nach einem Abbruch einen laufenden oder fertigen Auftrag wieder. Pro Server läuft höchstens einer. Server ohne systemd lehnt es ab.

Fertig, wenn ein Update auf jeder Test-VM das Trennen der Verbindung und das Beenden der App übersteht und die App danach das richtige Ergebnis zeigt.

Umgesetzt mit diesen Festlegungen:

- Der Server kennt nur zwei Aktionen: Pakete mit `apt` oder mit `dnf` in genau genannten Versionen einspielen. Beliebige Befehle nimmt er nicht an.
- Ein Auftrag wird zuerst lokal gespeichert, dann gesendet. Kommt er doppelt an, läuft er nur einmal.
- Beim Herunterfahren wartet der Server bis zu 15 Minuten auf einen laufenden Auftrag.
- Nach einem Absturz des Servers steht der Auftrag als „unterbrochen“ da, nie als erledigt. Die App repariert dann nichts von selbst.
- Der Exit-Code allein genügt nicht. Fertig ist ein Auftrag erst, wenn alle Pakete in der verlangten Version installiert sind.
- Kann der Server nicht antworten oder lehnt er nur die Nachfrage ab, etwa wegen eines geänderten sudo-Passworts, bleibt der Auftrag offen.
- Unter `/var/lib/hlidskjalf` liegen Auftrag und Ausgabe, bis die App das Ergebnis geholt hat. Danach bleibt dort nur eine leere Sperrdatei.
- Ob `apt` ein Paket als Abhängigkeit kennt, bleibt erhalten.
- Dienste startet auf Ubuntu das dort vorhandene `needrestart` nach seiner eigenen Einstellung neu.

Geprüft am 2026-12-21 mit echten Updates auf VMs mit Ubuntu 24.04, Debian 13, AlmaLinux 8 und 9 und Fedora 44:

| Störfall | Ergebnis auf allen fünf |
|---|---|
| App hart beendet und SSH-Verbindung gekappt | Update läuft zu Ende, die neu gestartete App findet das Ergebnis |
| Neustart des Servers während des Updates | Server wartet, Update ist vollständig |
| Harter Reset während des Updates | Auftrag gilt als unterbrochen. Unter Ubuntu blieb dabei ein beschädigter Paketstand zurück, den die Vorprüfung aus Paket 3 erkennen muss |

Nur auf Debian geprüft: Bei voller Platte startet nichts. Läuft sie während des Updates voll, gilt der Auftrag als fehlgeschlagen. Ist die Paketverwaltung kurz belegt, wartet er. Nur auf AlmaLinux 8 geprüft: Anmeldung mit hinterlegtem sudo-Passwort und Ablehnung ohne Passwort.

### 2. Plan

Berechnung der ganzen Transaktion für `apt`, `dnf` 4 und `dnf` 5. Zu jedem Paket stehen alte und neue Version, Quelle und die dadurch behobenen CVEs. Außerdem nennt der Plan, welche CVEs offen bleiben und warum.

Fertig, wenn auf jeder Test-VM die eingespielten Versionen genau dem Plan entsprechen und eine Änderung der Paketquellen zwischen Freigabe und Ausführung den Start verhindert.

Umgesetzt mit diesen Festlegungen:

- Der Server berechnet die Transaktion mit genau den Versionen, die später eingespielt werden, und wiederholt das unmittelbar vor dem Einspielen. Weicht irgendetwas ab, gilt der Plan als veraltet und nichts wird geändert.
- Antworten von `dnf`, die das Programm nicht vollständig versteht, führen zu keinem Plan. Es lässt nichts stillschweigend weg.
- Als Sicherheitsupdate zählt unter Ubuntu und Debian jedes Paket, für das die Sicherheitsquelle eine neuere Version hat, auch wenn die neueste aus einer anderen Quelle kommt.
- Zurückgestellte Updates nennt der Plan mit Grund: gehalten, noch nicht für diesen Server freigegeben oder nur mit Entfernen anderer Pakete möglich.
- Unter Ubuntu und Debian entfernt ein Update nur dann etwas, wenn das beim Erstellen des Plans erlaubt wurde. `dnf` entfernt von sich aus alte Kernel und ersetzte Pakete, auch das steht im Plan.
- Behobene CVEs ergeben sich aus zwei Abgleichen: mit der jetzigen Paketliste und mit der, die nach dem Update gelten würde. Jede CVE landet in genau einer Gruppe: behoben, nach einem Neustart behoben oder offen mit Grund.
- Fehlen die Daten für diesen Abgleich, heißt die Wirkung „unbekannt“ und nicht „0“.
- Lassen sich die Paketdaten nicht vollständig auffrischen, entsteht trotzdem ein Plan, der das als Lücke nennt.
- Jeder Plan wird gespeichert, auch ein gescheiterter. Damit ist jedes Auffrischen der Paketdaten festgehalten.

Geprüft am 2026-12-21 auf VMs mit Ubuntu 24.04, Debian 13, AlmaLinux 8 und 9 und Fedora 44:

- Auf allen fünf unterschied sich die Paketliste vor und nach dem Update genau um das, was im Plan stand.
- Ein Plan mit einer abweichenden Version änderte auf keinem System etwas.
- Eine neue Version in der Paketquelle nach dem Erstellen des Plans verhinderte den Start auf Ubuntu, Debian, AlmaLinux 9 und Fedora.
- Die vorhergesagten offenen CVEs stimmten nach dem Update auf allen fünf genau. Dabei fiel ein Fehler aus Schritt 1 auf und ist behoben: Mit zwei installierten Kerneln zählte die App unter Debian auch CVEs des nicht laufenden mit.

### 3. Vorprüfung und Sperren

`policies.yaml` im Arbeitsbereich mit Sperren pro Server oder Gruppe, gehaltenen Paketen, Wartungsfenstern und akzeptierten Risiken, jeweils mit Grund und auf Wunsch mit Ablaufdatum. Halten auf dem Server selbst (`apt-mark hold`, `versionlock`) zählt mit.

Geprüft werden Erreichbarkeit, Rechte, Speicherplatz auf `/`, `/boot` und `/var`, laufende Paketverwaltung, beschädigter Paketstand, fehlgeschlagene Dienste, Backup-Alter, Sperren und Wartungsfenster. Jeder Punkt endet mit bestanden, Warnung, blockiert oder nicht prüfbar. Blockiertes lässt sich nicht freigeben, Warnungen und nicht prüfbare Punkte stehen in der Freigabe.

Fertig, wenn jeder Punkt Tests für alle vier Ergebnisse hat und ein gesperrter Server in keinem Plan ausführbar ist.

Umgesetzt mit diesen Festlegungen:

- `policies.yaml` ist freiwillig und wird von Hand geschrieben. Ein Fehler darin, auch ein unbekanntes Feld, blockiert jedes Update. Eine Sperre ohne Wirkung wäre schlimmer.
- Unbekannte Server- oder Gruppennamen und abgelaufene Sperren erscheinen als Warnung.
- Ohne Wartungsfenster sind Änderungen jederzeit erlaubt. Mit Fenster dürfen sie nur darin beginnen. Es gilt die Uhrzeit des Rechners, auf dem die App läuft. Ein Fenster über Mitternacht gehört zum Tag, an dem es beginnt.
- Gehaltene Pakete lässt der Plan weg und nennt sie. Wird ein Paket erst nach dem Erstellen des Plans gehalten, blockiert die Vorprüfung ihn.
- Akzeptierte Risiken ändern nichts an der Vorprüfung. Der Plan zeigt bei der CVE den Grund.
- Nicht jeder Punkt kennt alle vier Ergebnisse. Ein Server ohne Antwort ist immer blockiert. Ein fehlendes oder altes Backup ist immer nur eine Warnung oder nicht prüfbar, sonst ließen sich solche Server nie aktualisieren.
- Ein Auftrag startet nur mit einer Vorprüfung, die zu genau diesem Plan gehört, vollständig ist, höchstens 15 Minuten alt ist und nichts blockiert.
- Der Platzbedarf wird pro Datenträger zusammengezählt. Für `dnf` 4 ist er geschätzt, weil es nur die Größe der Downloads nennt. Ein neuer Kernel zählt mit 200 MB auf `/boot`.

Beispiel:

```yaml
version: 1
locks:
  - {hosts: [db1], reason: Abnahme beim Kunden, until: 2027-01-31}
held_packages:
  - {hosts: [datenbanken], packages: ["postgresql*"], reason: Wechsel nur von Hand}
maintenance_windows:
  - {hosts: [all], days: [sat, sun], start: "22:00", end: "04:00", reason: Betriebszeiten}
accepted_risks:
  - {hosts: [web], cves: [CVE-2026-0001], reason: Dienst ist nicht erreichbar}
```

Geprüft am 2026-12-21 auf VMs mit Ubuntu 24.04, Debian 13, AlmaLinux 8 und 9 und Fedora 44:

- Ein gesperrter Server ließ sich auf keinem der fünf Systeme aktualisieren.
- Updates mit gehaltenen Paketen änderten auf allen fünf Systemen genau die geplanten Pakete und kein gehaltenes.
- Eine fremde laufende Installation und der beschädigte Paketstand nach deren hartem Abbruch wurden auf Ubuntu und Fedora erkannt.
- Volle Updates auf Debian, AlmaLinux 8 und Fedora liefen bei ununterbrochener Abfrage durch und wurden richtig gemeldet.

Zwei Fehler fielen bei den Versuchen auf den VMs auf:

- Eine Abfrage der Downloadgröße mit `apt-get --assume-no` installierte die Updates schon beim Erstellen des Plans. `apt` fragt nicht nach, wenn alle Pakete einzeln genannt sind. Der Aufruf ist entfernt. Beim Planen und Prüfen lässt das Programm von den ändernden Paketbefehlen jetzt nur noch fest benannte, harmlose zu. Auf allen fünf Systemen blieb die Paketliste dabei unverändert, auch wenn `apt` und `dnf` so eingestellt sind, dass sie nie nachfragen.
- Ein laufender Auftrag galt als unterbrochen, während das Update systemd selbst austauschte, weil `systemctl` dann kurz nicht startet. Der Fehler stammt aus Paket 1. Das Programm fragt jetzt den Kernel über die cgroup.

### 4. Freigabe, Ablauf und Protokoll

Freigabe mit den festen Regeln, Ausführung der Reihe nach, Halt beim ersten Fehler, Abbrechen zwischen zwei Servern. Ein begonnener Server wird immer zu Ende geführt. Das Protokoll in der Datenbank hält Plan, Vorprüfung, Freigabe mit Zeit und Benutzer, Ausgabe und Nachprüfung fest. Es wird nachträglich nicht geändert und unterliegt der Aufbewahrungsfrist.

Fertig, wenn ein absichtlich fehlschlagendes Paket den Ablauf anhält, die übrigen Server unberührt bleiben und ein Test belegt, dass keine Änderung ohne gültige Freigabe startet und kein Geheimnis im Protokoll steht.

Umgesetzt mit diesen Festlegungen:

- Eine Freigabe nennt Pläne, ihre Reihenfolge und die Vorprüfung, die der Nutzer gesehen hat. Plan und Freigabe liest die App vor dem Start aus der Datenbank. Dort lassen sich beide nachträglich nicht ändern.
- Jede Freigabe gilt für einen Ablauf. Was nach einem Fehler oder Abbruch übrig bleibt, braucht eine neue.
- Pakete, die das Update entfernt, werden für jeden Server einzeln bestätigt.
- Ob der Arbeitsbereich produktiv ist, liest die App bei der Freigabe und beim Start neu aus `workspace.yaml`. Wurde er dazwischen produktiv, zählt die alte Freigabe nicht mehr.
- Direkt vor jedem Server läuft die Vorprüfung erneut. Zeigt sie eine Warnung oder einen nicht prüfbaren Punkt, der in der Freigabe nicht stand, hält der Ablauf an. Nur geänderte Zahlen, etwa beim freien Speicher, zählen nicht als neu.
- Pro Arbeitsbereich läuft höchstens ein Ablauf, auch wenn die App zweimal offen ist.
- Wird die App geschlossen, läuft der begonnene Server zu Ende. Sein Ergebnis holt sie beim nächsten Start nach. Die übrigen Server beginnen nicht von selbst.
- Ist das Ende eines früheren Updates auf einem Server unbekannt, startet dort kein neuer Ablauf.
- Freigabe, Vorprüfungen, Aufträge, Ausgabe und Ende verfallen zusammen nach der Aufbewahrungsfrist, der zugehörige Plan mit ihnen.
- Aus Ausgaben und Fehlermeldungen entfernt die App die verwendeten Passwörter sowie Zugangsdaten in üblicher Schreibweise, etwa in URLs, hinter `password=` oder private Schlüssel. Ein Passwort, das ein Paketskript ohne Kennzeichnung ausgibt und das die App nicht kennt, erkennt sie nicht. Bekannte Passwörter mit weniger als vier Zeichen bleiben ebenfalls stehen.

Das Protokoll ist gegen Änderungen durch die App geschützt. Wer Zugriff auf die Datenbankdatei hat, kann sie trotzdem bearbeiten. Als Nachweis gegenüber Dritten taugt es deshalb nicht.

Geprüft am 2026-12-21 auf VMs in einem produktiven Arbeitsbereich:

- Ubuntu, Debian, AlmaLinux 9 nacheinander, auf Debian mit einem absichtlich defekten Paket: Ubuntu wurde aktualisiert, der Ablauf hielt auf Debian an, AlmaLinux blieb unverändert. Zugangsdaten aus dem Paketskript standen nicht im Protokoll.
- App während des Updates auf Fedora geschlossen: Das Update lief zu Ende, sein Ergebnis kam später ins Protokoll. AlmaLinux 8 blieb unverändert.
- Alle Updates auf Ubuntu und AlmaLinux 9 nacheinander: beide Server wurden wie geplant aktualisiert.

### 5. Nachprüfung und Neustart

Eine volle Abfrage vor und nach der Änderung, verglichen werden Paketversionen, Dienste, offene Ports, Container und Ampel. Neu Fehlerhaftes gilt als Fehler und hält den Ablauf an. Beim Neustart wartet die App auf eine neue Boot-Kennung und prüft den laufenden Kernel.

Fertig, wenn ein nach dem Update ausgefallener Dienst erkannt wird und ein Server, der nicht zurückkommt, den Ablauf anhält.

Umgesetzt mit diesen Festlegungen:

- Der Stand davor stammt aus der Vorprüfung direkt vor dem Update und steht im Protokoll. Der Stand danach wird frühestens 20 Sekunden nach dem Ende abgefragt. Stimmt etwas nicht, fragt die App bis zu zwei Minuten lang nach, nach einem Neustart bis zu fünf.
- Es zählt nur, was neu ist. Ein Dienst, der schon vorher fehlgeschlagen war, hält nichts auf.
- Angehalten wird, wenn ein Dienst fehlgeschlagen ist, nicht mehr läuft oder sich mindestens zweimal von selbst neu gestartet hat, ein TCP-Port geschlossen ist, ein Container nicht mehr läuft, Pakete nicht dem Plan entsprechen oder Speicher und Dateisysteme neu rot sind.
- Nur als Hinweis erscheinen nicht mehr aktive Timer, neue offene Ports, geschlossene UDP-Ports, Dienste, die nur bei Bedarf laufen, sonstige Verschlechterungen der Ampel und CVEs, die trotz Update offen sind. Ports ab 32768 werden nicht verglichen, sie werden zufällig vergeben.
- Lassen sich Erreichbarkeit, Pakete, Neustart oder Dienste nicht prüfen, hält der Ablauf ebenfalls an. Bei den übrigen Punkten steht „nicht prüfbar“ im Protokoll.
- Unter `/etc` abgelegte neue oder ersetzte Konfigurationsdateien werden genannt. Andere Ordner durchsucht die App nicht.
- Der Neustart wird pro Server mit der Freigabe erlaubt. Direkt davor prüft die App Sperren und Wartungsfenster noch einmal, denn das Update kann länger dauern als das Fenster. Ist es zu, bleibt der Neustart aus und der Ablauf hält an.
- Auf den Neustart wartet die App 15 Minuten. Läuft danach noch der alte Kernel, gilt das als Fehler.
- Nach einem fehlgeschlagenen Update wird nachgeprüft, aber nicht neu gestartet.
- Wird die App dazwischen geschlossen, holt sie die Nachprüfung beim nächsten Start nach. Ein freigegebener Neustart, der noch nicht begonnen hat, wird nicht nachgeholt.

Nicht möglich ist bisher ein Neustart ohne Update, etwa wenn ein neuer Kernel schon länger installiert ist.

Geprüft am 2026-12-21 auf VMs:

- Volle Updates mit Neustart auf Ubuntu, Debian, AlmaLinux 8 und 9 und Fedora: alle liefen mit dem neuen Kernel weiter und bestanden die Nachprüfung. Die behobenen CVEs entsprachen dem Plan. Auf Fedora ließen sie sich nicht vergleichen, weil `dnf` dort vor dem ersten Auffrischen keine Sicherheitsupdates genannt hatte.
- Ein Paket auf Ubuntu, dessen Dienst drei Sekunden nach dem Start ausfällt: Dienst und geschlossener Port wurden erkannt, AlmaLinux 9 blieb unberührt. Die eigene Konfigurationsdatei blieb erhalten, die neue Fassung daneben wurde genannt.
- AlmaLinux 9 beim Neustart ausgeschaltet: Der Ablauf hielt an, AlmaLinux 8 blieb unberührt. Dafür war die Wartezeit auf eine Minute verkürzt.
- App während des Neustarts von Fedora geschlossen: Nach dem nächsten Start wurde die Nachprüfung nachgeholt.

Container sind nur mit Unit-Tests geprüft, nicht auf einer VM.

Der erste Lauf auf Debian ergab einen Fehlalarm: Ein Timer hatte sich nach getaner Arbeit selbst abgeschaltet, und ein von systemd erzeugter Socket fehlte nach dem Neustart. Beides ist seitdem nur ein Hinweis.

### 6. Workarounds

Zuerst ein Typ: Kernel-Modul sperren, mit eigener Datei unter `/etc/modprobe.d` und Entladen. Vorher prüft die App, ob das Modul fest im Kernel steckt oder benutzt wird. In beiden Fällen sagt sie, dass die Sperre nicht oder erst nach einem Neustart wirkt. Welche CVE sich mit welchem Modul abmildern lässt, steht in einer gepflegten Liste im Kern mit Quelle. Eigene Einträge sind im Arbeitsbereich möglich.

Der Zustand „abgemildert, wartet auf Fix“ erscheint in CVE-Liste und Ampel (gelb). Ist ein Update da, nimmt der Plan das Entfernen der Sperre mit auf. Entfernt wird sie erst, wenn der korrigierte Kernel läuft. Bei jeder Abfrage prüft die App, ob die Sperre noch wirkt.

Fertig, wenn der kTLS-Fall auf allen drei Test-VMs von der Sperre bis zum Entfernen durchläuft.

Umgesetzt mit diesen Festlegungen:

- Die Sperre ist die Datei `/etc/modprobe.d/hlidskjalf-MODUL.conf` mit `install MODUL /bin/false`. Sie durchläuft denselben Weg wie ein Update: Plan, Vorprüfung, Freigabe, Ausführung, Nachprüfung.
- Gesperrt werden nur Module aus der gepflegten Liste oder aus `module_workarounds` in `policies.yaml` (`cve`, `module`, `source`). Die Liste hat bisher einen Eintrag: `tls` für CVE-2026-145930, Quelle ist die Seite von Ubuntu.
- Abgelehnt wird die Sperre, wenn das Modul fest im Kernel steckt, wenn der Server es für Datenträger oder Netzwerk braucht, wenn andere geladene Module es brauchen oder wenn der Kernel dem Host eines Containers gehört. `bonding` zum Beispiel braucht `tls` und würde nach dem nächsten Neustart fehlen.
- Wird das Modul benutzt, wirkt die Sperre erst nach einem Neustart. Bis dahin können auch neue Programme es benutzen. Das steht in der Vorprüfung, und die Ampel ist bis dahin rot.
- Eine abgemilderte CVE macht die Ampel nicht mehr als CVE rot oder gelb, sondern über die eigene Regel „Workarounds“ gelb. Fehlt eine Sperre, die die App angelegt hat, ist diese Regel rot.
- Von Hand angelegte Sperren erkennt die App bei Modulen der gepflegten Liste ebenfalls. Entfernen kann sie nur eigene.
- Mit einem Update wird die Sperre entfernt, wenn der Neustart freigegeben war, die Nachprüfung bestanden ist und ein neuer Abgleich die CVE nicht mehr meldet. Sonst bleibt sie, und der Ablauf geht trotzdem weiter.
- Ohne Update lässt sich eine Sperre mit einem eigenen Plan entfernen, auch wenn die CVE noch offen ist. Die Vorprüfung sagt das dann.

Grenzen: Fedora nennt keine CVEs ohne Update. Dort schlägt die App die Sperre nicht von sich aus vor und entfernt sie nicht mit dem Update, beides geht aber mit einem eigenen Plan. Lädt schon das Startabbild (initramfs) ein Modul, wirkt die Sperre dort nicht. Nach einem freigegebenen Neustart meldet die Nachprüfung das.

Geprüft am 2026-12-21 auf VMs:

- Debian 13, echter Fall: `tls` war in Benutzung und wurde mit Neustart gesperrt. Das Kernel-Update auf 6.12.122 löste die Sperre danach selbst.
- Ubuntu 24.04, AlmaLinux 8 und 9: Für CVE-2026-145930 gibt es dort noch keinen korrigierten Kernel. Bis zur Sperre lief der echte Fall. Der ganze Weg bis zum Entfernen ist mit einer anderen, schon behobenen Kernel-CVE nachgestellt.
- Fedora 44: Sperre, Update und Entfernen mit eigenem Plan.
- Auf allen fünf Systemen scheiterte nach der Sperre sowohl `modprobe` als auch die Anforderung über einen Socket mit root.
- Ubuntu mit geladenem `bonding`: Die Vorprüfung lehnte die Sperre ab. Eine von Hand angelegte und eine von Hand gelöschte Sperre wurden auf Ubuntu und Fedora erkannt.

### 7. Oberfläche

Reiter für Pläne und Protokoll, Auswahl aus CVE-Liste und Übersicht, Vorprüfung mit Gründen, Freigabedialog, laufender Fortschritt je Server. Laufende Aufträge bleiben auch bei gewechseltem Arbeitsbereich sichtbar. Deutsch und Englisch.

Fertig, wenn der kTLS-Fall über zwei Arbeitsbereiche allein in der Oberfläche durchführbar ist, einer davon produktiv.

Umgesetzt mit diesen Festlegungen:

- Geplant wird aus der Übersicht oder aus der CVE-Liste. Aus der CVE-Liste sind die betroffenen Server schon angehakt. Gibt es kein Update, aber einen Workaround, ist dieser vorgewählt.
- Die Auswahl „nur die Pakete dieser Schwachstelle“ fehlt bei Kernel-CVEs. Ein neuer Kernel ist ein neues Paket, das installierte wird dabei nicht aktualisiert.
- Auf einen Plan folgt sofort die Vorprüfung. Ist sie beim Freigeben älter als 10 Minuten, läuft sie erst erneut, dann öffnet sich der Dialog.
- Der Freigabedialog zeigt je Server die Wirkung, den Neustart und jeden offenen Punkt der Vorprüfung. Jedes Paket, das entfernt würde, hat dort einen eigenen Haken. Voreingestellte Taste ist „Abbrechen“.
- Eine Leiste über allen Seiten zeigt laufende und beendete Abläufe aller Arbeitsbereiche, bis der Nutzer sie schließt.
- Während eines Ablaufs lässt sich im selben Arbeitsbereich nichts planen. Löschen lässt er sich dann auch nicht.
- Pläne bleiben 24 Stunden in der Liste, auch nach einem Neustart der App. Ein verworfener Plan taucht nach dem Neustart wieder auf, weil Pläne in der Datenbank unveränderlich sind. Vor der Freigabe wird er neu geprüft.
- Beim Start der App und beim Öffnen eines Arbeitsbereichs fragt die App nach, wie frühere Änderungen ausgingen. Bleibt das offen, zeigt die Leiste es an.
- Freigaben und Abläufe beginnen an genau einer Stelle im Code, ein Test stellt das sicher. Ob eine Freigabe gilt, entscheidet weiterhin der Kern und nicht der Dialog.

Geprüft am 2026-12-21 auf VMs, nur durch Klicks und Eingaben in der Oberfläche:

- Testumgebung mit Debian 13, produktiver Arbeitsbereich mit Ubuntu 24.04 und AlmaLinux 9. Auf Debian und Ubuntu wurde das Modul `tls` gesperrt, beide Abläufe liefen gleichzeitig.
- Auf Debian folgten die Sicherheitsupdates mit Neustart. Danach war die CVE aus der Liste verschwunden und die Sperre entfernt. Offen blieben 975 CVEs, genau so viele wie im Plan. Auf Ubuntu gibt es noch keine Korrektur, dort steht die CVE als abgemildert in der Liste.
- App während der Sicherheitsupdates auf Ubuntu geschlossen und neu gestartet: Das Ergebnis kam ins Protokoll, AlmaLinux blieb unverändert und sein Plan wartet weiter.

Die Bedienung wurde ohne Bildschirm geprüft, anhand von Bildern der Fenster. Auf einem echten Desktop hat sie noch niemand ausprobiert.

## Reihenfolge

1, 2, 3, 4, 5, dann 6. Die Oberfläche (7) wächst ab Paket 2 mit.

## Tests

- Unit-Tests mit aufgezeichneten Ausgaben von `apt` und `dnf`
- Wegwerf-VMs mit Ubuntu 24.04, Debian 13, AlmaLinux 9 und Fedora. Für Debian mit einem älteren Image, damit es Updates gibt
- Störfälle: Verbindung getrennt, App beendet, Speicher voll, Paketverwaltung belegt, Paketquelle geändert, Paketskript schlägt fehl, Server kommt nach dem Neustart nicht zurück
- Echte Systeme erst, wenn alle Störfälle bestanden sind, zuerst eigene

## Grenzen

- Zurücknehmen lässt sich ein Update nur teilweise, unter Ubuntu meist gar nicht. Verlässlich sind nur Backup oder Snapshot.
- Ob eine Anwendung nach dem Update fachlich richtig arbeitet, sieht die App nicht. Sie prüft Dienste, Ports und Container.
- Software außerhalb der Paketverwaltung aktualisiert sie nicht.

## Paketdaten auffrischen

Ein Plan stimmt nur mit aktuellen Paketdaten. `apt-get update` und `dnf makecache` installieren nichts, schreiben aber auf den Server. „Plan erstellen“ löst sie für die gewählten Server aus, ohne eigene Freigabe, und hält sie im Protokoll fest. Das ist die einzige Ausnahme von Regel 1 des Konzepts. Im 15-Minuten-Takt frischt die App nichts auf.
