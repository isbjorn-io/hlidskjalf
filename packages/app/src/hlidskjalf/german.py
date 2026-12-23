# SPDX-License-Identifier: GPL-3.0-only
GERMAN = {
    # Start page
    "Workspaces": "Arbeitsbereiche",
    "No workspace yet. Create one, or open an existing folder.": (
        "Noch kein Arbeitsbereich. Lege einen an oder öffne einen vorhandenen Ordner."
    ),
    "New…": "Neu…",
    "Open folder…": "Ordner öffnen…",
    "Open": "Öffnen",
    "Remove from list": "Aus der Liste nehmen",
    "not usable: {reason}": "nicht nutzbar: {reason}",
    "PRODUCTION": "PRODUKTIV",
    # New workspace
    "New workspace": "Neuer Arbeitsbereich",
    "Name:": "Name:",
    "Folder:": "Ordner:",
    "Choose…": "Auswählen…",
    "Production environment": "Produktive Umgebung",
    "The folder must be new or empty.": "Der Ordner muss neu oder leer sein.",
    "Choose folder": "Ordner auswählen",
    # Workspace page
    "All workspaces": "Alle Arbeitsbereiche",
    "Add server…": "Server hinzufügen…",
    "Import": "Importieren",
    "From SSH configuration…": "Aus der SSH-Konfiguration…",
    "Ansible inventory file…": "Ansible-Inventar (Datei)…",
    "Ansible inventory folder…": "Ansible-Inventar (Ordner)…",
    "Remove server": "Server entfernen",
    "Delete workspace…": "Arbeitsbereich löschen…",
    "Server": "Server",
    "Address": "Adresse",
    "User": "Benutzer",
    "Port": "Port",
    "Groups": "Gruppen",
    "Reading inventory…": "Inventar wird gelesen…",
    "Servers: {count}": "Server: {count}",
    "The inventory could not be read. The list may be outdated.": (
        "Das Inventar konnte nicht gelesen werden. Die Liste ist möglicherweise veraltet."
    ),
    "Remove {host} from the inventory? The server itself is not changed.": (
        "{host} aus dem Inventar entfernen? Am Server selbst ändert sich nichts."
    ),
    # Queries
    "Query now": "Jetzt abfragen",
    "Stop": "Abbrechen",
    "Working in the background…": "Arbeitet im Hintergrund…",
    "State": "Zustand",
    "Queried": "Abgefragt",
    "The servers could not be queried.": "Die Server konnten nicht abgefragt werden.",
    "not queried yet": "noch nicht abgefragt",
    "no data": "keine Daten",
    "reachable": "erreichbar",
    "reachable, incomplete: {count}": "erreichbar, unvollständig: {count}",
    "reachable, basic data only: no usable Python": (
        "erreichbar, nur Grunddaten: kein nutzbares Python"
    ),
    "no answer": "keine Antwort",
    "connection refused": "Verbindung abgelehnt",
    "login rejected, asked again only on request": (
        "Anmeldung abgelehnt, nächster Versuch nur auf Knopfdruck"
    ),
    "host key unknown or changed, please connect once with ssh": (
        "Host-Schlüssel unbekannt oder geändert, bitte einmal mit ssh verbinden"
    ),
    "sudo password rejected, asked again only on request": (
        "sudo-Passwort abgelehnt, nächster Versuch nur auf Knopfdruck"
    ),
    "name cannot be resolved": "Name lässt sich nicht auflösen",
    "no route to the server": "kein Netzwerkweg zum Server",
    "the query took too long": "die Abfrage hat zu lange gedauert",
    "the query failed on the server": "die Abfrage ist auf dem Server fehlgeschlagen",
    "the answer is unreadable": "die Antwort ist nicht lesbar",
    "Ansible failed": "Ansible ist fehlgeschlagen",
    "unknown reason": "unbekannter Grund",
    "Ansible cannot be started: {reason}": "Ansible kann nicht gestartet werden: {reason}",
    # Vulnerabilities
    "CVEs": "CVEs",
    "Check CVEs": "CVEs prüfen",
    "Compares the last known packages and images with current vulnerability data. The first "
    "time this downloads about 2 GB. Images are examined on this computer.": (
        "Vergleicht die zuletzt bekannten Pakete und Images mit aktuellen Schwachstellendaten. "
        "Beim ersten Mal werden Daten geladen, die etwa 2 GB belegen. Images werden auf "
        "diesem Rechner untersucht."
    ),
    "Vulnerabilities could not be checked.": "Die Schwachstellen konnten nicht geprüft werden.",
    "not checked yet": "noch nicht geprüft",
    "critical {count}": "kritisch {count}",
    "high {count}": "hoch {count}",
    "exploited {count}": "ausgenutzt {count}",
    "not checked {count}": "nicht geprüft {count}",
    "Not checked": "Nicht geprüft",
    "fixed after a reboot": "nach einem Neustart behoben",
    "no update yet": "noch kein Update",
    "Affected according to Red Hat, to be verified: {count}": (
        "Laut Red Hat betroffen, zu prüfen: {count}"
    ),
    "Trivy was not found.": "Trivy wurde nicht gefunden.",
    "Trivy failed: {reason}": "Trivy ist fehlgeschlagen: {reason}",
    "Trivy was stopped after {seconds} seconds.": "Trivy wurde nach {seconds} Sekunden beendet.",
    "The answer of Trivy is unreadable.": "Die Antwort von Trivy ist nicht lesbar.",
    "Trivy did not recognise the packages.": "Trivy hat die Pakete nicht erkannt.",
    "Trivy only read {seen} of {count} packages.": (
        "Trivy hat nur {seen} von {count} Paketen gelesen."
    ),
    "The package list is empty.": "Die Paketliste ist leer.",
    "No server is selected.": ("Es ist kein Server ausgewählt."),
    "{host} is selected twice.": ("{host} ist doppelt ausgewählt."),
    "The removal of these packages from {host} is not confirmed: {names}": (
        "Das Entfernen dieser Pakete von {host} ist nicht bestätigt: {names}"
    ),
    "For a production workspace its name has to be typed: {name}": (
        "Bei einem produktiven Arbeitsbereich muss der Name eingetippt werden: {name}"
    ),
    "There is no approval for this.": ("Dafür gibt es keine Freigabe."),
    "The workspace is a production workspace since the approval.": (
        "Der Arbeitsbereich ist seit der Freigabe als produktiv eingestuft."
    ),
    "The approval has expired, it is valid for 24 hours.": (
        "Die Freigabe ist abgelaufen, sie gilt 24 Stunden."
    ),
    "{host} needs a new approval, the checks found something that was not in it: {reason}": (
        "{host} braucht eine neue Freigabe, die Vorprüfung fand etwas, das darin nicht stand: "
        "{reason}"
    ),
    "The plan for {host} does not exist.": ("Den Plan für {host} gibt es nicht."),
    "It is not known yet how an earlier update of {host} ended.": (
        "Wie ein früheres Update von {host} ausging, ist noch nicht bekannt."
    ),
    "This approval was used already.": ("Diese Freigabe wurde bereits benutzt."),
    "The app stopped because of an error.": ("Die App hat wegen eines Fehlers angehalten."),
    "The change on {host} ended with “{state}”: {reason}": (
        "Die Änderung an {host} endete mit „{state}“: {reason}"
    ),
    "Another update is running in this workspace.": (
        "In diesem Arbeitsbereich läuft bereits ein Update."
    ),
    "The services cannot be listed, so nothing can be compared after the update.": (
        "Die Dienste lassen sich nicht auflisten, nach dem Update ist kein Vergleich möglich."
    ),
    "This could not be compared with the state before the update.": (
        "Das ließ sich nicht mit dem Stand vor dem Update vergleichen."
    ),
    "The package list is missing.": ("Die Paketliste fehlt."),
    "These packages are not as planned: {names}": ("Diese Pakete sind nicht wie geplant: {names}"),
    "All packages are as planned: {count}": ("Alle Pakete sind wie geplant: {count}"),
    "The server was restarted and runs kernel {name}.": (
        "Der Server wurde neu gestartet und läuft mit Kernel {name}."
    ),
    "The services could not be listed.": ("Die Dienste ließen sich nicht auflisten."),
    "Failed or constantly restarting since the update: {names}": (
        "Seit dem Update fehlgeschlagen oder ständig neu gestartet: {names}"
    ),
    "No longer running since the update: {names}": ("Läuft seit dem Update nicht mehr: {names}"),
    "Restarted by themselves since the update: {names}": (
        "Seit dem Update von selbst neu gestartet: {names}"
    ),
    "Not running at the moment, only started when needed: {names}": (
        "Läuft gerade nicht und startet nur bei Bedarf: {names}"
    ),
    "No longer active, which can be intended: {names}": (
        "Nicht mehr aktiv, möglicherweise gewollt: {names}"
    ),
    "All services that ran before are running.": ("Alle Dienste laufen, die vorher liefen."),
    "The open ports could not be listed.": ("Die offenen Ports ließen sich nicht auflisten."),
    "Not all open ports were listed.": ("Es wurden nicht alle offenen Ports aufgelistet."),
    "Closed since the update: {names}": ("Seit dem Update geschlossen: {names}"),
    "Open since the update: {names}": ("Seit dem Update offen: {names}"),
    "The same ports are open.": ("Es sind dieselben Ports offen."),
    "The containers could not be listed.": ("Die Container ließen sich nicht auflisten."),
    "Not all containers were listed.": ("Es wurden nicht alle Container aufgelistet."),
    "{name} has not finished starting.": ("{name} ist noch nicht fertig gestartet."),
    "Containers that no longer run: {names}": ("Container, die nicht mehr laufen: {names}"),
    "Containers that are unhealthy now: {names}": (
        "Container, die jetzt als fehlerhaft gelten: {names}"
    ),
    "Containers that no longer exist: {names}": ("Container, die es nicht mehr gibt: {names}"),
    "All containers that ran before are running.": ("Alle Container laufen, die vorher liefen."),
    "The configuration files could not be compared.": (
        "Die Konfigurationsdateien ließen sich nicht vergleichen."
    ),
    "Own configuration files were replaced, copies: {names}": (
        "Eigene Konfigurationsdateien wurden ersetzt, Kopien: {names}"
    ),
    "Own configuration files were kept, new versions are next to them: {names}": (
        "Eigene Konfigurationsdateien blieben erhalten, neue Fassungen liegen daneben: {names}"
    ),
    "No configuration file needs attention.": ("Keine Konfigurationsdatei braucht Aufmerksamkeit."),
    "The rating of the server did not get worse.": (
        "Die Ampel des Servers wurde nicht schlechter."
    ),
    "Still open, although the update should fix them: {names}": (
        "Weiter offen, obwohl das Update sie beheben sollte: {names}"
    ),
    "Vulnerabilities fixed as planned: {count}": ("Wie geplant behobene Schwachstellen: {count}"),
    "After the change on {host} not everything is fine: {reason}": (
        "Nach der Änderung an {host} ist nicht alles in Ordnung: {reason}"
    ),
    "{host} cannot be restarted, its state is unknown.": (
        "{host} lässt sich nicht neu starten, sein Zustand ist unbekannt."
    ),
    "{host} was updated but not restarted, changes are not allowed there any more.": (
        "{host} wurde aktualisiert, aber nicht neu gestartet. "
        "Änderungen sind dort nicht mehr erlaubt."
    ),
    "{host} was updated but could not be restarted: {reason}": (
        "{host} wurde aktualisiert, ließ sich aber nicht neu starten: {reason}"
    ),
    "The server did not restart within {minutes} minutes.": (
        "Der Server hat nicht innerhalb von {minutes} Minuten neu gestartet."
    ),
    "The server did not come back within {minutes} minutes: {reason}": (
        "Der Server kam nicht innerhalb von {minutes} Minuten zurück: {reason}"
    ),
    "The update of {host} is not cleared by the checks.": (
        "Die Vorprüfung gibt das Update von {host} nicht frei."
    ),
    "The server did not answer this question.": ("Der Server hat darauf nicht geantwortet."),
    "Changes need root or sudo: {reason}": ("Änderungen brauchen root oder sudo: {reason}"),
    "The server is still busy with another request.": (
        "Der Server bearbeitet noch eine andere Anfrage."
    ),
    "The server cannot carry out updates: {reason}": (
        "Der Server kann keine Updates ausführen: {reason}"
    ),
    "The server does not use systemd, which updates need.": (
        "Der Server nutzt kein systemd, das für Updates nötig ist."
    ),
    "Changes are possible with the stored login.": (
        "Änderungen sind mit der hinterlegten Anmeldung möglich."
    ),
    "There is no usable plan: {reason}": ("Es gibt keinen brauchbaren Plan: {reason}"),
    "The plan contains no changes.": ("Der Plan enthält keine Änderungen."),
    "The update removes packages: {names}": ("Das Update entfernt Pakete: {names}"),
    "The effect on vulnerabilities is unknown.": ("Die Wirkung auf Schwachstellen ist unbekannt."),
    "The plan has {count} changes.": ("Der Plan enthält {count} Änderungen."),
    "The server is locked until {date}: {reason}": ("Der Server ist bis {date} gesperrt: {reason}"),
    "The server is locked: {reason}": ("Der Server ist gesperrt: {reason}"),
    "A rule in policies.yaml ended on {date}: {reason}": (
        "Eine Regel in policies.yaml ist am {date} abgelaufen: {reason}"
    ),
    "policies.yaml names unknown servers or groups: {names}": (
        "policies.yaml nennt unbekannte Server oder Gruppen: {names}"
    ),
    "The server is not locked.": ("Der Server ist nicht gesperrt."),
    "policies.yaml cannot be read.": ("policies.yaml lässt sich nicht lesen."),
    "There is no maintenance window for this server.": (
        "Für diesen Server gibt es kein Wartungsfenster."
    ),
    "The maintenance window is open.": ("Das Wartungsfenster ist offen."),
    "Changes are only allowed in the maintenance window: {names}": (
        "Änderungen sind nur im Wartungsfenster erlaubt: {names}"
    ),
    "{name} is held: {reason}": ("{name} wird gehalten: {reason}"),
    "Updates are left out for held packages: {names}": (
        "Für gehaltene Pakete bleiben Updates aus: {names}"
    ),
    "Packages are held on the server itself: {names}": (
        "Auf dem Server selbst werden Pakete gehalten: {names}"
    ),
    "The plan changes no held package.": ("Der Plan ändert kein gehaltenes Paket."),
    "The package data was refreshed for this plan.": (
        "Die Paketdaten wurden für diesen Plan aufgefrischt."
    ),
    "Another update started by Hlidskjalf is still running.": (
        "Ein anderes Update von Hlidskjalf läuft noch."
    ),
    "The package manager is busy: {names}": ("Die Paketverwaltung ist belegt: {names}"),
    "The package manager is free.": ("Die Paketverwaltung ist frei."),
    "This can only be checked while no packages are installed.": (
        "Das lässt sich nur prüfen, solange keine Installation läuft."
    ),
    "The installed packages are damaged: {reason}": ("Der Paketstand ist beschädigt: {reason}"),
    "Installed packages do not fit together: {reason}": (
        "Installierte Pakete passen nicht zusammen: {reason}"
    ),
    "The installed packages are complete.": ("Der Paketstand ist vollständig."),
    "The free space is unknown.": ("Der freie Speicherplatz ist unbekannt."),
    "The space that the update needs is unknown.": ("Der Platzbedarf des Updates ist unbekannt."),
    "{path} is mounted read-only.": ("{path} ist nur lesbar eingehängt."),
    "{path} has {free} MB left, and the update needs {need} MB.": (
        "Auf {path} sind {free} MB frei, das Update braucht {need} MB."
    ),
    "{path} gets tight: {free} MB left, {need} MB needed.": (
        "Auf {path} wird es eng: {free} MB frei, {need} MB nötig."
    ),
    "{path} only has room for {count} files.": (
        "Auf {path} ist nur noch Platz für {count} Dateien."
    ),
    "There is enough space for the update.": ("Der Platz reicht für das Update."),
    "The server is starting, stopping or in rescue mode: {state}": (
        "Der Server startet, fährt herunter oder ist im Rettungsmodus: {state}"
    ),
    "The server also installs updates by itself: {name}": (
        "Der Server spielt auch selbst Updates ein: {name}"
    ),
    "The server does not install updates by itself.": (
        "Der Server spielt selbst keine Updates ein."
    ),
    "There is no data from {host} yet.": "Von {host} gibt es noch keine Daten.",
    "Updates of {host} are not possible with this app.": (
        "{host} lässt sich mit dieser App nicht aktualisieren."
    ),
    "The package data could not be refreshed completely: {reason}": (
        "Die Paketdaten ließen sich nicht vollständig auffrischen: {reason}"
    ),
    "The stored package list is older than these packages: {names}": (
        "Die gespeicherte Paketliste ist älter als diese Pakete: {names}"
    ),
    "The effect on vulnerabilities is unknown, the package list is missing.": (
        "Die Wirkung auf Schwachstellen ist unbekannt, die Paketliste fehlt."
    ),
    "The effect on vulnerabilities is unknown, dnf did not list security updates.": (
        "Die Wirkung auf Schwachstellen ist unbekannt, dnf hat keine Sicherheitsupdates genannt."
    ),
    "The effect on vulnerabilities is unknown, the vulnerability data is missing.": (
        "Die Wirkung auf Schwachstellen ist unbekannt, die Schwachstellendaten fehlen."
    ),
    "The effect on vulnerabilities is unknown: {reason}": (
        "Die Wirkung auf Schwachstellen ist unbekannt: {reason}"
    ),
    "There is no vulnerability data for {system}.": (
        "Für {system} gibt es keine Schwachstellendaten."
    ),
    "The comparison with Red Hat's data failed: {reason}": (
        "Der Abgleich mit den Daten von Red Hat ist fehlgeschlagen: {reason}"
    ),
    "This version is no longer supported, new vulnerabilities are missing.": (
        "Diese Version wird nicht mehr unterstützt, neue Schwachstellen fehlen."
    ),
    "No known packages were found in the image {image}.": (
        "Im Image {image} wurden keine bekannten Pakete gefunden."
    ),
    "The kernel belongs to the host of this container.": (
        "Der Kernel gehört zum Host dieses Containers."
    ),
    "The running kernel {release} is not from an installed package.": (
        "Der laufende Kernel {release} stammt nicht aus einem installierten Paket."
    ),
    "On Fedora only vulnerabilities with an available update are known.": (
        "Bei Fedora sind nur Schwachstellen bekannt, für die es schon ein Update gibt."
    ),
    "dnf on the server could not list its security updates.": (
        "dnf konnte auf dem Server keine Sicherheitsupdates auflisten."
    ),
    "The package data on the server is {hours} hours old.": (
        "Die Paketdaten auf dem Server sind {hours} Stunden alt."
    ),
    "The age of the package data on the server is unknown.": (
        "Das Alter der Paketdaten auf dem Server ist unbekannt."
    ),
    "The containers are not visible: {reason}": "Die Container sind nicht sichtbar: {reason}",
    "Some containers are not visible: {reason}": ("Einige Container sind nicht sichtbar: {reason}"),
    "The image {image} was built on the server and is not checked.": (
        "Das Image {image} wurde auf dem Server gebaut und wird nicht geprüft."
    ),
    "The image {image} was not examined yet.": "Das Image {image} wurde noch nicht untersucht.",
    "The image {image} could not be examined: {reason}": (
        "Das Image {image} konnte nicht untersucht werden: {reason}"
    ),
    "The vulnerability data is {days} days old.": "Die Schwachstellendaten sind {days} Tage alt.",
    "The vulnerability data could not be updated: {reason}": (
        "Die Schwachstellendaten konnten nicht aktualisiert werden: {reason}"
    ),
    "There is no data from this server yet.": "Von diesem Server gibt es noch keine Daten.",
    "The installed packages are unknown: {reason}": (
        "Die installierten Pakete sind unbekannt: {reason}"
    ),
    "The installed packages could not be checked: {reason}": (
        "Die installierten Pakete konnten nicht geprüft werden: {reason}"
    ),
    "The list {name} is missing, so it does not affect the order: {reason}": (
        "Die Liste {name} fehlt und fließt nicht in die Reihenfolge ein: {reason}"
    ),
    "The list {name} is {days} days old.": "Die Liste {name} ist {days} Tage alt.",
    # Rating
    "Rating": "Bewertung",
    "red": "rot",
    "yellow": "gelb",
    "green": "grün",
    "unknown": "unbekannt",
    "limit: from {limit}": "Schwelle: ab {limit}",
    "limit: below {limit}": "Schwelle: unter {limit}",
    "Reachability": "Erreichbarkeit",
    "Disk space": "Speicherplatz",
    "Memory": "Arbeitsspeicher",
    "Load": "Last",
    "Services": "Dienste",
    "Reboot": "Neustart",
    "End of support": "Supportende",
    "Backup": "Backup",
    "Certificates": "Zertifikate",
    "Containers": "Container",
    "Updates": "Updates",
    "Vulnerabilities": "Schwachstellen",
    "The server was not queried yet.": "Der Server wurde noch nicht abgefragt.",
    "There is no current data.": "Es gibt keine aktuellen Daten.",
    "The data is {hours} hours old.": "Die Daten sind {hours} Stunden alt.",
    "Not everything could be checked: {reason}": "Nicht alles war prüfbar: {reason}",
    "Only {seen} of {total} were checked.": "Nur {seen} von {total} wurden geprüft.",
    "Could not be checked: {reason}": "Nicht prüfbar: {reason}",
    "Only basic data: there is no usable Python.": (
        "Nur Grunddaten, weil ein nutzbares Python fehlt."
    ),
    "The server answers.": "Der Server antwortet.",
    "The server cannot be queried: {reason}": "Der Server lässt sich nicht abfragen: {reason}",
    "The query failed on the server: {reason}": (
        "Die Abfrage ist auf dem Server fehlgeschlagen: {reason}"
    ),
    "The server does not answer: {reason}": "Der Server antwortet nicht: {reason}",
    "{mount} is mounted read-only.": "{mount} ist nur lesbar eingehängt.",
    "The size of {mount} is unknown.": "Die Größe von {mount} ist unbekannt.",
    "{mount} is {percent} % full.": "{mount} ist zu {percent} % voll.",
    "{mount} has used {percent} % of its inodes.": (
        "Auf {mount} sind {percent} % der Inodes belegt."
    ),
    "No file systems were found.": "Es wurden keine Dateisysteme gefunden.",
    "{percent} % of the memory is in use.": "{percent} % des Arbeitsspeichers sind belegt.",
    "The load per processor is {load} on average over 15 minutes.": (
        "Die Last je Prozessor beträgt im Mittel über 15 Minuten {load}."
    ),
    "Failed or constantly restarting services: {count} ({names})": (
        "Fehlgeschlagene oder ständig neu startende Dienste: {count} ({names})"
    ),
    "No service failed.": "Kein Dienst ist fehlgeschlagen.",
    "Kernel {newest} is installed, but {running} is running.": (
        "Kernel {newest} ist installiert, aber {running} läuft."
    ),
    "Updates need a reboot: {names}": "Updates brauchen einen Neustart: {names}",
    "Updates need a reboot.": "Updates brauchen einen Neustart.",
    "It is unknown whether a reboot is needed.": "Unbekannt, ob ein Neustart nötig ist.",
    "No reboot is needed.": "Kein Neustart nötig.",
    "The end of support of this system is unknown.": (
        "Das Supportende dieses Systems ist unbekannt."
    ),
    "Support for {system} ended on {date}.": "Der Support für {system} endete am {date}.",
    "{system} is supported until {date}.": "{system} wird bis {date} unterstützt.",
    "The list of support dates is outdated. Please update Hlidskjalf.": (
        "Die Liste der Supportdaten ist veraltet. Bitte Hlidskjalf aktualisieren."
    ),
    "No backup is known. Its location belongs in the variable hlid_backup_paths.": (
        "Es ist kein Backup bekannt. Sein Ort gehört in die Variable hlid_backup_paths."
    ),
    "The backup folder {path} is missing.": "Der Backup-Ordner {path} fehlt.",
    "There is no backup in {path}.": "In {path} liegt kein Backup.",
    "The newest backup in {path} is empty.": "Das neueste Backup in {path} ist leer.",
    "{path} has too many files to check.": "{path} enthält zu viele Dateien für die Prüfung.",
    "{name} failed: {reason}": "{name} ist fehlgeschlagen: {reason}",
    "{name} has not run since the last start.": ("{name} lief seit dem letzten Start noch nicht."),
    "The newest backup of {name} is {hours} hours old.": (
        "Das neueste Backup von {name} ist {hours} Stunden alt."
    ),
    "The expiry of {name} is unknown.": "Das Ablaufdatum von {name} ist unbekannt.",
    "{name} expired on {date}.": "{name} ist am {date} abgelaufen.",
    "{name} is valid until {date}.": "{name} ist bis {date} gültig.",
    "There are no certificates in {names}.": "In {names} liegen keine Zertifikate.",
    "No container engine is in use.": "Es gibt keine Container-Umgebung.",
    "All containers are fine: {count}": "Alle Container sind in Ordnung: {count}",
    "There are no containers.": "Es gibt keine Container.",
    "{name} keeps restarting.": "{name} startet ständig neu.",
    "{name} is dead.": "{name} ist im Zustand „dead“.",
    "{name} stopped with code {code}.": "{name} wurde mit Code {code} beendet.",
    "{name} is stopped.": "{name} ist gestoppt.",
    "{name} is not running: {state}": "{name} läuft nicht: {state}",
    "{name} is unhealthy.": "{name} meldet „unhealthy“.",
    "Restarts of {name}: {count}": "Neustarts von {name}: {count}",
    "Pending security updates: {count}.": "Ausstehende Sicherheitsupdates: {count}.",
    "Pending security updates: {count}, last update {days} days ago.": (
        "Ausstehende Sicherheitsupdates: {count}, letztes Update vor {days} Tagen."
    ),
    "No pending security updates, others: {count}.": (
        "Keine Sicherheitsupdates ausstehend, andere: {count}."
    ),
    "Vulnerabilities were not checked yet.": "Schwachstellen wurden noch nicht geprüft.",
    "Exploited CVEs: {count} ({names})": "Ausgenutzte CVEs: {count} ({names})",
    "Critical CVEs with an available fix: {count}.": "Kritische CVEs mit verfügbarem Fix: {count}.",
    "Critical CVEs without an update: {count}.": "Kritische CVEs ohne Update: {count}.",
    "High CVEs with an available fix: {count}.": "Hohe CVEs mit verfügbarem Fix: {count}.",
    "Urgent CVEs according to Red Hat, to be verified: {count}.": (
        "Laut Red Hat dringende CVEs, zu prüfen: {count}."
    ),
    "No urgent CVEs.": "Keine dringenden CVEs.",
    "Points that could not be checked: {count}.": "Nicht prüfbare Punkte: {count}.",
    # Overview, details and lists
    "Not checked ({count})": "Nicht geprüft ({count})",
    "nothing to rate": "nichts zu bewerten",
    "Area": "Bereich",
    "Reason": "Grund",
    "Property": "Eigenschaft",
    "Value": "Wert",
    "Select a server to see its details.": "Wähle einen Server aus, um Details zu sehen.",
    "Reachable from the internet": "Von außen erreichbar",
    "Vulnerabilities of such servers are listed first among equally severe ones.": (
        "Schwachstellen solcher Server stehen bei gleichem Schweregrad oben."
    ),
    "Operating system": "Betriebssystem",
    "Kernel": "Kernel",
    "Last start": "Letzter Start",
    "Virtualization": "Virtualisierung",
    "Processors and memory": "Prozessoren und Speicher",
    "File system {mount}": "Dateisystem {mount}",
    "Container {name}": "Container {name}",
    "Automatic updates": "Automatische Updates",
    "Disk health": "Zustand der Datenträger",
    "SSH service": "SSH-Dienst",
    "sudo rules": "sudo-Regeln",
    "Accounts": "Konten",
    "Open ports": "Offene Ports",
    "Firewall": "Firewall",
    "SELinux and AppArmor": "SELinux und AppArmor",
    "World-writable files": "Weltweit beschreibbare Dateien",
    "Time synchronization": "Zeitabgleich",
    "Name resolution": "Namensauflösung",
    "Logs": "Protokolle",
    "Not available on this server: {reason}": "Auf diesem Server nicht vorhanden: {reason}",
    "{reason} (missing right: {right})": "{reason} (fehlendes Recht: {right})",
    "Never checked: software installed without the package manager, libraries built "
    "into programs, and containers of ordinary users (rootless Podman).": (
        "Nie geprüft werden Software außerhalb der Paketverwaltung, fest in Programme "
        "eingebaute Bibliotheken und Container einzelner Benutzer (rootless Podman)."
    ),
    # List of vulnerabilities
    "CVE": "CVE",
    "Severity": "Schweregrad",
    "Exploited": "Ausgenutzt",
    "Likelihood": "EPSS",
    "Package": "Paket",
    "Remedy": "Abhilfe",
    "Servers": "Server",
    "Description": "Beschreibung",
    "Installed": "Installiert",
    "Probability of exploitation within 30 days (EPSS)": (
        "Wahrscheinlichkeit einer Ausnutzung innerhalb von 30 Tagen (EPSS)"
    ),
    "yes": "ja",
    "critical": "kritisch",
    "high": "hoch",
    "medium": "mittel",
    "low": "niedrig",
    "from {severity}": "ab {severity}",
    "All severities": "Alle Schweregrade",
    "CVE, package, server or text": "CVE, Paket, Server oder Text",
    "Remedy available": "Abhilfe vorhanden",
    "Hints from Red Hat": "Hinweise von Red Hat",
    "AlmaLinux and Rocky Linux only list what is fixed already. Red Hat also lists open "
    "vulnerabilities, but both build their own packages.": (
        "AlmaLinux und Rocky Linux nennen nur, was schon behoben ist. Red Hat nennt auch offene "
        "Schwachstellen, beide bauen ihre Pakete aber selbst."
    ),
    "Shown: {count} of {total}": "Angezeigt: {count} von {total}",
    "Select a vulnerability to see where it occurs.": (
        "Wähle eine Schwachstelle aus, um die betroffenen Server zu sehen."
    ),
    "Only {source} says so. Please verify it.": "Nur laut {source}, bitte prüfen.",
    "Open description in the browser": "Beschreibung im Browser öffnen",
    "update to {version}": "Update auf {version}",
    "fixed at Red Hat in {version}": "bei Red Hat behoben in {version}",
    "no fix planned": "kein Fix geplant",
    "no longer supported": "nicht mehr unterstützt",
    "still being examined": "wird noch untersucht",
    "fix postponed": "Fix verschoben",
    # Terminal
    "Open terminal": "Terminal öffnen",
    "Terminal on {host}": "Terminal auf {host}",
    "Close terminal": "Terminal schließen",
    "Open connections: {count}. Programs running there may be aborted. Close?": (
        "Offene Verbindungen: {count}. Dort laufende Programme brechen womöglich ab. Schließen?"
    ),
    "The connection is closed. Enter connects again.": (
        "Die Verbindung ist beendet. Enter verbindet neu."
    ),
    "The terminal could not be started: {reason}": ("Das Terminal konnte nicht starten: {reason}"),
    "Copy": "Kopieren",
    "Paste": "Einfügen",
    "{host} is not in the inventory.": "{host} steht nicht im Inventar.",
    "{host} is not connected by SSH.": "{host} wird nicht per SSH verbunden.",
    "The terminal cannot evaluate the template in {key} of {host}.": (
        "Das Terminal kann die Vorlage in {key} von {host} nicht auswerten."
    ),
    "{key} of {host} is invalid: {reason}": "{key} von {host} ist ungültig: {reason}",
    "{host} is not defined in hosts.yaml. Set {key} by hand.": (
        "{host} ist nicht in hosts.yaml definiert. Setze {key} von Hand."
    ),
    # Settings
    "Settings": "Einstellungen",
    "Settings…": "Einstellungen…",
    "minutes": "Minuten",
    "days": "Tage",
    "Query every:": "Abfrage alle:",
    "Keep measurements for:": "Messwerte aufbewahren:",
    "Threshold": "Schwelle",
    "An empty field switches the threshold off.": "Ein leeres Feld schaltet die Schwelle ab.",
    "Please check: {names}": "Bitte prüfen: {names}",
    "Please enter numbers only.": "Bitte nur Zahlen eingeben.",
    "Disk space in use, in percent": "Belegter Speicherplatz in Prozent",
    "Memory in use, in percent": "Belegter Arbeitsspeicher in Prozent",
    "Load per processor": "Last je Prozessor",
    "Failed services": "Fehlgeschlagene Dienste",
    "Pending reboot, days since the last start": (
        "Ausstehender Neustart, Tage seit dem letzten Start"
    ),
    "Days until the end of support, below": "Tage bis zum Supportende, unter",
    "Age of the backup in hours": "Alter des Backups in Stunden",
    "Days until a certificate expires, below": "Tage bis zum Ablauf eines Zertifikats, unter",
    "Restarts of a container": "Neustarts eines Containers",
    "Pending security updates, days since the last update": (
        "Ausstehende Sicherheitsupdates, Tage seit dem letzten Update"
    ),
    "Exploited CVEs": "Ausgenutzte CVEs",
    "Critical CVEs with an available fix": "Kritische CVEs mit verfügbarem Fix",
    "Critical CVEs without an update": "Kritische CVEs ohne Update",
    "High CVEs with an available fix": "Hohe CVEs mit verfügbarem Fix",
    "Measurements are outdated after hours": "Messwerte veralten nach Stunden",
    "Package data is outdated after hours": "Paketdaten veralten nach Stunden",
    "Vulnerability data is outdated after days": "Schwachstellendaten veralten nach Tagen",
    # Credentials
    "Credentials…": "Zugangsdaten…",
    "Credentials": "Zugangsdaten",
    "Remove": "Entfernen",
    "Save": "Speichern",
    "Type:": "Art:",
    "Applies to:": "Gilt für:",
    "Password:": "Passwort:",
    "All servers": "Alle Server",
    "Group {name}": "Gruppe {name}",
    "Server {name}": "Server {name}",
    "SSH password": "SSH-Passwort",
    "sudo password": "sudo-Passwort",
    "missing on this computer": "fehlt auf diesem Rechner",
    # Add server
    "Add server": "Server hinzufügen",
    "Default": "Standard",
    "Groups:": "Gruppen:",
    "Address:": "Adresse:",
    "User:": "Benutzer:",
    "Port:": "Port:",
    "separated by commas": "durch Kommas getrennt",
    "Fields left empty are taken from the SSH configuration.": (
        "Leere Felder werden aus der SSH-Konfiguration übernommen."
    ),
    # Imports
    "Import from SSH configuration": "Aus der SSH-Konfiguration importieren",
    "No servers were found in {path}.": "In {path} wurden keine Server gefunden.",
    "Choose Ansible inventory": "Ansible-Inventar auswählen",
    "Import finished": "Import abgeschlossen",
    "Added: {count}": "Hinzugefügt: {count}",
    "Already present: {names}": "Bereits vorhanden: {names}",
    "Left out because they contain credentials:": "Ausgelassen, weil sie Zugangsdaten enthalten:",
    "Existing group variables were kept:": "Vorhandene Gruppenvariablen wurden behalten:",
    # Delete workspace
    "Delete workspace": "Arbeitsbereich löschen",
    "This deletes the measurements, logs and keyring entries of this workspace on this "
    "computer. It cannot be undone.": (
        "Damit werden Messwerte, Protokolle und Schlüsselbund-Einträge dieses "
        "Arbeitsbereichs auf diesem Rechner gelöscht. Das lässt sich nicht rückgängig machen."
    ),
    "Also move this folder to the trash:": "Auch diesen Ordner in den Papierkorb legen:",
    "Type the name “{name}” to confirm:": "Zur Bestätigung den Namen „{name}“ eintippen:",
    "Delete": "Löschen",
    "The workspace was deleted, but entries may be left in the keyring. {reason}": (
        "Der Arbeitsbereich wurde gelöscht, im Schlüsselbund können aber Einträge "
        "zurückgeblieben sein. {reason}"
    ),
    "The workspace was deleted, but {path} could not be moved to the trash.": (
        "Der Arbeitsbereich wurde gelöscht, {path} konnte aber nicht in den Papierkorb "
        "gelegt werden."
    ),
    # Errors from the core
    "{path} does not exist.": "{path} gibt es nicht.",
    "{path} cannot be read: {reason}": "{path} kann nicht gelesen werden: {reason}",
    "{path} is not valid YAML: {reason}": "{path} ist kein gültiges YAML: {reason}",
    "{path} cannot be written: {reason}": "{path} kann nicht geschrieben werden: {reason}",
    "The workspace needs a name.": "Der Arbeitsbereich braucht einen Namen.",
    "{path} is not empty.": "{path} ist nicht leer.",
    "{path} is not a workspace: workspace.yaml is missing.": (
        "{path} ist kein Arbeitsbereich: workspace.yaml fehlt."
    ),
    "{path} must contain key-value pairs.": "{path} muss Schlüssel-Wert-Paare enthalten.",
    "{path} was written by a newer version of Hlidskjalf.": (
        "{path} stammt von einer neueren Version von Hlidskjalf."
    ),
    "{path} is invalid: {reason}": "{path} ist ungültig: {reason}",
    "{path} is a copy of {other}. Give it a new “id” in workspace.yaml first.": (
        "{path} ist eine Kopie von {other}. Trage dort zuerst eine neue „id“ in workspace.yaml ein."
    ),
    "{program} was not found. Is Ansible installed?": (
        "{program} wurde nicht gefunden. Ist Ansible installiert?"
    ),
    "Reading {path} took longer than {seconds} seconds.": (
        "Das Lesen von {path} hat länger als {seconds} Sekunden gedauert."
    ),
    "Ansible cannot read {path}: {reason}": "Ansible kann {path} nicht lesen: {reason}",
    "{host} already exists in this workspace.": (
        "{host} gibt es in diesem Arbeitsbereich bereits."
    ),
    "{host} is not defined in hosts.yaml and has to be removed by hand.": (
        "{host} steht nicht in hosts.yaml und muss von Hand entfernt werden."
    ),
    "“{value}” is not a valid server name.": "„{value}“ ist kein gültiger Servername.",
    "“{value}” is not a valid address.": "„{value}“ ist keine gültige Adresse.",
    "“{value}” is not a valid user name.": "„{value}“ ist kein gültiger Benutzername.",
    "“{value}” is not a valid port.": "„{value}“ ist kein gültiger Port.",
    "“{value}” is not a valid group name. Letters, digits and underscores are allowed.": (
        "„{value}“ ist kein gültiger Gruppenname. Erlaubt sind Buchstaben, Ziffern und "
        "Unterstriche."
    ),
    "“{key}” in hosts.yaml must contain key-value pairs.": (
        "„{key}“ in hosts.yaml muss Schlüssel-Wert-Paare enthalten."
    ),
    "The desktop keyring is not available: {reason}": (
        "Der Schlüsselbund ist nicht verfügbar: {reason}"
    ),
    "The desktop keyring is locked.": "Der Schlüsselbund ist gesperrt.",
    "The database {path} cannot be used: {reason}": (
        "Die Datenbank {path} kann nicht verwendet werden: {reason}"
    ),
    "The database {path} was written by a newer version of Hlidskjalf.": (
        "Die Datenbank {path} stammt von einer neueren Version von Hlidskjalf."
    ),
    "The local data in {path} cannot be deleted: {reason}": (
        "Die lokalen Daten in {path} können nicht gelöscht werden: {reason}"
    ),
    "The list of workspaces in {path} cannot be read: {reason}": (
        "Die Liste der Arbeitsbereiche in {path} kann nicht gelesen werden: {reason}"
    ),
    "The list of workspaces in {path} cannot be written: {reason}": (
        "Die Liste der Arbeitsbereiche in {path} kann nicht geschrieben werden: {reason}"
    ),
    # kernel modules and workarounds
    "TLS in the kernel is no longer available. Most programs then encrypt by "
    "themselves, but NFS and NVMe over TLS stop working.": (
        "TLS im Kernel ist dann nicht mehr verfügbar. Die meisten Programme "
        "verschlüsseln dann selbst, NFS und NVMe über TLS funktionieren aber nicht mehr."
    ),
    "There is no known workaround with the module {name}.": (
        "Für das Modul {name} ist kein Workaround bekannt."
    ),
    "Hlidskjalf did not block the module {name} on {host}.": (
        "Das Modul {name} auf {host} wurde nicht von Hlidskjalf gesperrt."
    ),
    "Changes of {host} are not possible with this app.": (
        "Änderungen an {host} sind mit dieser App nicht möglich."
    ),
    "The plan changes no packages.": ("Der Plan ändert keine Pakete."),
    "{name} is built into the kernel and cannot be blocked.": (
        "{name} steckt fest im Kernel und lässt sich nicht sperren."
    ),
    "Other modules need {name} and would be missing after the next restart: {names}": (
        "Andere Module brauchen {name} und würden nach dem nächsten Neustart fehlen: {names}"
    ),
    "The server needs {name} for its disks or its network.": (
        "Der Server braucht {name} für seine Datenträger oder sein Netzwerk."
    ),
    "{name} is in use. The block only takes effect after a restart, until then the "
    "server stays vulnerable.": (
        "{name} wird benutzt. Die Sperre wirkt erst nach einem Neustart, bis dahin "
        "bleibt der Server verwundbar."
    ),
    "The running kernel has no module {name}.": ("Der laufende Kernel hat kein Modul {name}."),
    "{name} is blocked already, by another file.": (
        "{name} ist bereits gesperrt, durch eine andere Datei."
    ),
    "{name} can be blocked right away.": ("{name} lässt sich sofort sperren."),
    "There is no block of {name} by Hlidskjalf.": (
        "Es gibt keine Sperre von {name} durch Hlidskjalf."
    ),
    "Without the block the server is vulnerable again: {names}": (
        "Ohne die Sperre ist der Server wieder verwundbar: {names}"
    ),
    "It is unknown whether the running kernel is fixed.": (
        "Ob der laufende Kernel den Fix enthält, ist nicht bekannt."
    ),
    "The running kernel is not vulnerable any more.": (
        "Der laufende Kernel ist nicht mehr verwundbar."
    ),
    "The block of {name} is still there.": ("Die Sperre von {name} ist noch da."),
    "{name} is still blocked by another file.": (
        "{name} ist weiterhin durch eine andere Datei gesperrt."
    ),
    "The block of {name} is removed.": ("Die Sperre von {name} ist entfernt."),
    "{name} is not blocked.": ("{name} ist nicht gesperrt."),
    "{name} is blocked, but still loaded until the next restart.": (
        "{name} ist gesperrt, aber bis zum nächsten Neustart noch geladen."
    ),
    "{name} was loaded in spite of the block.": ("{name} wurde trotz der Sperre geladen."),
    "{name} is blocked and not loaded.": ("{name} ist gesperrt und nicht geladen."),
    "There is no workaround on this server.": ("Auf diesem Server gibt es keinen Workaround."),
    "{name} is blocked because of {names}, but still loaded. Until a restart this has no effect.": (
        "{name} ist wegen {names} gesperrt, aber noch geladen. Bis zu einem Neustart "
        "wirkt die Sperre nicht."
    ),
    "{name} is blocked because of {names}, which is not reported any more. The block "
    "may not be needed any longer.": (
        "{name} ist wegen {names} gesperrt, das nicht mehr gemeldet wird. Die Sperre ist "
        "möglicherweise nicht mehr nötig."
    ),
    "{name} is blocked because of {names}. There is an update now.": (
        "{name} ist wegen {names} gesperrt. Inzwischen gibt es ein Update."
    ),
    "{name} is blocked because of {names}. Whether the kernel is fixed is unknown.": (
        "{name} ist wegen {names} gesperrt. Ob der Kernel den Fix enthält, ist nicht bekannt."
    ),
    "{name} is blocked because of {names}, waiting for an update.": (
        "{name} ist wegen {names} gesperrt und wartet auf ein Update."
    ),
    "The block of {name} because of {names} is gone.": (
        "Die Sperre von {name} wegen {names} ist weg."
    ),
    "The running kernel is still vulnerable: {names}": (
        "Der laufende Kernel ist noch verwundbar: {names}"
    ),
    "The block could not be removed: {reason}": ("Die Sperre ließ sich nicht entfernen: {reason}"),
    "mitigated, {name} is blocked: {remedy}": ("abgemildert, {name} ist gesperrt: {remedy}"),
    "Workarounds": ("Workarounds"),
    "Kernel modules": ("Kernel-Module"),
    "A change is running": "Eine Änderung läuft",
    "A plan or a change is being worked on in this workspace. Please wait.": (
        "In diesem Arbeitsbereich wird gerade ein Plan erstellt oder eine Änderung "
        "ausgeführt. Bitte warten."
    ),
    "After a reboot, the block of these modules is removed: {names}": (
        "Nach einem Neustart wird die Sperre dieser Module entfernt: {names}"
    ),
    "After the change": "Nach der Änderung",
    "Afterwards": "Danach",
    "All servers are finished and were checked afterwards.": (
        "Alle Server sind fertig und wurden danach geprüft."
    ),
    "All updates": "Alle Updates",
    "Allow the removal of packages if an update needs it": (
        "Entfernen von Paketen erlauben, wenn ein Update es verlangt"
    ),
    "An earlier change has ended. Its result is in the log.": (
        "Eine frühere Änderung ist beendet. Das Ergebnis steht im Protokoll."
    ),
    "Approve and carry out": "Freigeben und ausführen",
    "Approve and carry out…": "Freigeben und ausführen…",
    "Approve change": "Änderung freigeben",
    "Approved": "Freigegeben",
    "Block kernel module {name}": "Kernel-Modul {name} sperren",
    "Block the kernel module {name} until there is a fix ({cves})": (
        "Kernel-Modul {name} sperren, bis es eine Korrektur gibt ({cves})"
    ),
    "By": "Von",
    "Change": "Änderung",
    "Changes are being carried out in: {names}. The server that has begun goes on by "
    "itself, and its result is looked up at the next start. An approved reboot that "
    "has not begun and the servers after it do not take place. Close?": (
        "Änderungen laufen in: {names}. Der begonnene Server macht allein weiter, sein "
        "Ergebnis wird beim nächsten Start nachgeholt. Ein freigegebener, noch nicht "
        "begonnener Neustart und die folgenden Server entfallen. Schließen?"
    ),
    "Check": "Prüfpunkt",
    "Check again": "Erneut prüfen",
    "Checked: {time}": "Geprüft: {time}",
    "Checks": "Vorprüfung",
    "Close": "Schließen",
    "Configuration files": "Konfigurationsdateien",
    "Create plan": "Plan erstellen",
    "Created: {time}": "Erstellt: {time}",
    "Details": "Einzelheiten",
    "Discard": "Verwerfen",
    "Download: {size}": "Download: {size}",
    "Effect": "Wirkung",
    "Ended: {time}": "Beendet: {time}",
    "Every removal still has to be confirmed separately.": (
        "Jedes Entfernen muss trotzdem einzeln bestätigt werden."
    ),
    "For updates, the servers fetch the current package data. Apart from that, "
    "planning changes nothing on them.": (
        "Bei Updates holen die Server die aktuellen Paketdaten. Sonst ändert das Planen "
        "dort nichts."
    ),
    "Held packages": "Gehaltene Pakete",
    "If the module is in use, the block only takes effect after a reboot.": (
        "Ist das Modul in Benutzung, wirkt die Sperre erst nach einem Neustart."
    ),
    "It is still unknown how an earlier change ended.": (
        "Wie eine frühere Änderung ausging, ist noch unbekannt."
    ),
    "Kernel module": "Kernel-Modul",
    "Lock": "Sperre",
    "Log": "Protokoll",
    "Look again": "Erneut nachsehen",
    "Looking up how an earlier change ended.": (
        "Das Ergebnis einer früheren Änderung wird abgefragt."
    ),
    "Looks at the ticked servers again. Nothing is changed.": (
        "Prüft die angehakten Server erneut. Dabei ändert sich nichts."
    ),
    "Maintenance window": "Wartungsfenster",
    "Move down": "Nach unten",
    "Move up": "Nach oben",
    "New": "Neu",
    "No further server begins after this one.": "Danach beginnt kein weiterer Server.",
    "Only the packages of this vulnerability": "Nur die Pakete dieser Schwachstelle",
    "Only these packages:": "Nur diese Pakete:",
    "Only these packages: {names}": "Nur diese Pakete: {names}",
    "Output": "Ausgabe",
    "Package data": "Paketdaten",
    "Package manager": "Paketverwaltung",
    "Package state": "Paketstand",
    "Packages": "Pakete",
    "Packages: {count}": "Pakete: {count}",
    "Permissions": "Rechte",
    "Plan": "Plan",
    "Plan change": "Änderung planen",
    "Plan change…": "Änderung planen…",
    "Plan remedy…": "Abhilfe planen…",
    "Plans": "Pläne",
    "Plans ({count})": "Pläne ({count})",
    "Please make sure that there is a current backup or snapshot of each server. "
    "Hlidskjalf cannot undo an update.": (
        "Bitte vorher sicherstellen, dass es von jedem Server ein aktuelles Backup oder "
        "einen Snapshot gibt. Hlidskjalf kann ein Update nicht rückgängig machen."
    ),
    "Reboot started: {time}": "Neustart begonnen: {time}",
    "Remove block of {name}": "Sperre von {name} entfernen",
    "Remove the block of the kernel module {name}": "Sperre des Kernel-Moduls {name} entfernen",
    "Remove {package} {version} from {host}": "{package} {version} von {host} entfernen",
    "Result": "Ergebnis",
    "Security updates": "Sicherheitsupdates",
    "Servers:": "Server:",
    "Show": "Anzeigen",
    "Source": "Quelle",
    "Started: {time}": "Begonnen: {time}",
    "Step": "Schritt",
    "Stopped before {host}. Nothing was changed there.": (
        "Vor {host} angehalten. Dort wurde nichts geändert."
    ),
    "The app was closed while {host} was being changed.": (
        "Die App wurde geschlossen, während {host} geändert wurde."
    ),
    "The block of the kernel module was removed.": "Die Sperre des Kernel-Moduls wurde entfernt.",
    "The change begins.": "Die Änderung beginnt.",
    "The checks are more than 15 minutes old by now. Please approve again.": (
        "Die Vorprüfung ist inzwischen älter als 15 Minuten. Bitte erneut freigeben."
    ),
    "The checks do not allow a change of: {names}. Untick these servers, or remove "
    "the cause and check again.": (
        "Die Vorprüfung lässt keine Änderung zu bei: {names}. Bitte den Haken dieser "
        "Server entfernen oder die Ursache beheben und erneut prüfen."
    ),
    "The current server is finished first. The ones after it are not touched.": (
        "Der laufende Server wird zu Ende geführt. Die folgenden bleiben unberührt."
    ),
    "The package data may be outdated: {reason}": (
        "Die Paketdaten sind vielleicht veraltet: {reason}"
    ),
    "The server is not restarted.": "Der Server wird nicht neu gestartet.",
    "The server is restarted afterwards.": "Der Server wird danach neu gestartet.",
    "The servers are changed one after the other, from top to bottom. The next one "
    "only begins if the one before is fine afterwards.": (
        "Die Server werden nacheinander von oben nach unten geändert. Der nächste beginnt"
        " erst, wenn der vorige danach in Ordnung ist."
    ),
    "There is no end yet: it is still running, or the app was cut off.": (
        "Noch kein Ende: Die Änderung läuft noch, oder die App wurde unterbrochen."
    ),
    "There is no executable plan: {reason}": "Es gibt keinen ausführbaren Plan: {reason}",
    "There is no plan. Nothing is changed without one.": (
        "Es gibt keinen Plan. Ohne Plan wird nichts geändert."
    ),
    "Without a reboot, {count} vulnerabilities stay open although they are fixed.": (
        "Ohne Neustart bleiben {count} Schwachstellen offen, obwohl die Korrektur installiert ist."
    ),
    "Workaround": "Workaround",
    "Workspace {name}. The servers are changed in this order:": (
        "Arbeitsbereich {name}. Die Server werden in dieser Reihenfolge geändert:"
    ),
    "approved, not started": "freigegeben, nicht begonnen",
    "being changed": "wird geändert",
    "being planned": "wird geplant",
    "blocked": "blockiert",
    "blocked: {names}": "blockiert: {names}",
    "cannot be checked": "nicht prüfbar",
    "carried out": "ausgeführt",
    "checked": "geprüft",
    "checking": "wird geprüft",
    "compared": "verglichen",
    "comparing with the state before": "wird mit dem Stand davor verglichen",
    "effect unknown": "Wirkung unbekannt",
    "end unknown": "Ausgang unbekannt",
    "ended": "beendet",
    "failed": "fehlgeschlagen",
    "finished": "fertig",
    "fixed": "behoben",
    "fixed {fixed}, after a reboot {later}, open {open}": (
        "behoben {fixed}, nach Neustart {later}, offen {open}"
    ),
    "held in policies.yaml": "in policies.yaml gehalten",
    "held on the server": "auf dem Server gehalten",
    "in a container image": "in einem Container-Image",
    "incomplete": "unvollständig",
    "interrupted": "unterbrochen",
    "mitigated, {name} is blocked": "abgemildert, {name} ist gesperrt",
    "new": "neu",
    "no": "nein",
    "no answer, the change may be running": "keine Antwort, die Änderung läuft vielleicht",
    "not checked": "nicht geprüft",
    "not possible": "nicht möglich",
    "not released for this server yet": "für diesen Server noch nicht freigegeben",
    "not started": "nicht begonnen",
    "not updated": "nicht aktualisiert",
    "nothing to update": "nichts zu aktualisieren",
    "only Red Hat says so": "nur laut Red Hat",
    "only possible by removing packages, or blocked by dependencies": (
        "nur mit Entfernen von Paketen möglich oder durch Abhängigkeiten verhindert"
    ),
    "package is held": "Paket ist gehalten",
    "package names, separated by commas": "Paketnamen, durch Kommas getrennt",
    "passed": "bestanden",
    "passed, open points: {count}": "bestanden, offene Punkte: {count}",
    "plan outdated, nothing changed": "Plan veraltet, nichts geändert",
    "refused by the server, nothing changed": "vom Server abgelehnt, nichts geändert",
    "removals: {count}": "davon entfernt: {count}",
    "removing the block": "Sperre wird entfernt",
    "restarting": "startet neu",
    "risk accepted: {reason}": "Risiko akzeptiert: {reason}",
    "running": "läuft",
    "started, end unknown": "begonnen, Ausgang unbekannt",
    "stays open": "bleibt offen",
    "update": "Update",
    "update is not in the package sources of the server": (
        "Update fehlt in den Paketquellen des Servers"
    ),
    "update is not part of this plan": "Update gehört nicht zu diesem Plan",
    "waiting": "wartet",
    "warning": "Warnung",
    "will be removed": "wird entfernt",
    "{host} ({number} of {count}): {step}": "{host} ({number} von {count}): {step}",
    "A permission is missing in the cluster: {reason}": "Im Cluster fehlt ein Recht: {reason}",
    "The answer of the cluster is unreadable.": "Die Antwort des Clusters ist nicht lesbar.",
    "The certificate of the cluster is not valid: {reason}": (
        "Das Zertifikat des Clusters ist nicht gültig: {reason}"
    ),
    "The cluster cannot be queried: {reason}": "Der Cluster kann nicht abgefragt werden: {reason}",
    "The cluster cannot be reached: {reason}": "Der Cluster ist nicht erreichbar: {reason}",
    "The cluster does not answer.": "Der Cluster antwortet nicht.",
    "The cluster rejected the login.": "Der Cluster hat die Anmeldung abgelehnt.",
    "The context {context} leads to another cluster than the one that was added as "
    "{name}. Nothing is read from it.": (
        "Der Kontext {context} führt zu einem anderen Cluster als dem, der als {name} "
        "eingetragen wurde. Er wird nicht abgefragt."
    ),
    "The context {name} is not in {path}.": "Der Kontext {name} steht nicht in {path}.",
    "The kubeconfig is in the folder of the workspace. It holds credentials, and the "
    "folder is meant to be passed on. Please move it somewhere else.": (
        "Die kubeconfig liegt im Ordner des Arbeitsbereichs. Sie enthält Zugangsdaten, "
        "und der Ordner ist zum Weitergeben gedacht. Bitte an einen anderen Ort "
        "verschieben."
    ),
    "The kubeconfig starts a program to log in that was not agreed to: {command}": (
        "Die kubeconfig startet zur Anmeldung ein Programm, dem nicht zugestimmt wurde: {command}"
    ),
    "The kubeconfig switches off the check of the cluster's certificate.": (
        "Die kubeconfig schaltet die Prüfung des Cluster-Zertifikats ab."
    ),
    "The program that logs in to the cluster failed: {reason}": (
        "Das Programm zur Anmeldung am Cluster ist fehlgeschlagen: {reason}"
    ),
    "These credentials must not read everything that is needed: {names}": (
        "Mit diesen Zugangsdaten ist nicht alles lesbar, was gebraucht wird: {names}"
    ),
    "kubectl was not found.": "kubectl wurde nicht gefunden.",
    "kubectl {client} is not made for a cluster with version {server}.": (
        "kubectl {client} ist für einen Cluster mit Version {server} nicht vorgesehen."
    ),
    "{name} is already in the list.": "{name} ist schon eingetragen.",
    "{name} is not in the list.": "{name} ist nicht eingetragen.",
    "{path} is not a kubeconfig.": "{path} ist keine kubeconfig.",
    "A ClusterRole that allows what this app reads and nothing else. Whoever "
    "manages the cluster can create it. The app never does that itself.": (
        "Eine ClusterRole, die genau das erlaubt, was diese App liest. Anlegen kann "
        "sie, wer den Cluster verwaltet. Die App legt sie nie selbst an."
    ),
    "Add cluster": "Cluster hinzufügen",
    "Add cluster…": "Cluster hinzufügen…",
    "All applications have enough pods: {count}": "Alle Anwendungen haben genug Pods: {count}",
    "All nodes are ready: {count}": "Alle Nodes sind bereit: {count}",
    "All pods are fine: {count}": "Alle Pods sind in Ordnung: {count}",
    "Allow": "Erlauben",
    "Allow login program…": "Anmeldeprogramm erlauben…",
    "Allow this program": "Dieses Programm erlauben",
    "Applications": "Anwendungen",
    "Applications without a running pod: {count} ({names})": (
        "Anwendungen ohne laufenden Pod: {count} ({names})"
    ),
    "Applications with too few pods: {count} ({names})": (
        "Anwendungen mit zu wenigen Pods: {count} ({names})"
    ),
    "Choose kubeconfig": "kubeconfig wählen",
    "Cluster": "Cluster",
    "Clusters": "Cluster",
    "Context": "Kontext",
    "Context:": "Kontext:",
    "Control plane": "Control Plane",
    "Copy role for reading": "Rolle zum Lesen kopieren",
    "Different from Git in {tool}: {count} ({names})": (
        "Abweichend von Git in {tool}: {count} ({names})"
    ),
    "Failed in {tool}: {count} ({names})": "Fehlgeschlagen in {tool}: {count} ({names})",
    "Failed jobs: {count} ({names})": "Fehlgeschlagene Jobs: {count} ({names})",
    "Failed pods that were left behind: {count} ({names})": (
        "Liegen gebliebene fehlgeschlagene Pods: {count} ({names})"
    ),
    "From {path}": "Aus {path}",
    "GitOps": "GitOps",
    "How full volumes are cannot be read without far-reaching rights.": (
        "Wie voll Volumes sind, ist ohne weitreichende Rechte nicht lesbar."
    ),
    "Login program of {name}": "Anmeldeprogramm von {name}",
    "Lost volumes: {count} ({names})": "Verlorene Volumes: {count} ({names})",
    "More problems that are not listed: {count}": (
        "Weitere Probleme, die nicht aufgeführt sind: {count}"
    ),
    "Neither ArgoCD nor Flux is installed.": "Weder ArgoCD noch Flux ist installiert.",
    "No clusters yet. A cluster is added from a kubeconfig.": (
        "Noch keine Cluster. Ein Cluster wird aus einer kubeconfig hinzugefügt."
    ),
    "Node {name}": "Node {name}",
    "Nodes": "Nodes",
    "Nodes that are not ready: {count} ({names})": (
        "Nodes, die nicht bereit sind: {count} ({names})"
    ),
    "Nodes that take no new pods (cordon): {count} ({names})": (
        "Nodes, die keine neuen Pods annehmen (cordon): {count} ({names})"
    ),
    "Only the path and the context are stored in the workspace. The app only reads "
    "from the cluster and never uses the active context.": (
        "Im Arbeitsbereich stehen nur Pfad und Kontext. Die App liest nur aus dem "
        "Cluster und verwendet nie den aktiven Kontext."
    ),
    "Paused in {tool}: {count} ({names})": "Pausiert in {tool}: {count} ({names})",
    "Pods": "Pods",
    "Pods in an unknown state: {count} ({names})": (
        "Pods in unbekanntem Zustand: {count} ({names})"
    ),
    "Pods that cannot be ended: {count} ({names})": (
        "Pods, die sich nicht beenden lassen: {count} ({names})"
    ),
    "Pods that cannot be started: {count} ({names})": (
        "Pods, die sich nicht starten lassen: {count} ({names})"
    ),
    "Pods that do not get ready: {count} ({names})": (
        "Pods, die nicht bereit werden: {count} ({names})"
    ),
    "Pods that keep crashing: {count} ({names})": (
        "Pods, die ständig abstürzen: {count} ({names})"
    ),
    "Pods that no node takes: {count} ({names})": (
        "Pods, die kein Node annimmt: {count} ({names})"
    ),
    "Pods whose image cannot be loaded: {count} ({names})": (
        "Pods, deren Image nicht geladen werden kann: {count} ({names})"
    ),
    "Remove cluster": "Cluster entfernen",
    "Remove {name} from the list? The cluster itself is not changed.": (
        "{name} aus der Liste entfernen? Der Cluster selbst wird nicht verändert."
    ),
    "Select a cluster to see its details.": "Einen Cluster auswählen, um Details zu sehen.",
    "Server or cluster": "Server oder Cluster",
    "The certificate of {name} could not be read: {reason}": (
        "Das Zertifikat von {name} konnte nicht gelesen werden: {reason}"
    ),
    "The cluster answers.": "Der Cluster antwortet.",
    "The cluster does not know this: {reason}": "Der Cluster kennt das nicht: {reason}",
    "The cluster has no nodes.": "Der Cluster hat keine Nodes.",
    "The cluster was not queried yet.": "Der Cluster wurde noch nicht abgefragt.",
    "The clusters could not be read.": "Die Cluster konnten nicht gelesen werden.",
    "The end of support of Kubernetes {name} is unknown.": (
        "Das Supportende von Kubernetes {name} ist unbekannt."
    ),
    "There are no applications.": "Es gibt keine Anwendungen.",
    "There are no pods.": "Es gibt keine Pods.",
    "There are no volumes.": "Es gibt keine Volumes.",
    "This kubeconfig has no context.": "Diese kubeconfig enthält keinen Kontext.",
    "To log in, this kubeconfig starts a program on your computer with your "
    "rights:\n\n{command}\n\nOnly allow it if you know where the kubeconfig comes "
    "from. If the call changes, the app asks again.": (
        "Zur Anmeldung startet diese kubeconfig ein Programm auf diesem Rechner mit den"
        " eigenen Rechten:\n\n{command}\n\nNur erlauben, wenn klar ist, woher die "
        "kubeconfig stammt. Ändert sich der Aufruf, fragt die App erneut."
    ),
    "Unknown state in {tool}: {count} ({names})": (
        "Unbekannter Zustand in {tool}: {count} ({names})"
    ),
    "Version": "Version",
    "Volumes": "Volumes",
    "Volumes that are not provided: {count} ({names})": (
        "Volumes, die nicht bereitgestellt werden: {count} ({names})"
    ),
    "Worker": "Worker",
    "kubeconfig": "kubeconfig",
    "kubeconfig:": "kubeconfig:",
    "{apps} with {pods} pods": "{apps} mit {pods} Pods",
    "{name} could not be read: {reason}": "{name} konnte nicht gelesen werden: {reason}",
    "{name} reports a problem: {reason}": "{name} meldet ein Problem: {reason}",
    "{name} was added, but not everything can be checked.": (
        "{name} wurde hinzugefügt, aber nicht alles ist prüfbar."
    ),
    "{name} was not issued: {reason}": "{name} wurde nicht ausgestellt: {reason}",
    "{provider} has its own support dates. Version: {version}": (
        "{provider} hat eigene Supportzeiten. Version: {version}"
    ),
    "{tool}: everything as in Git ({count})": "{tool}: alles wie in Git ({count})",
    "Not part of the regular query.": "Gehört nicht zur regelmäßigen Abfrage.",
    "A virtual machine ({kind}) has no disks of its own. Check them on the host.": (
        "Eine virtuelle Maschine ({kind}) hat keine eigenen Datenträger. Prüfe sie auf dem Host."
    ),
    " and {count} more": " und {count} weitere",
    "All servers and clusters": "Alle Server und Cluster",
    "Cluster {name}": "Cluster {name}",
    "Images": "Images",
    "Registry login": "Registry-Anmeldung",
    "Registry:": "Registry:",
    "Servers and clusters": "Server und Cluster",
    "The images in use are unknown, because the pods were not readable.": (
        "Welche Images laufen, ist unbekannt, weil die Pods nicht lesbar waren."
    ),
    "There is no data from this cluster yet.": ("Von diesem Cluster liegen noch keine Daten vor."),
    "User name:": "Benutzername:",
    "for example ghcr.io or registry.example.com:5000": (
        "zum Beispiel ghcr.io oder registry.example.com:5000"
    ),
    "{count} by architecture, not examinable: {unusable}": (
        "{count} nach Architektur, nicht untersuchbar: {unusable}"
    ),
    "The image {image} has not been loaded yet and is not examined.": (
        "Das Image {image} wurde noch nicht geladen und wird nicht untersucht."
    ),
    "The image {image} exists only on the nodes, not in a registry, and is not examined.": (
        "Das Image {image} gibt es nur auf den Nodes und in keiner Registry. Es wird "
        "nicht untersucht."
    ),
    "The node of the image {image} is unknown, and so is its architecture.": (
        "Der Node des Images {image} und damit seine Architektur sind unbekannt."
    ),
    "The image {image} is not examined.": "Das Image {image} wird nicht untersucht.",
    "Packages in the image {image} that do not come from its distribution are not "
    "checked: {names}": (
        "Pakete im Image {image}, die nicht aus seiner Distribution stammen, werden "
        "nicht geprüft: {names}"
    ),
    "API address:": "API-Adresse:",
    "Application": "Anwendung",
    "Claimed by several tools: {tools}": "Von mehreren Werkzeugen beansprucht: {tools}",
    "Flux names the HelmRelease {name}, which does not exist.": (
        "Flux nennt das HelmRelease {name}, das es nicht gibt."
    ),
    "Flux names the Kustomization {name}, which does not exist.": (
        "Flux nennt die Kustomization {name}, die es nicht gibt."
    ),
    "ArgoCD names the application {name}, which does not exist.": (
        "ArgoCD nennt die Anwendung {name}, die es nicht gibt."
    ),
    "ArgoCD names the application {name}, which exists several times.": (
        "ArgoCD nennt die Anwendung {name}, die es mehrfach gibt."
    ),
    "GitLab is not reachable: {reason}": "GitLab ist nicht erreichbar: {reason}",
    "GitLab does not accept the token.": "GitLab nimmt das Token nicht an.",
    "The token has no right to read this project.": ("Das Token darf dieses Projekt nicht lesen."),
    "GitLab does not know this project, or the token may not see it.": (
        "GitLab kennt dieses Projekt nicht, oder das Token darf es nicht sehen."
    ),
    "GitLab answered with an error: {status}": (
        "GitLab hat mit einem Fehler geantwortet: {status}"
    ),
    "The answer of GitLab is unreadable.": "Die Antwort von GitLab ist nicht lesbar.",
    "GitLab token": "GitLab-Token",
    "It is unknown who manages the applications.": (
        "Es ist nicht bekannt, wer die Anwendungen verwaltet."
    ),
    "Made from a Helm chart, but not installed as a release.": (
        "Aus einem Helm-Chart erzeugt, aber nicht als Release installiert."
    ),
    "Managed by": "Verwaltet von",
    "Managed by: {tools}": "Verwaltet von: {tools}",
    "More applications whose owner is not kept: {count}": (
        "Weitere Anwendungen, deren Verwalter nicht gespeichert ist: {count}"
    ),
    "More open merge requests that are not listed: {count}": (
        "Weitere offene Merge Requests, die nicht aufgeführt sind: {count}"
    ),
    "Open merge request !{iid}: {title}": "Offener Merge Request !{iid}: {title}",
    "Open merge requests": "Offene Merge Requests",
    "Open merge requests in {repo} are not checked: no GitLab access for {host}.": (
        "Offene Merge Requests in {repo} sind nicht geprüft: kein GitLab-Zugang für {host}."
    ),
    "Open merge requests in {repo} are not checked: {reason}": (
        "Offene Merge Requests in {repo} sind nicht geprüft: {reason}"
    ),
    "Origin": "Herkunft",
    "Owner unclear: {count} ({names})": "Verwalter unklar: {count} ({names})",
    "Server:": "Server:",
    "Token:": "Token:",
    "as in the URLs of the repositories": "wie in den URLs der Repositories",
    "defined by {owner}": "festgelegt durch {owner}",
    "empty: https:// and the server above": "leer: https:// und der Server oben",
    "nobody": "niemand",
    "unclear: {reason}": "unklar: {reason}",
    "{tool}: {count}": "{tool}: {count}",
    "{app}: {reason}": "{app}: {reason}",
    "!{iid} is no longer open.": "!{iid} ist nicht mehr offen.",
    "!{iid} is open and is used.": "!{iid} ist offen und wird verwendet.",
    "Also changed by the merge: {names}": "Durch den Merge ebenfalls geändert: {names}",
    "Approve and open merge request": "Freigeben und Merge Request öffnen",
    "Blocked by the checks: {reason}": "Durch die Prüfungen blockiert: {reason}",
    "Branch": "Zweig",
    "Checking…": "Wird geprüft…",
    "File": "Datei",
    "Fixed: {fixed}. Remaining: {remaining}. New: {added}.": (
        "Behoben: {fixed}. Bleiben: {remaining}. Neu: {added}."
    ),
    "GitLab does not say what the token may do.": "GitLab gibt nicht an, was das Token darf.",
    "GitLab refused it: {reason}": "GitLab hat abgelehnt: {reason}",
    "Image:": "Image:",
    "In {repo}, branch {branch}: {files}. New branch: {name}": (
        "In {repo}, Zweig {branch}: {files}. Neuer Zweig: {name}"
    ),
    "Make plan": "Plan erstellen",
    "Merge request": "Merge Request",
    "Merge request !{iid} is open. Merging it is up to you.": (
        "Merge Request !{iid} ist offen. Das Zusammenführen liegt bei dir."
    ),
    "New tag:": "Neues Tag:",
    "No change possible: {reason}": "Keine Änderung möglich: {reason}",
    "No line below {path} sets {image}. Kustomize or Helm values are not changed yet.": (
        "Keine Zeile unter {path} setzt {image}. Kustomize und Helm-Werte ändert die "
        "App noch nicht."
    ),
    "Only applications that ArgoCD or Flux deploy from Git get a merge request.": (
        "Einen Merge Request gibt es nur für Anwendungen, die ArgoCD oder Flux aus Git ausrollen."
    ),
    "Only the first {count} files below {path} were looked at, without {image}.": (
        "Nur die ersten {count} Dateien unter {path} wurden angesehen, ohne {image}."
    ),
    "Open in the browser": "Im Browser öffnen",
    "Opening the merge request…": "Merge Request wird geöffnet…",
    "Planning, the new image is examined…": ("Plan wird erstellt, das neue Image wird untersucht…"),
    "Production workspace: type its name to approve: {name}": (
        "Produktiver Arbeitsbereich: zum Freigeben seinen Namen eingeben: {name}"
    ),
    "Since": "Seit",
    "Still present: {names}": "Weiterhin vorhanden: {names}",
    "The branch {name} exists already.": "Den Zweig {name} gibt es schon.",
    "The branch {name} is free.": "Der Zweig {name} ist frei.",
    "The checks are outdated.": "Die Prüfungen sind veraltet.",
    "The checks found something that was not in the approval: {reason}": (
        "Die Prüfungen haben etwas gefunden, das nicht in der Freigabe stand: {reason}"
    ),
    "The cluster did not answer at the last query.": (
        "Der Cluster hat bei der letzten Abfrage nicht geantwortet."
    ),
    "The cluster {name} was not queried yet.": "Der Cluster {name} wurde noch nicht abgefragt.",
    "The context leads to another cluster than at the plan.": (
        "Der Kontext führt zu einem anderen Cluster als beim Plan."
    ),
    "The files are as at the plan.": "Die Dateien sind wie beim Plan.",
    "The image already has this tag.": "Das Image hat dieses Tag schon.",
    "The image is pinned by its digest. Such a change cannot be planned yet.": (
        "Das Image ist über seinen Digest festgelegt. So eine Änderung lässt sich noch "
        "nicht planen."
    ),
    "The last answer is {minutes} minutes old.": ("Die letzte Antwort ist {minutes} Minuten alt."),
    "The merge request changes other files than planned: {names}": (
        "Der Merge Request ändert andere Dateien als geplant: {names}"
    ),
    "The merge request changes other lines than planned in {path}.": (
        "Der Merge Request ändert in {path} andere Zeilen als geplant."
    ),
    "The merge request could not be opened.": "Der Merge Request konnte nicht geöffnet werden.",
    "The merge request for {app} is not cleared by the checks.": (
        "Der Merge Request für {app} ist durch die Prüfungen nicht freigegeben."
    ),
    "The new image could not be examined: {reason}": (
        "Das neue Image konnte nicht untersucht werden: {reason}"
    ),
    "The open merge request !{iid} does that already and is used: {title}": (
        "Der offene Merge Request !{iid} macht das schon und wird verwendet: {title}"
    ),
    "The open merge request !{iid} is used. Nothing was written.": (
        "Der offene Merge Request !{iid} wird verwendet. Es wurde nichts geschrieben."
    ),
    "The plan does not exist.": "Den Plan gibt es nicht.",
    "The state in {tool} is unknown.": "Der Zustand in {tool} ist unbekannt.",
    "The token may only read. A merge request needs the scope api.": (
        "Das Token darf nur lesen. Ein Merge Request braucht das Recht api."
    ),
    "The token may open merge requests.": "Das Token darf Merge Requests öffnen.",
    "The vulnerabilities of the running image were not checked yet.": (
        "Die Schwachstellen des laufenden Images wurden noch nicht geprüft."
    ),
    "There is no GitLab access for {host}.": "Es gibt keinen GitLab-Zugang für {host}.",
    "There is no GitLab token for this server.": "Für diesen Server gibt es kein GitLab-Token.",
    "There is no vulnerability data yet. Please check CVEs first.": (
        "Es gibt noch keine Schwachstellendaten. Bitte zuerst CVEs prüfen."
    ),
    "Update image by merge request": "Image per Merge Request aktualisieren",
    "approved": "freigegeben",
    "closed in GitLab": "in GitLab geschlossen",
    "done, vulnerabilities gone: {count}": "erledigt, Schwachstellen behoben: {count}",
    "failed: {reason}": "fehlgeschlagen: {reason}",
    "for example 1.2.3": "zum Beispiel 1.2.3",
    "merged, waiting for the rollout": "zusammengeführt, wartet auf das Ausrollen",
    "open, waiting for the merge": "offen, wartet auf den Merge",
    "rolled out, waiting for the vulnerability check": "ausgerollt, wartet auf die CVE-Prüfung",
    "{app} comes from another place than at the plan.": (
        "{app} kommt von einer anderen Stelle als beim Plan."
    ),
    "{app} in {cluster} comes from Git. The app opens a merge request and never "
    "merges it. That stays with you in GitLab. Afterwards the app follows the "
    "rollout and checks whether the vulnerabilities are gone.": (
        "{app} in {cluster} kommt aus Git. Die App öffnet einen Merge Request und führt"
        " ihn nie zusammen. Das bleibt bei dir in GitLab. Danach verfolgt die App das "
        "Ausrollen und prüft, ob die Schwachstellen weg sind."
    ),
    "{app} is managed differently than at the plan.": (
        "{app} wird anders verwaltet als beim Plan."
    ),
    "{image} did not run two hours after the merge.": (
        "{image} lief zwei Stunden nach dem Merge noch nicht."
    ),
    "{image} does not run in {app}.": "{image} läuft nicht in {app}.",
    "{image} → {target}": "{image} → {target}",
    "{owner} does not deploy {app} from a Git repository.": (
        "{owner} rollt {app} nicht aus einem Git-Repository aus."
    ),
    "{path} has changed since the plan. Please plan again.": (
        "{path} wurde seit dem Plan geändert. Bitte neu planen."
    ),
    "{tag} is not a valid tag.": "{tag} ist kein gültiges Tag.",
    "{tool} deploys it from {repo}.": "{tool} rollt es aus {repo} aus.",
    "{tool} has no problem with {name}.": "{tool} meldet kein Problem mit {name}.",
    "{tool} shows {name} as {state}. The change may not arrive.": (
        "{tool} zeigt {name} als {state}. Die Änderung kommt womöglich nicht an."
    ),
    "All affected workloads are available.": "Alle betroffenen Workloads sind verfügbar.",
    "Allow Helm": "Helm erlauben",
    "Cancelled before the change.": "Vor der Änderung abgebrochen.",
    "Cancelled while waiting. The rollout goes on in the cluster.": (
        "Beim Warten abgebrochen. Der Rollout läuft im Cluster weiter."
    ),
    "Carried out. Waiting for the rollout…": "Ausgeführt. Warte auf den Rollout…",
    "Change:": "Änderung:",
    "Changes": "Änderungen",
    "Chart from:": "Chart aus:",
    "Chart {chart}: {old} → {new}": "Chart {chart}: {old} → {new}",
    "Done: rolled out, the new version runs.": "Erledigt: ausgerollt, die neue Version läuft.",
    "Failed: {reason}": "Fehlgeschlagen: {reason}",
    "Helm is not allowed for {cluster}. Helm keeps its releases in secrets, which "
    "the app only reads with permission.": (
        "Helm ist für {cluster} nicht erlaubt. Helm legt seine Releases in Secrets ab, "
        "und die liest die App nur mit Erlaubnis."
    ),
    "Helm keeps its releases in secrets. Only if allowed, the app reads them, for "
    "plans and upgrades of releases.": (
        "Helm legt seine Releases in Secrets ab. Nur wenn es erlaubt ist, liest die App"
        " sie, für Pläne und Upgrades von Releases."
    ),
    "Helm manages it as release {name}.": "Helm verwaltet es als Release {name}.",
    "It is unclear who manages {app}, so there is no plan.": (
        "Wer {app} verwaltet, ist unklar. Deshalb gibt es keinen Plan."
    ),
    "New tag of an image": "Neues Tag eines Images",
    "New version of the chart": "Neue Version des Charts",
    "New version:": "Neue Version:",
    "No tool manages {app} in {cluster}. After a dry run on the server the app "
    "changes the image with kubectl and waits for the rollout. If the new version "
    "does not get ready, it stops there, and the old version keeps running.": (
        "Kein Werkzeug verwaltet {app} in {cluster}. Nach einem Probelauf auf dem "
        "Server ändert die App das Image mit kubectl und wartet auf den Rollout. Wird "
        "die neue Version nicht bereit, hält sie dort an, und die alte Version läuft "
        "weiter."
    ),
    "No tool manages {app}.": "Kein Werkzeug verwaltet {app}.",
    "No value of the chart {chart} sets {image}. A new version of the chart may "
    "bring a newer image.": (
        "Kein Wert des Charts {chart} setzt {image}. Eine neue Version des Charts "
        "bringt womöglich ein neueres Image."
    ),
    "Permissions are missing in {namespace}: {names}": "In {namespace} fehlen Rechte: {names}",
    "Plan update…": "Update planen…",
    "Planning, the cluster works out the change in a dry run…": (
        "Plan wird erstellt, der Cluster rechnet die Änderung im Probelauf durch…"
    ),
    "Rolls out: {names}": "Rollt aus: {names}",
    "Secrets are neither shown nor compared: {names}": (
        "Secrets werden weder gezeigt noch verglichen: {names}"
    ),
    "Stop waiting": "Warten beenden",
    "Stopped: {reason}": "Angehalten: {reason}",
    "The answer of helm is unreadable.": "Die Antwort von helm ist nicht lesbar.",
    "The app ended while sending the change. Whether it arrived is not known.": (
        "Die App wurde beendet, während sie die Änderung schickte. Ob sie angekommen "
        "ist, ist nicht bekannt."
    ),
    "The change is only made in the cluster. Deploying {app} again from elsewhere undoes it.": (
        "Die Änderung gibt es nur im Cluster. Wird {app} von anderswo neu ausgerollt, ist sie weg."
    ),
    "The change of {app} is not cleared by the checks.": (
        "Die Änderung von {app} ist durch die Prüfungen nicht freigegeben."
    ),
    "The chart at {source} is called {found}, but the release uses {chart}.": (
        "Das Chart unter {source} heißt {found}, das Release verwendet aber {chart}."
    ),
    "The chart runs these hooks at the upgrade: {names}": (
        "Das Chart führt beim Upgrade diese Hooks aus: {names}"
    ),
    "The cluster is locked: {reason}": "Der Cluster ist gesperrt: {reason}",
    "The cluster is no longer in the list.": "Der Cluster steht nicht mehr in der Liste.",
    "The cluster is not locked.": "Der Cluster ist nicht gesperrt.",
    "The dry run changes nothing.": "Der Probelauf ändert nichts.",
    "The dry run gives the same diff as the plan.": (
        "Der Probelauf ergibt denselben Diff wie der Plan."
    ),
    "The dry run now gives another diff than the plan.": (
        "Der Probelauf ergibt jetzt einen anderen Diff als der Plan."
    ),
    "The manifest of the release is unreadable.": "Das Manifest des Releases ist nicht lesbar.",
    "The permissions in {namespace} suffice.": "Die Rechte in {namespace} reichen.",
    "The release has this version of the chart already.": (
        "Das Release hat diese Version des Charts schon."
    ),
    "The release {name} is busy: {status}": "Das Release {name} ist beschäftigt: {status}",
    "The release {name} is {status}.": "Das Release {name} ist im Zustand {status}.",
    "The rollout did not finish within {minutes} minutes.": (
        "Der Rollout war nach {minutes} Minuten nicht fertig."
    ),
    "The values {names} do not change the image.": "Die Werte {names} ändern das Image nicht.",
    "There is no maintenance window for this cluster.": (
        "Für diesen Cluster gibt es kein Wartungsfenster."
    ),
    "Update in the cluster": "Im Cluster aktualisieren",
    "Way": "Weg",
    "Where the chart {chart} comes from is not known. Please give its repository or"
    " oci:// address.": (
        "Woher das Chart {chart} kommt, ist nicht bekannt. Bitte das Repository oder "
        "die oci://-Adresse angeben."
    ),
    "being carried out": "wird ausgeführt",
    "carried out, waiting for the rollout": "ausgeführt, wartet auf den Rollout",
    "done": "erledigt",
    "helm upgrade of {release}, chart {chart} from {source}": (
        "helm upgrade von {release}, Chart {chart} aus {source}"
    ),
    "helm was not found.": "helm wurde nicht gefunden.",
    "https://… or oci://…": "https://… oder oci://…",
    "k3s manages {app} and would undo the change.": (
        "k3s verwaltet {app} und würde die Änderung zurücknehmen."
    ),
    "stopped: {reason}": "angehalten: {reason}",
    "{app} does not come from a chart.": "{app} kommt nicht aus einem Chart.",
    "{app} in {cluster} belongs to the Helm release {release}. After a dry run on "
    "the server the app runs helm upgrade and waits for the rollout. If the new "
    "version does not get ready, it stops there, and the old version keeps running.": (
        "{app} in {cluster} gehört zum Helm-Release {release}. Nach einem Probelauf auf"
        " dem Server führt die App helm upgrade aus und wartet auf den Rollout. Wird "
        "die neue Version nicht bereit, hält sie dort an, und die alte Version läuft "
        "weiter."
    ),
    "{app} is no Deployment, StatefulSet or DaemonSet. Only those are changed.": (
        "{app} ist kein Deployment, StatefulSet oder DaemonSet. Nur diese werden geändert."
    ),
    "{app} was applied from files with kubectl apply. They still name the old "
    "image, and applying them again undoes the change.": (
        "{app} wurde mit kubectl apply aus Dateien eingespielt. Dort steht noch das "
        "alte Image, und erneutes Einspielen nimmt die Änderung zurück."
    ),
    "{name} is not fully available right now: {state}": (
        "{name} ist gerade nicht voll verfügbar: {state}"
    ),
    "{name} makes no progress: {reason}": "{name} kommt nicht voran: {reason}",
    "{name} no longer exists.": "{name} gibt es nicht mehr.",
    "{pod}: {reason}. The old version keeps running: {state}": (
        "{pod}: {reason}. Die alte Version läuft weiter: {state}"
    ),
    "{source} is no address of a chart repository.": (
        "{source} ist keine Adresse eines Chart-Repositorys."
    ),
    "{tool} manages {app}. It is changed by merge request.": (
        "{tool} verwaltet {app}. Die Änderung geht über einen Merge Request."
    ),
    "{version} is not a valid version.": "{version} ist keine gültige Version.",
    "{updated} of {wanted} updated, {available} available": (
        "{updated} von {wanted} aktualisiert, {available} verfügbar"
    ),
    "{name}: {state}": "{name}: {state}",
    "Dry run": "Probelauf",
    "Cordoned by Hlidskjalf and not uncordoned: {names}. Once the cause is clear: "
    "kubectl uncordon with the name of the node.": (
        "Von Hlidskjalf gesperrt und nicht wieder freigegeben: {names}. Ist die Ursache"
        " geklärt: kubectl uncordon mit dem Namen des Nodes."
    ),
    "Node": "Node",
    "Permissions are missing for drain: {names}": "Für drain fehlen Rechte: {names}",
    "The PodDisruptionBudget {name} allows no eviction right now. drain waits for "
    "it up to {minutes} minutes.": (
        "Das PodDisruptionBudget {name} erlaubt gerade keine Räumung. drain wartet "
        "darauf bis zu {minutes} Minuten."
    ),
    "The PodDisruptionBudget {name} allows no pod to be evicted: {healthy} of "
    "{expected} must stay.": (
        "Das PodDisruptionBudget {name} erlaubt keine Räumung eines Pods: {healthy} von"
        " {expected} müssen bleiben."
    ),
    "The cluster has only this node. There is no drain, and everything in it stops "
    "while the node restarts.": (
        "Der Cluster hat nur diesen Node. Es gibt kein drain, und alles darin steht, "
        "während der Node neu startet."
    ),
    "The cluster {name} is another one than when the plan was made.": (
        "Der Cluster {name} ist ein anderer als beim Plan."
    ),
    "The cluster {name} is no longer in the list.": (
        "Der Cluster {name} steht nicht mehr in der Liste."
    ),
    "The cluster {name} was not asked.": "Der Cluster {name} wurde nicht gefragt.",
    "The node {name} no longer exists.": "Den Node {name} gibt es nicht mehr.",
    "The other nodes may lack room: {cpu} CPU and {memory} MiB are requested, "
    "{free_cpu} CPU and {free_memory} MiB are free.": (
        "Auf den anderen Nodes fehlt womöglich Platz: Angefordert sind {cpu} CPU und "
        "{memory} MiB, frei sind {free_cpu} CPU und {free_memory} MiB."
    ),
    "Whether volumes are bound to the node is not known: {reason}": (
        "Ob Volumes an den Node gebunden sind, ist nicht bekannt: {reason}"
    ),
    "draining the node": "Node wird geräumt",
    "uncordoning the node, waiting for its pods": "Node wird freigegeben, warte auf seine Pods",
    "{host} is a node, but the cluster cannot be reached.": (
        "{host} ist ein Node, aber der Cluster ist nicht erreichbar."
    ),
    "{name} can be drained.": "{name} kann geräumt werden.",
    "{name} is cordoned already. It stays cordoned after the update.": (
        "{name} ist schon gesperrt. Nach dem Update bleibt er gesperrt."
    ),
    "{node} could not be drained and stays cordoned: {reason}": (
        "{node} ließ sich nicht räumen und bleibt gesperrt: {reason}"
    ),
    "{node} did not get ready again and stays cordoned.": (
        "{node} wurde nicht wieder bereit und bleibt gesperrt."
    ),
    "{node} in {cluster} since {since}": "{node} in {cluster} seit {since}",
    "{node} is back, but these do not run fully again: {names}": (
        "{node} ist zurück, aber diese laufen nicht wieder vollständig: {names}"
    ),
    "A PodDisruptionBudget did not allow to evict {pod} in time.": (
        "Ein PodDisruptionBudget hat die Räumung von {pod} nicht rechtzeitig erlaubt."
    ),
    "The data of {name} in emptyDir is lost.": ("Die Daten von {name} in emptyDir gehen verloren."),
    "{name} has no controller. The pod is deleted and does not come back.": (
        "{name} hat keinen Controller. Der Pod wird gelöscht und kommt nicht wieder."
    ),
    "{name} keeps its data on the node and waits until it is back.": (
        "{name} hat seine Daten auf dem Node und wartet, bis er zurück ist."
    ),
    "Node uncordoned, its pods run again: {time}": (
        "Node freigegeben, seine Pods laufen wieder: {time}"
    ),
    "Node {node} in {cluster} cordoned and drained: {time}": (
        "Node {node} in {cluster} gesperrt und geräumt: {time}"
    ),
    "Only node of {cluster}: there was no drain.": (
        "Einziger Node von {cluster}: Es gab kein drain."
    ),
    "The node is still cordoned.": "Der Node ist noch gesperrt.",
    "The node was cordoned before and stays so.": (
        "Der Node war schon vorher gesperrt und bleibt es."
    ),
    "{node} in {cluster}": "{node} in {cluster}",
    "Blocks of kernel modules removed: {names}": ("Sperren von Kernelmodulen aufgehoben: {names}"),
    "Kernel modules blocked: {names}": "Kernelmodule gesperrt: {names}",
    "Merge request for {app}: {image} to {target}": (
        "Merge Request für {app}: {image} auf {target}"
    ),
    "Node {node} is still cordoned since {since}.": "Node {node} ist seit {since} noch gesperrt.",
    "Packages updated: {count}": "Pakete aktualisiert: {count}",
    "The plan is no longer stored.": "Der Plan ist nicht mehr gespeichert.",
    "{app}: chart {chart} {version} to {target} with {way}": (
        "{app}: Chart {chart} {version} auf {target} mit {way}"
    ),
    "{app}: image {image} to {target} with {way}": ("{app}: Image {image} auf {target} mit {way}"),
    "{reason}": "{reason}",
    "The change had stopped before this server.": (
        "Die Änderung hatte vor diesem Server angehalten."
    ),
    "Approvals in the protocol": "Freigaben im Protokoll",
    "Approved by": "Freigegeben von",
    "As at the time the report was made. Vulnerability data from {moment}.": (
        "Stand beim Erstellen des Berichts. Schwachstellendaten vom {moment}."
    ),
    "Block": "Sperre",
    "Created: {moment}": "Erstellt: {moment}",
    "Done": "Erledigt",
    "Everything was checked.": "Alles wurde geprüft.",
    "Finding": "Befund",
    "Fixed": "Behoben",
    "From:": "Von:",
    "In the cluster": "Im Cluster",
    "Language:": "Sprache:",
    "Last CVE check": "Letzter CVE-Abgleich",
    "Last query": "Letzte Abfrage",
    "Made by Hlidskjalf from its protocol and latest results. Raw data schema {version}.": (
        "Erstellt von Hlidskjalf aus Protokoll und letzten Ergebnissen. Schema der "
        "Rohdaten: {version}."
    ),
    "Maintenance report": "Wartungsbericht",
    "Needs attention": "Handlungsbedarf",
    "No changes in this period.": "Keine Änderungen in diesem Zeitraum.",
    "Node {node} in {cluster}": "Node {node} in {cluster}",
    "None known.": "Keine bekannt.",
    "Notes": "Anmerkungen",
    "Notes for the reader, shown in the summary (optional)": (
        "Anmerkungen für die Leser, erscheinen in der Zusammenfassung (optional)"
    ),
    "Nothing apart from the vulnerabilities.": "Nichts außer den Schwachstellen.",
    "Open and exploited": "Offen und ausgenutzt",
    "Open vulnerabilities": "Offene Schwachstellen",
    "PDF (*.pdf)": "PDF (*.pdf)",
    "Period: {start} to {end}": "Zeitraum: {start} bis {end}",
    "Report…": "Bericht…",
    "Save report": "Bericht speichern",
    "Saved: {names}": "Gespeichert: {names}",
    "Save…": "Speichern…",
    "Summary": "Zusammenfassung",
    "System": "System",
    "Technical appendix": "Technischer Anhang",
    "The PDF could not be written to {path}.": (
        "Das PDF konnte nicht nach {path} geschrieben werden."
    ),
    "The PDF is being written…": "Das PDF wird geschrieben…",
    "The end of the period is before its start.": (
        "Das Ende des Zeitraums liegt vor seinem Beginn."
    ),
    "The logo {path} cannot be read: {reason}": "Das Logo {path} ist nicht lesbar: {reason}",
    "The logo {path} is larger than 1 MB.": "Das Logo {path} ist größer als 1 MB.",
    "The logo {path} must be a PNG, JPEG or SVG file.": (
        "Das Logo {path} muss eine PNG-, JPEG- oder SVG-Datei sein."
    ),
    "The logo {path} must be inside the workspace folder.": (
        "Das Logo {path} muss im Ordner des Arbeitsbereichs liegen."
    ),
    "The preview could not be shown.": "Die Vorschau konnte nicht angezeigt werden.",
    "The report could not be saved: {reason}": (
        "Der Bericht konnte nicht gespeichert werden: {reason}"
    ),
    "The report is being worked out…": "Der Bericht wird erstellt…",
    "The {shown} most urgent of {count}. All of them are in the raw data (JSON).": (
        "Die {shown} dringendsten von {count}. Alle stehen in den Rohdaten (JSON)."
    ),
    "To:": "Bis:",
    "Unblock": "Sperre aufheben",
    "Update": "Update",
    "Vulnerabilities fixed": "Behobene Schwachstellen",
    "Vulnerabilities open": "Offene Schwachstellen",
    "Vulnerability": "Schwachstelle",
    "What": "Was",
    "What could not be checked is as important as what was found.": (
        "Was nicht geprüft werden konnte, zählt so viel wie die Funde."
    ),
    "When": "Wann",
    "Where": "Wo",
    "cancelled": "abgebrochen",
    "confirmed by a later check: {count}": "durch spätere Prüfung bestätigt: {count}",
    "exploited": "ausgenutzt",
    "mitigated by a workaround": "durch einen Workaround entschärft",
    "no fix yet": "noch keine Korrektur",
    "planned, not confirmed": "geplant, nicht bestätigt",
    "reachable from the internet": "aus dem Internet erreichbar",
    "restarted": "neu gestartet",
    "Asking the LLM…": "Das LLM wird gefragt…",
    "LLM": "LLM",
    "LLM token": "LLM-Token",
    "Model:": "Modell:",
    "No LLM is switched on for this workspace.": (
        "Für diesen Arbeitsbereich ist kein LLM eingeschaltet."
    ),
    "Passwords are stored in the keyring of this computer. The workspace folder "
    "only contains the names of the entries. SSH keys need no entry here. A "
    "registry login is used to examine private images, also those in clusters. "
    "Logins in the cluster itself are never read. A GitLab token is used to read "
    "open merge requests for applications in clusters and to open new ones. Reading"
    " needs the scope read_api, opening merge requests the scope api. An LLM token "
    "is only needed if the LLM asks for one.": (
        "Passwörter liegen im Schlüsselbund dieses Rechners. Im Ordner des "
        "Arbeitsbereichs stehen nur die Namen der Einträge. SSH-Schlüssel brauchen hier"
        " keinen Eintrag. Mit einer Registry-Anmeldung werden private Images "
        "untersucht, auch die in Clustern. Anmeldedaten im Cluster selbst werden nie "
        "gelesen. Mit einem GitLab-Token liest die App offene Merge Requests zu "
        "Anwendungen in Clustern und öffnet neue. Zum Lesen reicht der Bereich "
        "read_api, zum Öffnen von Merge Requests braucht es api. Ein LLM-Token ist nur "
        "nötig, wenn das LLM eines verlangt."
    ),
    "Test connection": "Verbindung testen",
    "The LLM answered in {seconds} seconds with {model}.": (
        "Das LLM hat in {seconds} Sekunden mit {model} geantwortet."
    ),
    "The LLM answered with an error: {status}": (
        "Das LLM hat mit einem Fehler geantwortet: {status}"
    ),
    "The LLM did not answer within {seconds} seconds.": (
        "Das LLM hat nicht innerhalb von {seconds} Sekunden geantwortet."
    ),
    "The LLM does not know this address or model (404). The address usually ends with /v1.": (
        "Das LLM kennt diese Adresse oder dieses Modell nicht (404). Die Adresse endet "
        "meist auf /v1."
    ),
    "The LLM does not offer the model {model}. It offers: {models}": (
        "Das LLM bietet das Modell {model} nicht an. Es bietet: {models}"
    ),
    "The LLM gave an empty answer.": "Das LLM hat leer geantwortet.",
    "The LLM is not reachable: {reason}": "Das LLM ist nicht erreichbar: {reason}",
    "The LLM needs an address and a model.": "Das LLM braucht eine Adresse und ein Modell.",
    "The LLM refused the token ({status}).": "Das LLM hat den Token abgelehnt ({status}).",
    "The address of the LLM must not contain a login, query or fragment.": (
        "Die Adresse des LLM darf keine Anmeldung, Abfrage oder Sprungmarke enthalten."
    ),
    "The address of the LLM must start with http:// or https://.": (
        "Die Adresse des LLM muss mit http:// oder https:// beginnen."
    ),
    "The answer of the LLM is unreadable.": "Die Antwort des LLM ist nicht lesbar.",
    "Wait at most:": "Höchstens warten:",
    "seconds": "Sekunden",
    "{host} is not on this computer or in a private network. Use https:// for it.": (
        "{host} liegt weder auf diesem Rechner noch im privaten Netz. Nutze dafür https://."
    ),
    "The LLM answered in {seconds} seconds with {model}. Requests leave this "
    "computer and the private network for {host}.": (
        "Das LLM hat in {seconds} Sekunden mit {model} geantwortet. Die Anfragen "
        "verlassen diesen Rechner und das private Netz in Richtung {host}."
    ),
    "The LLM explains vulnerabilities, classifies failed updates and drafts report "
    "texts. It decides nothing and changes nothing. Any service with an OpenAI-"
    "compatible API can be used, local, self-hosted or in the cloud. With a cloud "
    "service the requests leave your network, with names and versions of your "
    "servers. Passwords and tokens are taken out of every request. Plain http only "
    "goes to this computer or a private network. A token, if needed, is entered "
    "under Credentials.": (
        "Das LLM erklärt Schwachstellen, ordnet fehlgeschlagene Updates ein und "
        "entwirft Berichtstexte. Es entscheidet nichts und ändert nichts. Nutzbar ist "
        "jeder Dienst mit OpenAI-kompatibler Schnittstelle, lokal, selbst gehostet oder"
        " in der Cloud. Bei einem Cloud-Dienst verlassen die Anfragen dein Netz, mit "
        "Namen und Versionen deiner Server. Passwörter und Tokens werden vor jeder "
        "Anfrage entfernt. Unverschlüsseltes http geht nur an diesen Rechner oder ins "
        "private Netz. Ein Token, falls nötig, wird unter Zugangsdaten eingetragen."
    ),
    "Use an LLM": "LLM nutzen",
    "A service failed after the update": "Ein Dienst ist nach dem Update ausgefallen",
    "Category: {category}": "Einordnung: {category}",
    "Classify failure with LLM…": "Fehler mit LLM einordnen…",
    "Connection to the server lost": "Verbindung zum Server abgerissen",
    "Draft by {model}. An LLM can be wrong: check it against the facts before you use it.": (
        "Entwurf von {model}. Ein LLM kann sich irren: Prüfe den Text an den Fakten, "
        "bevor du ihn verwendest."
    ),
    "Draft summary with LLM…": "Zusammenfassung mit LLM entwerfen…",
    "Explain with LLM…": "Mit LLM erklären…",
    "Failed update on {server}": "Fehlgeschlagenes Update auf {server}",
    "Missing permission": "Fehlende Berechtigung",
    "Not enough disk space": "Zu wenig Speicherplatz",
    "Package conflict or missing dependency": "Paketkonflikt oder fehlende Abhängigkeit",
    "Package manager busy or locked": "Paketverwaltung belegt oder gesperrt",
    "Package source not reachable or broken": "Paketquelle nicht erreichbar oder fehlerhaft",
    "Reboot did not finish": "Neustart nicht abgeschlossen",
    "Stopped by the user or a time limit": "Vom Benutzer oder durch ein Zeitlimit abgebrochen",
    "Summary for the report": "Zusammenfassung für den Bericht",
    "Take over": "Übernehmen",
    "Unclear": "Unklar",
    "A script of the package manager failed": "Ein Skript der Paketverwaltung ist gescheitert",
    "Add nodes as servers…": "Nodes als Server hinzufügen…",
    "Add nodes of {cluster} as servers": "Nodes von {cluster} als Server hinzufügen",
    "Choose private SSH key": "Privaten SSH-Schlüssel wählen",
    "Not a Linux node ({os}).": "Kein Linux-Node ({os}).",
    "Note": "Hinweis",
    "Others can read the key {path}, so SSH does not use it. chmod 600 with the "
    "path of the key restricts it to its owner.": (
        "Andere können den Schlüssel {path} lesen, deshalb verwendet SSH ihn nicht. "
        "chmod 600 mit dem Pfad des Schlüssels beschränkt ihn auf seinen Besitzer."
    ),
    "SSH key:": "SSH-Schlüssel:",
    "The name cannot be used as the name of a server.": (
        "Der Name taugt nicht als Name eines Servers."
    ),
    "The same user, port and key apply to every node chosen. Fields left empty are "
    "taken from the SSH configuration. The cluster itself is not changed.": (
        "Benutzer, Port und Schlüssel gelten für alle gewählten Nodes. Leere Felder "
        "kommen aus der SSH-Konfiguration. Am Cluster selbst ändert sich nichts."
    ),
    "Then their packages and kernel can be updated by SSH, one node after another.": (
        "Dann lassen sich ihre Pakete und ihr Kernel per SSH aktualisieren, ein Node "
        "nach dem anderen."
    ),
    "There is no key at {path}.": "Unter {path} liegt kein Schlüssel.",
    "already the server {name}": "schon der Server {name}",
    "control plane": "Control Plane",
    "from the SSH configuration or the agent": "aus der SSH-Konfiguration oder dem Agent",
    "{path} is a public key. The private key has the same name without .pub.": (
        "{path} ist ein öffentlicher Schlüssel. Der private hat denselben Namen ohne .pub."
    ),
    "“{value}” is not a valid path for a key.": (
        "„{value}“ ist kein gültiger Pfad für einen Schlüssel."
    ),
    "(no output yet)": "(noch keine Ausgabe)",
}
