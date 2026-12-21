# Pakete

`rpm/build.sh` baut das RPM nach `dist/`. Der Bau braucht Fedora mit der Python-Version, für die das Paket gedacht ist, sowie `python3-pip`, `rpm-build`, `binutils` und Netzzugang. Am einfachsten geht es in einem Container:

```
podman run --rm -v "$PWD":/w:z -w /w registry.fedoraproject.org/fedora:43 sh -c \
  'dnf -y install python3-pip rpm-build binutils git-core && packaging/rpm/build.sh'
```

Installieren mit `sudo dnf install ./dist/hlidskjalf-*.rpm`, danach steht Hlidskjalf im Anwendungsmenü und als `hlid` im Terminal bereit.

## Was im Paket steckt

Unter `/usr/lib/hlidskjalf` liegt eine Python-Umgebung mit der App, Qt, Ansible und Trivy in festen Versionen. Python selbst kommt von Fedora, ebenso alle weiteren Systembibliotheken. Welche das sind, ermittelt `rpm/prepare.py` beim Bau. Das Skript entfernt auch die Teile von Qt, die die App nicht lädt. Braucht die App ein weiteres Qt-Modul, muss es dort in `MODULES` stehen.

Das Paket passt nur zu einer Python-Version. Fedora 43 und 44 haben beide Python 3.14. Wechselt Fedora die Version, ist ein neuer Bau nötig.

Lizenztexte und Quellen aller Bestandteile stehen in `/usr/share/licenses/hlidskjalf`, der Überblick in `THIRD-PARTY.txt`.

## Versionen erneuern

`lock.sh` schreibt `requirements.txt` und `requirements-build.txt` neu, mit Prüfsummen. Es muss mit derselben Python-Version laufen wie das Paket. Die Version von Ansible steht in `requirements-dev.txt`, die von Trivy mit Prüfsumme in `rpm/build.sh`.

## Signieren

Der Bau signiert nicht. Mit eigenem Schlüssel geht es danach mit `rpmsign --addsign --key-id=SCHLÜSSEL dist/hlidskjalf-*.rpm`. `dnf` weist bei der Installation unsignierter lokaler Pakete darauf hin, dass es die Signatur nicht geprüft hat.
