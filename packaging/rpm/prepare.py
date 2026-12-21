# SPDX-License-Identifier: GPL-3.0-only
"""Prepares the files of the package: removes unused parts of Qt, collects licences,
and lists the system libraries that are needed.

Usage: prepare.py ROOT ENVIRONMENT REQUIRES
"""

import importlib.metadata
import re
import shutil
import subprocess
import sys
from pathlib import Path

# What the app imports, and what these modules import themselves.
MODULES = {
    "QtCore", "QtDBus", "QtGui", "QtNetwork", "QtPrintSupport", "QtWebChannel",
    "QtWebEngineCore", "QtWebEngineWidgets", "QtWidgets",
}  # fmt: skip
PLUGINS = [
    "iconengines/*",
    "imageformats/libqsvg.so",
    "imageformats/libqico.so",
    "platforminputcontexts/*",
    "platforms/libqoffscreen.so",
    "platforms/libqwayland.so",
    "platforms/libqxcb.so",
    "platformthemes/libqxdgdesktopportal.so",
    "tls/*",
    "wayland-decoration-client/*",
    "wayland-graphics-integration-client/*",
    "wayland-shell-integration/libxdg-shell.so",
    "xcbglintegrations/*",
]
TRANSLATIONS = ["qtbase_de.qm", "qtbase_en.qm", "qtwebengine_locales/de.pak"]
TRANSLATIONS += ["qtwebengine_locales/en-US.pak"]
KEPT_IN_QT = {"lib", "libexec", "plugins", "resources", "translations"}
LICENCE_FILE = re.compile(r"dist-info/.*(licen[sc]e|copying|notice)|dist-info/sboms/", re.I)
SOURCES = {
    "ansible-core": "https://pypi.org/project/ansible-core/{version}/#files",
    "PySide6_Essentials": "https://download.qt.io/official_releases/",
    "PySide6_Addons": "https://download.qt.io/official_releases/",
    "PySide6_WebEngine": "https://download.qt.io/official_releases/",
    "shiboken6": "https://download.qt.io/official_releases/QtForPython/",
}


def remove(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink()


def needed(file: Path) -> set[str]:
    done = subprocess.run(["readelf", "-dW", file], capture_output=True, text=True, check=True)
    return set(re.findall(r"\(NEEDED\).*\[(.+)\]", done.stdout))


def is_elf(path: Path) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    with path.open("rb") as file:
        return file.read(4) == b"\x7fELF"


def shrink_qt(qt_for_python: Path) -> None:
    qt = qt_for_python / "Qt"
    for path in qt_for_python.iterdir():
        module = path.name.split(".")[0]
        keep = (
            path.name in {"Qt", "support", "__init__.py", "_config.py", "_git_pyside_version.py"}
            or path.name.startswith("libpyside6.")
            or (module in MODULES and path.suffix == ".so")
        )
        if not keep:
            remove(path)
    for path in qt.iterdir():
        if path.name not in KEPT_IN_QT:
            remove(path)
    for folder, patterns in (("plugins", PLUGINS), ("translations", TRANSLATIONS)):
        keep = {file for pattern in patterns for file in (qt / folder).glob(pattern)}
        for file in [file for file in (qt / folder).rglob("*") if file.is_file()]:
            if file not in keep:
                file.unlink()
    for path in (qt / "libexec").iterdir():
        if path.name != "QtWebEngineProcess":
            remove(path)

    # Libraries: only those that something above needs, directly or indirectly.
    libraries = {path.name: path for path in (qt / "lib").iterdir()}
    waiting = [file for file in qt_for_python.rglob("*") if is_elf(file)]
    waiting = [file for file in waiting if file.parent != qt / "lib"]
    kept: set[str] = set()
    while waiting:
        for name in needed(waiting.pop()) & libraries.keys() - kept:
            kept.add(name)
            waiting.append(libraries[name])
    for name, path in libraries.items():
        if name not in kept:
            remove(path)


def system_libraries(environment: Path) -> set[str]:
    files = [file for file in environment.rglob("*") if is_elf(file)]
    names = {file.name for file in environment.rglob("*") if ".so" in file.name}
    return {name for file in files for name in needed(file)} - names


def licences(environment: Path, target: Path) -> None:
    site = next(environment.glob("lib/python3.*/site-packages"))
    rows = []
    found = importlib.metadata.distributions(path=[str(site)])
    for package in sorted(found, key=lambda package: package.name.lower()):
        name, version, meta = package.name, package.version, package.metadata
        if name.startswith("hlidskjalf"):
            continue
        folder = target / name
        texts = [
            Path(str(package.locate_file(file)))
            for file in package.files or []
            if LICENCE_FILE.search(str(file))
        ]
        for text in texts:
            folder.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(text, folder / text.name)
        licence = meta.get("License-Expression") or meta.get("License") or ""
        if not licence or "\n" in licence:
            classifiers = meta.get_all("Classifier") or []
            known = [entry.split(" :: ")[-1] for entry in classifiers if "License ::" in entry]
            licence = ", ".join(known)
        if not licence:
            sys.exit(f"{name}: licence unknown")
        source = SOURCES.get(name, "https://pypi.org/project/{name}/{version}/")
        rows.append((name, version, licence, source.format(name=name, version=version)))
    lines = [
        "Hlidskjalf is licensed under GPL-3.0-only, its core under Apache-2.0.",
        "",
        "The package also contains the programs and libraries below. The folders next to this",
        "file hold their licence texts. LGPL-3.0.txt and GPL-3.0.txt apply to Qt and PySide6,",
        "whose libraries may be replaced in /usr/lib/hlidskjalf. Folders of Qt contain a list of",
        "the third-party parts inside, as far as the Qt project publishes one.",
        "",
        *(
            f"{name} {version}\n  licence: {licence}\n  source: {source}"
            for name, version, licence, source in rows
        ),
    ]
    (target / "THIRD-PARTY.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    root, environment, requires = map(Path, sys.argv[1:])
    site = next(environment.glob("lib/python3.*/site-packages"))
    licences(environment, root / "usr/share/licenses/hlidskjalf")
    shrink_qt(site / "PySide6")
    libraries = sorted(system_libraries(environment))
    requires.write_text("".join(f"Requires: {name}()(64bit)\n" for name in libraries))


if __name__ == "__main__":
    main()
