# SPDX-License-Identifier: Apache-2.0
"""Starting Trivy. Only the download functions use the network."""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hlidskjalf_core import programs
from hlidskjalf_core.errors import CveError

MATCH_SECONDS = 300
DOWNLOAD_SECONDS = 1800
# Names of packages that were taken out of a bill, because they do not come from the
# distribution. Trivy itself leaves them out when it examines an image directly.
THIRD_PARTY = "hlidskjalf:third-party"


class Cancelled(Exception):
    pass


@dataclass(frozen=True)
class Login:
    """For a registry, from the keyring."""

    username: str
    password: str = field(repr=False)


class Trivy:
    def __init__(self, cache: Path, cancel: threading.Event | None = None) -> None:
        self._cache = cache
        self._cancel = cancel or threading.Event()

    def database_at(self) -> dt.datetime | None:
        """When the local vulnerability database was built, None if there is none."""
        return self._metadata("UpdatedAt")

    def outdated(self) -> bool:
        due = self._metadata("NextUpdate")
        return due is None or due < dt.datetime.now(dt.UTC)

    def _metadata(self, field: str) -> dt.datetime | None:
        try:
            text = (self._cache / "db" / "metadata.json").read_text(encoding="utf-8")
            # Python reads at most six digits of a second, Trivy writes nine.
            value = re.sub(r"(\.\d{6})\d+", r"\1", json.loads(text)[field])
            return dt.datetime.fromisoformat(value)
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def update(self) -> None:
        self._run(["image", "--download-db-only"], DOWNLOAD_SECONDS)

    def match_folder(self, folder: Path) -> dict[str, Any]:
        """Match the package database below a folder that looks like a root directory."""
        return self._match(["rootfs", "--pkg-types", "os"], folder)

    def match_bill(self, bill: Path) -> dict[str, Any]:
        """Match a CycloneDX bill of materials."""
        return self._match(["sbom"], bill)

    def _match(self, command: list[str], target: Path) -> dict[str, Any]:
        options = ["--skip-db-update", "--skip-java-db-update", "--offline-scan"]
        options += ["--scanners", "vuln", "--list-all-pkgs", "--format", "json"]
        with tempfile.TemporaryDirectory(prefix="hlidskjalf-") as folder:
            output = Path(folder) / "out.json"
            self._run([*command, *options, "--output", str(output), str(target)], MATCH_SECONDS)
            return self._shortened(output)

    def _shortened(self, output: Path) -> dict[str, Any]:
        short = output.with_suffix(".short")
        with output.open("rb") as source, short.open("wb") as target:
            process = subprocess.Popen(
                [sys.executable, "-I", "-m", "hlidskjalf_core.cve.shorten"],
                cwd=output.parent,
                stdin=source,
                stdout=target,
                stderr=subprocess.DEVNULL,
            )
            self._wait(process, MATCH_SECONDS)
        if process.returncode != 0:
            raise CveError("The answer of Trivy is unreadable.")
        return json.loads(short.read_text(encoding="utf-8"))

    def fetch_bill(
        self, image: str, target: Path, *, platform: str = "", login: Login | None = None
    ) -> None:
        """Download an image from its registry and store what it contains.

        `platform` chooses one architecture of an image that has several. Other logins
        than `login`, such as those of Docker or Podman, are not used.
        """
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        partial, listed = target.with_suffix(".partial"), target.with_suffix(".packages")
        source = ["image", "--image-src", "remote", *(["--platform", platform] if platform else [])]
        try:
            self._run(
                [*source, "--format", "cyclonedx", "--output", str(partial), image],
                DOWNLOAD_SECONDS,
                login,
            )
            # Only this list says where a package comes from. The layers are known by now.
            self._run(
                [*source, "--format", "json", "--list-all-pkgs", "--pkg-types", "os"]
                + ["--skip-db-update", "--output", str(listed), image],
                DOWNLOAD_SECONDS,
                login,
            )
            _leave_out(partial, _third_party(listed))
            partial.replace(target)
        finally:
            partial.unlink(missing_ok=True)
            listed.unlink(missing_ok=True)

    def _run(self, arguments: list[str], seconds: float, login: Login | None = None) -> None:
        program = programs.find("trivy")
        if not program:
            raise CveError("Trivy was not found.")
        self._cache.mkdir(parents=True, exist_ok=True, mode=0o700)
        command = [program, *arguments, "--cache-dir", str(self._cache)]
        command += ["--quiet", "--disable-telemetry", "--skip-version-check"]
        if arguments[0] != "image":
            # The cache on disk can only be used by one process at a time.
            command += ["--cache-backend", "memory"]
        # The user's own settings for Trivy must not change results here.
        env = {key: value for key, value in os.environ.items() if not key.startswith("TRIVY_")}
        env.pop("REGISTRY_AUTH_FILE", None)
        if login:
            # Not as arguments, which every user of the computer can read.
            env |= {"TRIVY_USERNAME": login.username, "TRIVY_PASSWORD": login.password}
        with tempfile.TemporaryDirectory(prefix="hlidskjalf-") as folder:
            # An empty folder instead of the logins of Docker and Podman.
            env["DOCKER_CONFIG"] = env["XDG_RUNTIME_DIR"] = folder
            with (Path(folder) / "stderr").open("w+b") as stderr:
                process = subprocess.Popen(
                    command,
                    cwd=folder,  # away from any trivy.yaml
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=stderr,
                )
                self._wait(process, seconds)
                stderr.seek(0)
                message = stderr.read().decode("utf-8", "replace")
        if login and login.password:
            message = message.replace(login.password, "***")
        if process.returncode != 0:
            raise CveError("Trivy failed: {reason}", reason=_reason(message))

    def _wait(self, process: subprocess.Popen, seconds: float) -> None:
        remaining = seconds
        try:
            while remaining > 0:
                try:
                    process.wait(timeout=0.2)
                    return
                except subprocess.TimeoutExpired:
                    remaining -= 0.2
                if self._cancel.is_set():
                    raise Cancelled
            raise CveError("Trivy was stopped after {seconds} seconds.", seconds=round(seconds))
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def _third_party(listed: Path) -> set[str]:
    """Packages of the distribution's type that come from somewhere else, by their ID."""
    try:
        report = json.loads(listed.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CveError("The answer of Trivy is unreadable.") from exc
    return {
        package["ID"]
        for result in report.get("Results") or []
        for package in result.get("Packages") or []
        if (package.get("Repository") or {}).get("Class") == "third-party" and package.get("ID")
    }


def _leave_out(bill: Path, ids: set[str]) -> None:
    """Take packages out of a CycloneDX bill and name them in its metadata."""
    if not ids:
        return
    data = json.loads(bill.read_text(encoding="utf-8"))
    kept, names, refs = [], set(), set()
    for component in data.get("components") or []:
        properties = {p.get("name"): p.get("value") for p in component.get("properties") or ()}
        if properties.get("aquasecurity:trivy:PkgID") in ids:
            names.add(component.get("name", "?"))
            refs.add(component.get("bom-ref"))
        else:
            kept.append(component)
    data["components"] = kept
    data["dependencies"] = [
        {**entry, "dependsOn": [ref for ref in entry.get("dependsOn") or () if ref not in refs]}
        for entry in data.get("dependencies") or ()
        if entry.get("ref") not in refs
    ]
    metadata = data.setdefault("metadata", {})
    metadata.setdefault("properties", []).append(
        {"name": THIRD_PARTY, "value": ", ".join(sorted(names))}
    )
    bill.write_text(json.dumps(data), encoding="utf-8")


def third_party(bill: Path) -> str:
    """The packages left out of a bill, as a list of names. Empty if none."""
    try:
        metadata = json.loads(bill.read_text(encoding="utf-8")).get("metadata") or {}
    except (OSError, ValueError):
        return ""
    found = (
        p.get("value", "") for p in metadata.get("properties") or () if p.get("name") == THIRD_PARTY
    )
    return next(found, "")


def _reason(message: str) -> str:
    # Registries' answers follow as a list below the actual error.
    if details := re.findall(r"^\s*\* (.+)$", message, re.M):
        return details[-1][-500:]
    lines = [line for line in message.splitlines() if "FATAL" in line] or message.splitlines()
    text = lines[-1] if lines else "?"
    # Without the time in front and the stack trace behind.
    text = re.sub(r"^\S+\s+FATAL\s+(Fatal error\s+)?", "", text)
    return re.split(r"\s(?:err\.stacktrace|Thrown:|---)", text)[0][-500:]
