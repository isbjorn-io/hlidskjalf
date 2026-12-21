# SPDX-License-Identifier: Apache-2.0
"""The probe itself: language level, privacy and the parts added to Heimdall's version."""

import ast
import json
import os
import subprocess
from importlib import resources
from types import SimpleNamespace

import pytest
from hlidskjalf_core.collect import probe, runner
from hlidskjalf_core.collect.models import BLOCK_NAMES
from hlidskjalf_core.collect.parse import parse_document

FOLDER = resources.files("hlidskjalf_core.collect")


class Runner:
    """Answers commands from a table instead of running them."""

    def __init__(self, answers):
        self.answers, self.asked = answers, []

    def run(self, argv, timeout=None):
        self.asked.append(argv)
        text = " ".join(argv)
        for start, answer in self.answers.items():
            if text.startswith(start):
                return answer if isinstance(answer, probe.Result) else probe.Result(0, answer, "")
        return probe.Result(1, "", "unexpected: " + text)

    def sudo(self, argv, timeout=None):
        return probe.Result(1, "", "a password is required", denied=True)


def context(answers, programs, **args):
    return SimpleNamespace(
        runner=Runner(answers),
        platform=SimpleNamespace(has=lambda name: name in programs),
        deadline=SimpleNamespace(remaining=lambda: 60),
        args=SimpleNamespace(**args),
    )


def test_the_probe_only_uses_python_3_6():
    ast.parse(FOLDER.joinpath("probe.py").read_text(), feature_version=(3, 6))


def test_both_probes_answer_with_every_block_and_the_packages():
    full = subprocess.run(
        ["sh", "-c", runner.launcher(), "sh", "--skip", "logs,world_writable,disk_health,certs"],
        capture_output=True,
        text=True,
        timeout=100,
        check=True,
    ).stdout
    minimal = subprocess.run(
        ["sh", str(FOLDER.joinpath("probe_min.sh"))], capture_output=True, text=True, check=True
    ).stdout
    for text, mode in ((full, "full"), (minimal, "identity_only")):
        document = json.loads(text)
        assert document["probe_mode"] == mode
        assert set(document["probes"]) == set(BLOCK_NAMES)
        packages = document["package_list"]
        assert runner.package_text(packages).count("\n") > 50
        assert parse_document(document).parse_warnings == []


def test_the_launcher_fits_into_one_argument():
    # Linux allows 128 KiB. The rest is room for quoting and the settings.
    assert len(runner.launcher().encode()) < 100_000


INSPECTED = (
    '{"name":"/db","image":"postgres:17","image_id":"sha256:aa","state":"running","exit_code":0,'
    '"restarts":4,"started_at":"2026-12-01T00:00:00Z","restart_policy":"always",'
    '"project":"shop","health":"unhealthy"}\n'
)
IMAGE = '{"id":"sha256:aa","tags":["postgres:17"],"digests":["postgres@sha256:bb"]}\n'


@pytest.fixture
def real_docker(monkeypatch):
    monkeypatch.setattr(probe, "_docker_is_podman", lambda ctx: False)
    monkeypatch.setattr(probe, "_exists", lambda path: False)


def test_containers(real_docker):
    ctx = context(
        {
            "docker ps": "aaa\nbbb\n",
            # One of the two is gone by now.
            "docker inspect": probe.Result(1, INSPECTED, "Error: No such container: bbb"),
            "docker image inspect": IMAGE,
        },
        {"docker"},
    )
    result = probe.probe_containers(ctx)
    assert result["status"] == "ok"
    (container,) = result["data"]["containers"]["items"]
    assert (container["name"], container["health"], container["restarts"]) == ("db", "unhealthy", 4)
    assert result["data"]["images"]["items"][0]["digests"] == ["postgres@sha256:bb"]


def test_container_queries_leave_out_what_may_contain_passwords():
    for template in (probe._CONTAINER, probe._IMAGE):
        for word in ("Env", "Cmd", "Args", "Entrypoint", "Log", "{{json .}}", "{{json .Config}}"):
            assert word not in template


def test_missing_rights_and_broken_engines_are_reported(real_docker):
    refused = probe.Result(1, "", "permission denied while trying to connect")
    result = probe.probe_containers(context({"docker": refused}, {"docker"}))
    assert (result["status"], result["missing_privilege"]) == ("unsupported", "group:docker")

    broken = probe.Result(1, "", "Cannot connect to the Docker daemon")
    result = probe.probe_containers(context({"docker": broken}, {"docker"}))
    assert result["status"] == "failed" and "Cannot connect" in result["reason"]

    assert probe.probe_containers(context({}, set()))["status"] == "unsupported"


def test_backup_age(tmp_path):
    (tmp_path / "sub").mkdir()
    for name, stamp in (("old", 1_700_000_000), ("sub/new", 1_800_000_000)):
        (tmp_path / name).write_text("x" * 5)
        os.utime(tmp_path / name, (stamp, stamp))
    gone = str(tmp_path / "gone")
    result = probe.probe_backup(context({}, set(), backup_paths=[str(tmp_path), gone]))
    found, missing = result["data"]["paths"]
    assert found["newest_at"] == probe.iso(1_800_000_000) and found["files"] == 2
    assert not missing["exists"] and missing["newest_at"] is None


@pytest.mark.skipif(os.geteuid() == 0, reason="root may read everything")
def test_an_unreadable_backup_folder_is_not_an_empty_one(tmp_path):
    folder = tmp_path / "secret"
    folder.mkdir(mode=0)
    result = probe.probe_backup(context({}, set(), backup_paths=[str(folder)]))
    assert result["status"] == "degraded" and str(folder) in result["reason"]


def test_backup_timers():
    ctx = context(
        {
            "systemctl list-unit-files": "restic-backup.timer enabled enabled\n"
            "dpkg-db-backup.timer enabled enabled\nfstrim.timer enabled enabled\n",
            "env TZ=UTC systemctl show restic-backup.timer": "ActiveState=active\n"
            "Unit=restic-backup.service\nLastTriggerUSec=Mon 2026-12-21 03:00:00 UTC\n",
            "env TZ=UTC systemctl show restic-backup.service": "Result=exit-code\n"
            "ExecMainExitTimestamp=Mon 2026-12-21 03:05:00 UTC\n",
        },
        {"systemctl"},
        backup_paths=[],
    )
    assert probe.probe_backup(ctx)["data"]["timers"] == [
        {
            "name": "restic-backup.timer",
            "active": True,
            "last_run_at": "2026-12-21T03:05:00Z",
            "last_result": "exit-code",
        }
    ]


@pytest.mark.parametrize(
    "line",
    [
        "ALSA-2026:1 Important/Sec. sqlite-libs-3.34.1-12.el9_9.x86_64",  # dnf 4
        "ALSA-2026:1 security Important sqlite-libs-3.34.1-12.el9_9.x86_64 2026-01-01 00:00:00",
    ],
)
def test_security_updates_are_counted_per_package(line, monkeypatch):
    dnf = SimpleNamespace(
        tool="dnf",
        run=lambda argv, timeout: probe.Result(
            100 if argv == ["check-update"] else 0,
            {
                "check-update": "sqlite-libs.x86_64 3.34.1-12.el9_9 baseos\nvim.x86_64 2-1 app\n",
                "updateinfo": f"{line}\n{line.replace(':1', ':2')}\n",
            }.get(argv[0], ""),
            "",
        ),
    )
    data = probe._read_dnf(context({}, set()), dnf)["data"]
    assert data["updates"] == {"security": 1, "regular": 1, "total": 2}
    assert data["security_packages"]["items"][0]["severity"] == "Important"


def certificates(monkeypatch, listed, readable, errors=""):
    class Find(Runner):
        def run(self, argv, **options):
            result = super().run(argv, **options)
            if argv[0] == "find":
                result.err = errors
            return result

    monkeypatch.setattr(probe.os.path, "isdir", lambda path: path.startswith("/etc/"))
    monkeypatch.setattr(probe.glob, "glob", lambda _: ["/etc/letsencrypt/live/a/cert.pem"])
    monkeypatch.setattr(
        probe, "read_file", lambda path, _: "BEGIN CERTIFICATE" if path in readable else None
    )
    ctx = context(
        {"find": "\n".join(listed), "openssl": "notAfter=Dec 21 12:00:00 2030 GMT\n"}, {"openssl"}
    )
    ctx.runner.__class__ = Find
    return probe.probe_certs(ctx)


def test_certificates_that_say_nothing_about_the_server_are_left_out(monkeypatch):
    live = "/etc/letsencrypt/live/a/cert.pem"
    listed = [
        "/etc/pki/ca-trust/extracted/pem/objsign-ca-bundle.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/letsencrypt/archive/a/cert1.pem",
        "/etc/ssl/web.pem",
    ]
    result = certificates(
        monkeypatch,
        listed,
        [live, *listed],
        "find: '/etc/ssl/private': Permission denied\n",
    )
    assert result["status"] == "ok"
    assert {c["path"] for c in result["data"]["items"]["items"]} == {live, "/etc/ssl/web.pem"}


def test_unreadable_certificates_are_reported(monkeypatch):
    denied = "find: '/etc/letsencrypt/live': Permission denied\n"
    result = certificates(
        monkeypatch, ["/etc/ssl/web.pem"], ["/etc/letsencrypt/live/a/cert.pem"], denied
    )
    assert result["status"] == "degraded"
    assert "/etc/letsencrypt/live, /etc/ssl/web.pem" in result["reason"]
