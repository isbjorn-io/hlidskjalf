# SPDX-License-Identifier: Apache-2.0
"""Matching with a replaced Trivy. The rules come from comparisons on real servers."""

import base64
import datetime as dt
import gzip
import json
import threading
import time

import pytest
from hlidskjalf_core.collect.parse import parse_document
from hlidskjalf_core.cve import feeds, match, packages, service, trivy
from hlidskjalf_core.cve.models import Finding, Gap, Report, ranking
from hlidskjalf_core.errors import CveError

DEBIAN = """Package: linux-image-6.12.122+deb13-amd64
Status: install ok installed
Architecture: amd64
Source: linux-signed-amd64 (6.12.122+1)
Version: 6.12.122-1

Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl
Version: 3.5.1-1

Package: openssl
Status: install ok installed
Architecture: amd64
Version: 3.5.1-1

Package: gone
Status: deinstall ok config-files
Architecture: amd64
Version: 1-1
"""
OLD, NEW = "5.14.0-1.el9", "5.14.0-2.el9"
ALMA = "".join(
    f"{name}|0|{version}|{release}|x86_64|{source}-{version}-{release}.src.rpm|(none)|AlmaLinux\n"
    for name, version, release, source in (
        ("kernel-core", "5.14.0", "1.el9", "kernel"),
        ("kernel-core", "5.14.0", "2.el9", "kernel"),
        ("kernel-headers", "5.14.0", "2.el9", "kernel"),
        ("bash", "5.1.8", "9.el9", "bash"),
    )
)


def listed(kind, text, **more):
    packed = base64.b64encode(gzip.compress(text.encode())).decode()
    return {"format": kind, "gzip": packed, **more}


def host(os_id, version, kernel="", newest="", virtual="kvm", **blocks):
    def ok(data):
        return {"status": "ok", "data": data}

    probes = {
        "identity": ok(
            {
                "os": {"id": os_id, "version_id": version, "pretty_name": f"{os_id} {version}"},
                "kernel": {"release": kernel},
                "virtualization": {"type": virtual},
            }
        ),
        "reboot": ok({"newest_installed_kernel": newest or kernel}),
        "containers": {"status": "unsupported", "reason": "no container engine in use"},
        **blocks,
    }
    return {"schema_version": 1, "probe_mode": "full", "probes": probes}


def hit(cve, package, installed, fixed="", severity="HIGH", **more):
    return {
        "VulnerabilityID": cve,
        "PkgName": package,
        "InstalledVersion": installed,
        "FixedVersion": fixed,
        "Severity": severity,
        **more,
    }


class Trivy:
    """Returns prepared hits, and all packages it was given."""

    def __init__(self, hits=(), red_hat=(), lose=0):
        self.hits, self.red_hat, self.lose = list(hits), list(red_hat), lose
        self.seen, self.fetched, self.date = [], [], dt.datetime.now(dt.UTC)
        self.platforms, self.logins = [], []

    def _result(self, found, hits):
        found = found[self.lose :]
        # Like the real one, it only knows about packages it was given.
        given = {package["Name"] for package in found}
        hits = [entry for entry in hits if entry["PkgName"] in given]
        return {"Results": [{"Class": "os-pkgs", "Packages": found, "Vulnerabilities": hits}]}

    def match_folder(self, folder):
        text = (folder / "var/lib/dpkg/status").read_text()
        self.seen.append(
            {str(p.relative_to(folder)): p.read_text() for p in folder.rglob("*") if p.is_file()}
        )
        found = [{"Name": p.name, "SrcName": p.source} for p in packages.parse("dpkg-status", text)]
        return self._result(found, self.hits)

    def match_bill(self, bill):
        data = json.loads(bill.read_text())
        self.seen.append(data)
        if "components" not in data:
            return data  # an image
        system, *rest = data["components"]
        found = [
            {"Name": c["name"], "SrcName": next(p["value"] for p in c["properties"][1:])}
            for c in rest
        ]
        return self._result(found, self.red_hat if system["name"] == "redhat" else self.hits)

    def fetch_bill(self, image, target, *, platform="", login=None):
        self.fetched.append(image)
        self.platforms.append(platform)
        self.logins.append(login)
        if "private" in image:
            raise CveError("Trivy failed: {reason}", reason="unauthorized")
        target.parent.mkdir(parents=True, exist_ok=True)
        hits = [hit("CVE-IMAGE", "musl", "1", "2")]
        content = [{"Class": "os-pkgs", "Packages": [{"Name": "musl"}], "Vulnerabilities": hits}]
        left_out = [{"name": trivy.THIRD_PARTY, "value": "nginx"}] if "third" in image else []
        target.write_text(json.dumps({"Results": content, "metadata": {"properties": left_out}}))

    def database_at(self):
        return self.date

    def outdated(self):
        return False


def run(document, packages_sent, fake):
    findings, gaps = match.packages_of(parse_document(document, host="h"), packages_sent, fake)
    return {f.id: f for f in findings}, [str(gap) for gap in gaps]


def test_debian_kernel_gets_the_source_name_its_data_uses():
    kernel = "linux-image-6.12.122+deb13-amd64"
    fake = Trivy(
        [
            hit("CVE-K", kernel, "6.12.122-1"),
            hit("CVE-S", "libssl3", "3.5.1-1", "3.5.2-1"),
            hit("CVE-S", "openssl", "3.5.1-1", "3.5.2-1"),
        ]
    )
    found, gaps = run(
        host("debian", "13", "6.12.122+deb13-amd64"), listed("dpkg-status", DEBIAN), fake
    )
    status = fake.seen[0]["var/lib/dpkg/status"]
    assert "Source: linux\n" in status and "linux-signed" not in status
    assert fake.seen[0]["etc/debian_version"] == "13\n"
    assert found["CVE-K"].package == "kernel" and gaps == []
    assert found["CVE-S"].package == "openssl"
    assert found["CVE-S"].packages == ["libssl3", "openssl"], "one entry per source package"


def test_debian_counts_only_the_running_one_of_two_kernels():
    newer = "linux-image-6.12.130+deb13-amd64"
    text = DEBIAN + (
        f"\nPackage: {newer}\nStatus: install ok installed\nArchitecture: amd64\n"
        "Source: linux-signed-amd64 (6.12.130+1)\nVersion: 6.12.130-1\n"
    )

    fake = Trivy(
        [
            hit("CVE-FIXED", "linux-image-6.12.122+deb13-amd64", "6.12.122-1"),
            hit("CVE-BOTH", "linux-image-6.12.122+deb13-amd64", "6.12.122-1"),
            hit("CVE-BOTH", newer, "6.12.130-1"),
        ]
    )
    document = host("debian", "13", "6.12.122+deb13-amd64", "6.12.130+deb13-amd64")
    snapshot = parse_document(document, host="a")
    found, _ = match.packages_of(snapshot, listed("dpkg-status", text), fake)
    assert sorted((entry.id, entry.package, entry.needs_reboot) for entry in found) == [
        ("CVE-BOTH", "kernel", False),
        ("CVE-FIXED", "kernel", True),
    ]


def test_ubuntu_is_recognised_and_only_the_running_kernel_counts():
    text = "\n".join(
        f"Package: {name}\nStatus: install ok installed\nSource: {source}\nVersion: {version}\n"
        for name, source, version in (
            ("linux-image-6.8.0-2-generic", "linux-signed", "6.8.0-2.2"),
            ("linux-modules-6.8.0-2-generic", "linux", "6.8.0-2.2"),
            ("linux-modules-6.8.0-1-generic", "linux", "6.8.0-1.1"),
            ("linux-libc-dev", "linux", "6.8.0-2.2"),
            ("linux-firmware", "linux-firmware", "1"),
            ("ftpd", "linux-ftpd", "1"),
        )
    )
    fake = Trivy(
        [
            hit("CVE-NOW", "linux-modules-6.8.0-2-generic", "6.8.0-2.2"),
            hit("CVE-NOW", "linux-libc-dev", "6.8.0-2.2"),
            hit("CVE-OLD", "linux-modules-6.8.0-1-generic", "6.8.0-1.1"),
            hit("CVE-FW", "linux-firmware", "1"),
            hit("CVE-FTP", "ftpd", "1"),
        ]
    )
    found, gaps = run(host("ubuntu", "24.04", "6.8.0-2-generic"), listed("dpkg-status", text), fake)
    assert "DISTRIB_ID=Ubuntu" in fake.seen[0]["etc/lsb-release"]
    assert set(found) == {"CVE-NOW", "CVE-FW", "CVE-FTP"} and gaps == []
    sent = fake.seen[0]["var/lib/dpkg/status"]
    assert "linux-libc-dev" not in sent and "6.8.0-1" not in sent, "Trivy gets less to do"


def test_red_hat_only_adds_hints_and_an_installed_newer_kernel_needs_a_reboot():
    fake = Trivy(
        [hit("CVE-FIXED", "kernel-core", OLD, NEW), hit("CVE-BOTH", "kernel-core", OLD, "9")]
        + [hit("CVE-BOTH", "kernel-core", NEW, "9")],
        [
            hit("CVE-FIXED", "kernel-core", OLD, NEW),
            hit("CVE-HINT", "kernel-core", OLD, Status="affected"),
            hit("CVE-HINT", "kernel-core", NEW, Status="affected"),
            hit("CVE-HINT2", "bash", "5.1.8-9.el9", "5.1.8-10.el9"),
        ],
    )
    document = host("almalinux", "9.9", f"{OLD}.x86_64", f"{NEW}.x86_64")
    found, gaps = run(document, listed("rpm-list", ALMA), fake)
    assert [bill["components"][0]["name"] for bill in fake.seen] == ["alma", "redhat"]
    assert found["CVE-FIXED"].needs_reboot and not found["CVE-FIXED"].hint_from
    assert not found["CVE-BOTH"].needs_reboot
    assert found["CVE-HINT"].hint_from == "Red Hat" and found["CVE-HINT"].status == "affected"
    assert (found["CVE-HINT2"].fixed, found["CVE-HINT2"].hint_fixed) == ("", "5.1.8-10.el9")
    assert gaps == []


def test_rpm_bill_keeps_epoch_and_module(tmp_path):
    line = "perl|4|5.32.1|481.el9|x86_64|perl-5.32.1-481.el9.src.rpm|perl:5.32:920:9e|AlmaLinux\n"
    packages.write_rpm_bill(tmp_path / "b", "alma", "9.9", line)
    perl = json.loads((tmp_path / "b").read_text())["components"][1]
    values = {p["name"].rsplit(":", 1)[1]: p["value"] for p in perl["properties"]}
    assert perl["purl"].endswith("?arch=x86_64&distro=alma-9.9&epoch=4")
    assert values["SrcEpoch"] == "4" and values["Modularitylabel"] == "perl:5.32:920:9e"
    assert (values["SrcName"], values["SrcRelease"]) == ("perl", "481.el9")


@pytest.mark.parametrize(
    ("document", "gap"),
    [
        (host("debian", "13", "6.99-custom"), "6.99-custom is not from an installed package"),
        (host("debian", "13", "6.1-pve", virtual="lxc"), "belongs to the host"),
        (host("debian", "13", "6.1", virtual="systemd-nspawn"), "belongs to the host"),
        (host("arch", "1"), "no vulnerability data for arch"),
        (host("debian", "10", "6.12.122+deb13-amd64"), "no longer supported"),
    ],
)
def test_what_is_not_checked_is_named(document, gap):
    _, gaps = run(document, listed("dpkg-status", DEBIAN), Trivy())
    assert any(gap in text for text in gaps), gaps


def test_centos_stream_is_not_treated_as_rhel():
    document = host("centos", "9")
    document["probes"]["identity"]["data"]["os"]["pretty_name"] = "CentOS Stream 9"
    found, gaps = run(document, listed("rpm-list", ALMA), Trivy([hit("X", "bash", "1")]))
    assert not found and "CentOS Stream 9" in gaps[0]


def test_an_empty_result_only_counts_if_the_packages_were_read():
    document = host("debian", "13", "6.12.122+deb13-amd64")
    with pytest.raises(CveError, match="did not recognise"):
        run(document, listed("dpkg-status", DEBIAN), Trivy(lose=3))
    _, gaps = run(document, listed("dpkg-status", DEBIAN), Trivy(lose=1))
    assert gaps == ["Trivy only read 2 of 3 packages."]


def test_fedora():
    text = "libcdio|0|2.1.0|1.fc44|x86_64|libcdio-2.1.0-1.fc44.src.rpm|(none)|Fedora Project\n"
    updates = ["libcdio-2.3.0-2.fc44.x86_64"]
    advisories = [
        {"id": "F-1", "severity": "Important", "cves": ["CVE-1", "CVE-2"], "packages": updates},
        {"id": "F-2", "severity": "Low", "cves": [], "packages": updates},
    ]
    fresh = {"packages": {"status": "ok", "data": {"metadata_age_hours": 5}}}
    sent = listed("rpm-list", text, advisories=advisories)
    found, gaps = run(host("fedora", "44", **fresh), sent, None)
    assert set(found) == {"CVE-1", "CVE-2", "F-2"}
    assert found["CVE-1"].severity == "HIGH"
    assert (found["CVE-1"].installed, found["CVE-1"].fixed) == ("2.1.0-1.fc44", "2.3.0-2.fc44")
    assert len(gaps) == 1 and "only vulnerabilities with an available update" in gaps[0]

    stale = {"packages": {"status": "ok", "data": {"metadata_age_hours": 400}}}
    assert "400 hours old" in run(host("fedora", "44", **stale), sent, None)[1][1]
    broken = listed("rpm-list", text, advisories=None)
    assert "could not list" in run(host("fedora", "44"), broken, None)[1][0]


def test_order_and_counting():
    def make(cve, **values):
        return Finding(id=cve, package="p", installed="1", **values)

    findings = [
        make("hint", severity="CRITICAL", hint_from="Red Hat", exploited=True),
        make("low", severity="LOW", fixed="2"),
        make("unfixed", severity="CRITICAL", epss=0.9),
        make("likely", severity="CRITICAL", fixed="2", epss=0.5),
        make("fixed", severity="CRITICAL", fixed="2", epss=0.1),
        make("exploited", severity="LOW", exploited=True),
    ]
    ordered = [f.id for f in sorted(findings, key=ranking)]
    assert ordered == ["exploited", "likely", "fixed", "unfixed", "low", "hint"]
    assert Report(findings=[*findings, findings[2]]).count("CRITICAL") == 3
    gap = Gap("Trivy only read {seen} of {count} packages.", seen=1, count=2)
    assert Report.model_validate(Report(gaps=[gap]).model_dump(mode="json")).gaps == [gap]


# --- the whole run ------------------------------------------------------------


@pytest.fixture
def matcher(registry, workspace, tmp_path, monkeypatch):
    fake = Trivy([hit("CVE-S", "openssl", "3.5.1-1", "3.5.2-1")])
    monkeypatch.setattr(service, "Trivy", lambda cache, cancel: fake)
    known = feeds.Feeds(frozenset({"CVE-S"}), {"CVE-IMAGE": 0.25}, (), "1")
    monkeypatch.setattr(service.feeds, "load", lambda cache, download: known)

    def images(*entries):
        items = [{"id": name, "tags": [name], "digests": digests} for name, digests in entries]
        data = {"images": {"total": len(items), "items": items}, "containers": {"total": 0}}
        return {"containers": {"status": "ok", "data": data}}

    with registry.database(workspace) as database:
        now = dt.datetime.now(dt.UTC)
        blocks = images(("web:1", ["r/web@sha256:1"]), ("own:1", []), ("p:1", ["private@sha256:2"]))
        document = host("debian", "13", "6.12.122+deb13-amd64", **blocks)
        database.add_snapshot("a", "host", now - dt.timedelta(hours=1), document)
        database.add_snapshot("a", "packages", now, listed("dpkg-status", DEBIAN))
        down = {"schema_version": 1, "probe_mode": "unreachable", "probes": {}}
        database.add_snapshot("a", "host", now, down)
        database.add_snapshot("never", "host", now, down)

        def check(download):
            seen = {}
            service.check(
                database,
                ["a", "never"],
                cache=tmp_path / "cache",
                files=registry.files(workspace),
                on_report=seen.__setitem__,
                download=download,
            )
            return seen

        check.trivy, check.database = fake, database
        yield check


def test_a_whole_run_uses_the_last_answer_and_names_every_gap(matcher):
    seen = matcher(True)
    found = {f.id: f for f in seen["a"].findings}
    assert found["CVE-S"].exploited and found["CVE-IMAGE"].epss == 0.25
    assert found["CVE-IMAGE"].image == "web:1"
    gaps = [str(gap) for gap in seen["a"].gaps]
    assert "The image own:1 was built on the server and is not checked." in gaps
    assert any("p:1 could not be examined: unauthorized" in gap for gap in gaps)
    assert [str(gap) for gap in seen["never"].gaps] == ["There is no data from this server yet."]

    stored = service.reports(matcher.database, ["a", "never", "other"])
    assert set(stored) == {"a", "never"} and stored["a"].findings == seen["a"].findings


def test_nothing_is_repeated_until_something_changes(matcher):
    matcher(True)
    assert matcher(False) == {}, "same inputs, even without downloads"
    assert len(matcher.trivy.fetched) == 2
    matcher.trivy.date += dt.timedelta(days=1)
    assert set(matcher(False)) == {"a", "never"}
    assert len(matcher.trivy.fetched) == 2, "images are matched from the stored contents"


def test_images_are_only_downloaded_on_request(matcher):
    gaps = [str(gap) for gap in matcher(False)["a"].gaps]
    assert matcher.trivy.fetched == []
    assert "The image web:1 was not examined yet." in gaps


def test_without_data_nothing_happens_unless_requested(matcher):
    matcher.trivy.date = None
    assert matcher(False) == {}


# --- Trivy as a program -------------------------------------------------------


@pytest.fixture
def program(tmp_path, monkeypatch):
    def install(script):
        path = tmp_path / "trivy"
        path.write_text("#!/bin/sh\n" + script)
        path.chmod(0o755)
        monkeypatch.setattr(trivy.programs, "find", lambda name: str(path))
        return trivy.Trivy(tmp_path / "cache", threading.Event())

    return install


def test_trivy_stays_silent_and_ignores_the_users_settings(program, tmp_path, monkeypatch):
    monkeypatch.setenv("TRIVY_SEVERITY", "LOW")
    log = tmp_path / "log"
    started = program(
        f'echo "$@" "[$TRIVY_SEVERITY]" >> {log}\n'
        'while [ $# -gt 0 ]; do [ "$1" = --output ] && echo "{}" > "$2"; shift; done\n'
    )
    started.update()
    assert started.match_bill(tmp_path) == {"Results": []}
    started.fetch_bill("r/x@sha256:1", tmp_path / "files" / "x.json")
    assert (tmp_path / "files" / "x.json").exists()
    lines = log.read_text().splitlines()
    assert len(lines) == 4, "the bill and the list of packages"
    for line in lines:
        assert "--disable-telemetry" in line and "--skip-version-check" in line and "[]" in line
    assert "--offline-scan" in lines[1] and "--skip-db-update" in lines[1]


def test_trivy_errors(program, tmp_path):
    message = "2026-12-21T13:00:00+01:00\\tFATAL\\tFatal error\\trun error: no such file"
    with pytest.raises(CveError, match="^Trivy failed: run error: no such file$"):
        program(f"printf '{message}\\n' >&2; exit 1").update()
    with pytest.raises(CveError, match="^Trivy failed: remote error: UNAUTHORIZED$"):
        program(f"printf '{message}:\\n\\t* remote error: UNAUTHORIZED\\n' >&2; exit 1").update()


def test_only_the_needed_part_of_a_long_answer_is_kept(program, tmp_path):
    answer = {"Results": [{"Class": "os-pkgs", "Packages": [{"Name": "a", "Layer": 1}]}], "x": 1}
    (tmp_path / "answer").write_text(json.dumps(answer))
    copy = f'while [ $# -gt 0 ]; do [ "$1" = --output ] && cp {tmp_path}/answer "$2"; shift; done'
    result = program(copy).match_bill(tmp_path)
    assert result["Results"] == [
        {"Class": "os-pkgs", "Packages": [{"Name": "a"}], "Vulnerabilities": []}
    ]
    (tmp_path / "answer").write_text("{")
    with pytest.raises(CveError, match="unreadable"):
        program(copy).match_bill(tmp_path)


def test_trivy_can_be_cancelled(program):
    started = program("exec sleep 30")
    threading.Timer(0.3, started._cancel.set).start()
    begin = time.monotonic()
    with pytest.raises(trivy.Cancelled):
        started.update()
    assert time.monotonic() - begin < 5


# --- KEV and EPSS -------------------------------------------------------------


def test_feeds(tmp_path, monkeypatch):
    kev = json.dumps({"vulnerabilities": [{"cveID": "CVE-1"}]}).encode()
    epss = gzip.compress(b"#model_version:x\ncve,epss,percentile\nCVE-2,0.5,0.9\n")
    answers = {feeds.KEV_URL: kev, feeds.EPSS_URL: epss}
    monkeypatch.setattr(feeds, "_get", answers.__getitem__)
    assert len(feeds.load(tmp_path, download=False).gaps) == 2
    known = feeds.load(tmp_path, download=True)
    assert known.exploited == {"CVE-1"} and known.likelihood == {"CVE-2": 0.5} and not known.gaps

    # A page that is no list must not replace the good one.
    monkeypatch.setattr(feeds, "MAX_AGE", dt.timedelta(0))
    monkeypatch.setattr(feeds, "STALE", dt.timedelta(0))
    monkeypatch.setattr(feeds, "_get", lambda url: b"<html>")
    again = feeds.load(tmp_path, download=True)
    assert again.exploited == {"CVE-1"} and [gap.params["name"] for gap in again.gaps] == [
        "KEV",
        "EPSS",
    ]


# --- clusters -------------------------------------------------------------------------


def test_images_of_clusters_are_matched_by_architecture(matcher, registry, workspace):
    from hlidskjalf_core.cluster.clusters import Cluster
    from hlidskjalf_core.cluster.models import ClusterSnapshot, Image
    from hlidskjalf_core.cve.trivy import Login

    def image(name, platform="linux/amd64", digest="r/web@sha256:1", **more):
        return Image(name=name, digest=digest, platform=platform, **more)

    snapshot = ClusterSnapshot(
        id="7",
        images=[
            image("web:1", apps=["shop/web"], more=3),
            image("web:1", "linux/arm64", apps=["shop/web"]),
            image("p:1", digest="private@sha256:2"),
            image("own:1", digest="", problem="local"),
            image("new:1", digest="", problem="missing"),
            image("third:1", digest="r/third@sha256:9"),
        ],
    )
    now = dt.datetime.now(dt.UTC)
    database = matcher.database
    database.add_snapshot("prod", "cluster", now, snapshot.model_dump(mode="json"))
    database.add_snapshot("other", "cluster", now, ClusterSnapshot(id="8").model_dump(mode="json"))
    database.add_snapshot("blind", "cluster", now, ClusterSnapshot(id="9").model_dump(mode="json"))
    asked = []

    def logins(name):
        asked.append(name)
        return Login("u", "geheim") if name.startswith("private") else None

    seen = {}
    service.check(
        database,
        [],
        cache=registry.cache,
        files=registry.files(workspace),
        on_report=seen.__setitem__,
        download=True,
        clusters=[
            Cluster(name="prod", kubeconfig="k", context="c", id="7"),
            Cluster(name="other", kubeconfig="k", context="c", id="renamed"),
            Cluster(name="blind", kubeconfig="k", context="c", id="9"),
        ],
        on_cluster_report=lambda name, report: seen.__setitem__(("cluster", name), report),
        logins=logins,
    )
    fake = matcher.trivy
    assert sorted(zip(fake.fetched, fake.platforms, strict=True)) == [
        ("private@sha256:2", "linux/amd64"),
        ("r/third@sha256:9", "linux/amd64"),
        ("r/web@sha256:1", "linux/amd64"),
        ("r/web@sha256:1", "linux/arm64"),
    ]
    assert Login("u", "geheim") in fake.logins and "geheim" not in repr(fake.logins)
    report = seen[("cluster", "prod")]
    found = [f for f in report.findings if f.id == "CVE-IMAGE" and f.image == "web:1"]
    assert {(f.platform, tuple(f.apps), f.more_apps) for f in found} == {
        ("linux/amd64", ("shop/web",), 3),
        ("linux/arm64", ("shop/web",), 0),
    }
    gaps = [str(gap) for gap in report.gaps]
    assert any("p:1 could not be examined: unauthorized" in gap for gap in gaps)
    assert (
        "The image own:1 exists only on the nodes, not in a registry, and is not examined." in gaps
    )
    assert "The image new:1 has not been loaded yet and is not examined." in gaps
    left_out = (
        "Packages in the image third:1 that do not come from its distribution are not checked"
    )
    assert f"{left_out}: nginx" in gaps
    other = [str(gap) for gap in seen[("cluster", "other")].gaps]
    assert other == ["There is no data from this cluster yet."]
    blind = [str(gap) for gap in seen[("cluster", "blind")].gaps]
    assert blind == ["The images in use are unknown, because the pods were not readable."]
    assert set(service.reports(database, ["prod"], service.CLUSTER_CVES)) == {"prod"}
    assert service.reports(database, ["prod"]) == {}, "apart from servers of the same name"


def test_an_image_is_examined_for_one_architecture_with_the_login_of_its_registry(
    program, tmp_path, monkeypatch
):
    monkeypatch.setenv("DOCKER_CONFIG", "/home/someone/.docker")
    monkeypatch.setenv("REGISTRY_AUTH_FILE", "/run/user/1/containers/auth.json")
    log = tmp_path / "log"

    def component(name, ref):
        properties = [{"name": "aquasecurity:trivy:PkgID", "value": f"{name}@1"}]
        return {"bom-ref": ref, "name": name, "properties": properties}

    bill = {
        "metadata": {},
        "components": [component("libc6", "a"), component("nginx", "b")],
        "dependencies": [{"ref": "a", "dependsOn": []}, {"ref": "b", "dependsOn": ["a"]}],
    }
    packages = {
        "Results": [
            {
                "Packages": [
                    {"ID": "libc6@1", "Repository": {"Class": "official"}},
                    {"ID": "nginx@1", "Repository": {"Class": "third-party"}},
                ]
            }
        ]
    }
    (tmp_path / "bill").write_text(json.dumps(bill))
    (tmp_path / "packages").write_text(json.dumps(packages))
    started = program(
        f'echo "$@" "[$TRIVY_USERNAME:$TRIVY_PASSWORD]" "[$REGISTRY_AUTH_FILE]" >> {log}\n'
        f'ls "$DOCKER_CONFIG" | wc -l >> {log}\n'
        'case "$*" in *cyclonedx*) answer=bill;; *) answer=packages;; esac\n'
        f'while [ $# -gt 0 ]; do [ "$1" = --output ] && cp {tmp_path}/$answer "$2"; shift; done\n'
    )
    target = tmp_path / "files" / "x.cdx.json"
    started.fetch_bill(
        "r/x@sha256:1", target, platform="linux/arm64", login=trivy.Login("bot", "geheim")
    )
    lines = log.read_text().splitlines()
    for line in lines[::2]:
        assert "--platform linux/arm64" in line and line.endswith("[bot:geheim] []")
        assert "geheim" not in line.split("[")[0], "never as an argument"
    # Only the file with the error messages, no logins of Docker.
    assert lines[1::2] == ["1", "1"]
    stored = json.loads(target.read_text())
    assert [c["name"] for c in stored["components"]] == ["libc6"]
    assert stored["dependencies"] == [{"ref": "a", "dependsOn": []}]
    assert trivy.third_party(target) == "nginx"
    assert trivy.third_party(tmp_path / "packages") == ""
    assert not list(target.parent.glob("*.p*")), "no leftovers"
