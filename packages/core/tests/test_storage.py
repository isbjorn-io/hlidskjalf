# SPDX-License-Identifier: Apache-2.0
import datetime as dt
import sqlite3

import pytest
from hlidskjalf_core import storage
from hlidskjalf_core.errors import StorageError
from hlidskjalf_core.storage import Database

NOW = dt.datetime(2026, 12, 21, 12, tzinfo=dt.UTC)


def test_latest_snapshot_and_time_zones(tmp_path):
    with Database(tmp_path / "x" / "data.sqlite") as db:
        assert db.latest_snapshot("a", "health") is None
        db.add_snapshot("a", "health", NOW, {"n": 1})
        # Later in time, although the local clock reads earlier.
        west = dt.timezone(dt.timedelta(hours=-5))
        db.add_snapshot("a", "health", dt.datetime(2026, 12, 21, 8, tzinfo=west), {"n": 2})
        assert db.latest_snapshot("a", "health") == (NOW + dt.timedelta(hours=1), {"n": 2})
        with pytest.raises(ValueError):
            db.add_snapshot("a", "health", dt.datetime(2026, 1, 1), {})


def test_purge(tmp_path):
    with Database(tmp_path / "data.sqlite") as db:
        for days in (0, 364, 366, 900):
            db.add_snapshot("a", "health", NOW - dt.timedelta(days=days), days)
        assert db.purge(365, now=NOW) == 2
        assert db.latest_snapshot("a", "health")[1] == 0


def test_older_days_keep_only_their_last_value(tmp_path):
    with Database(tmp_path / "data.sqlite") as db:
        for hours in range(0, 24 * 20, 6):
            db.add_snapshot("a", "host", NOW - dt.timedelta(hours=hours), hours)
            db.add_snapshot("b", "host", NOW - dt.timedelta(hours=hours), hours)
        db.purge(365, now=NOW)
        rows = db._connection.execute(
            "SELECT substr(collected_at, 1, 10), count(*), max(collected_at) FROM snapshots "
            "WHERE host = 'a' GROUP BY 1 ORDER BY 1"
        ).fetchall()
        assert db.purge(365, now=NOW) == 0, "a second run finds nothing more"
    assert len(rows) >= 20, "no day disappears"
    assert all(count == 1 for _, count, _ in rows[:12])
    assert all(count == 4 for _, count, _ in rows[-6:-1])


def test_unchanged_values_are_stored_once(tmp_path):
    with Database(tmp_path / "data.sqlite") as db:
        for minutes, value in enumerate(["x", "x", "y", "y", "x"]):
            db.confirm_snapshot("a", "packages", NOW + dt.timedelta(minutes=minutes), value)
        count = db._connection.execute("SELECT count(*) FROM snapshots").fetchone()[0]
        assert count == 3
        assert db.latest_snapshot("a", "packages") == (NOW + dt.timedelta(minutes=4), "x")


def test_only_the_user_can_read_it(tmp_path):
    with Database(tmp_path / "x" / "data.sqlite") as db:
        db.add_snapshot("a", "health", NOW, 1)
        assert (tmp_path / "x").stat().st_mode & 0o077 == 0
        for file in (tmp_path / "x").iterdir():
            assert file.stat().st_mode & 0o077 == 0, file


def test_migrations_keep_data_and_roll_back_on_failure(tmp_path, monkeypatch):
    path = tmp_path / "data.sqlite"
    with Database(path) as db:
        db.add_snapshot("a", "health", NOW, 1)
    first = storage.MIGRATIONS
    monkeypatch.setattr(storage, "MIGRATIONS", (*first, "CREATE TABLE b (x); BROKEN"))
    with pytest.raises(StorageError):
        Database(path)
    monkeypatch.setattr(storage, "MIGRATIONS", (*first, "CREATE TABLE b (x)"))
    with Database(path) as db:
        assert db.latest_snapshot("a", "health")[1] == 1


def test_refuses_newer_and_foreign_files(tmp_path):
    newer = sqlite3.connect(tmp_path / "newer.sqlite")
    newer.execute("PRAGMA user_version = 999")
    newer.close()
    with pytest.raises(StorageError, match="newer version"):
        Database(tmp_path / "newer.sqlite")
    (tmp_path / "text.sqlite").write_text("not a database, but long enough to be noticed" * 5)
    with pytest.raises(StorageError):
        Database(tmp_path / "text.sqlite")


def test_the_last_answer_survives_a_long_outage(tmp_path):
    with Database(tmp_path / "data.sqlite") as db:
        start = NOW - dt.timedelta(days=30)
        db.add_snapshot("a", "host", start, {"probe_mode": "full"})
        for hours in range(1, 24 * 20, 6):
            moment = start + dt.timedelta(hours=hours)
            db.add_snapshot("a", "host", moment, {"probe_mode": "unreachable"})
        db.purge(365, now=NOW)
        assert db.latest_snapshot("a", "host")[1] == {"probe_mode": "unreachable"}
        assert db.latest_snapshot("a", "host", answered=True)[0] == start


def test_replacing_keeps_one_value(tmp_path):
    with Database(tmp_path / "data.sqlite") as db:
        for value in (1, 2):
            db.replace_snapshot("a", "cves", NOW, value)
        assert db.latest_snapshot("a", "cves")[1] == 2
        assert db._connection.execute("SELECT count(*) FROM snapshots").fetchone()[0] == 1
