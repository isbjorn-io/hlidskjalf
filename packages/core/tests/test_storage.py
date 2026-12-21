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
