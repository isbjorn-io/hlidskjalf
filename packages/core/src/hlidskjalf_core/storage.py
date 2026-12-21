# SPDX-License-Identifier: Apache-2.0
"""The local SQLite database of one workspace."""

from __future__ import annotations

import datetime as dt
import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from hlidskjalf_core.errors import StorageError

# How long every single measurement is kept.
DETAIL_DAYS = 7

_REACHABLE = "json_extract(payload, '$.probe_mode') IS NOT 'unreachable'"

# Append only. A released entry is never changed, databases in the field depend on it.
MIGRATIONS = (
    """
    CREATE TABLE snapshots (
        id INTEGER PRIMARY KEY,
        host TEXT NOT NULL,
        kind TEXT NOT NULL,
        collected_at TEXT NOT NULL,
        payload TEXT NOT NULL
    );
    CREATE INDEX snapshots_latest ON snapshots (host, kind, collected_at);
    CREATE INDEX snapshots_age ON snapshots (collected_at);
    """,
    """
    CREATE TABLE jobs (
        id TEXT PRIMARY KEY,
        host TEXT NOT NULL,
        created_at TEXT NOT NULL,
        request TEXT NOT NULL,
        seen INTEGER NOT NULL DEFAULT 0,
        finished_at TEXT,
        result TEXT
    );
    """,
    """
    CREATE TABLE plans (
        id TEXT PRIMARY KEY,
        host TEXT NOT NULL,
        created_at TEXT NOT NULL,
        payload TEXT NOT NULL
    );
    """,
)


class Database:
    """One connection, to be used by the thread that opened it."""

    def __init__(self, path: Path) -> None:
        self.path = path
        try:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            # Created up front so that the file is never readable by others, not even briefly.
            os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
            self._connection = sqlite3.connect(path, isolation_level=None, timeout=10)
        except (OSError, sqlite3.Error) as exc:
            raise self._error(exc) from exc
        try:
            self._connection.execute("PRAGMA journal_mode = WAL")
            self._migrate()
        except sqlite3.Error as exc:
            self.close()
            raise self._error(exc) from exc
        except StorageError:
            self.close()
            raise

    def __enter__(self) -> Database:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self._connection.close()

    def _error(self, reason: object) -> StorageError:
        return StorageError(
            "The database {path} cannot be used: {reason}", path=self.path, reason=reason
        )

    def _version(self) -> int:
        return self._connection.execute("PRAGMA user_version").fetchone()[0]

    def _migrate(self) -> None:
        if self._version() > len(MIGRATIONS):
            raise StorageError(
                "The database {path} was written by a newer version of Hlidskjalf.", path=self.path
            )
        while self._version() < len(MIGRATIONS):
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                version = self._version()  # another process may have migrated while we waited
                if version < len(MIGRATIONS):
                    for statement in MIGRATIONS[version].split(";"):
                        if statement.strip():
                            self._connection.execute(statement)
                    self._connection.execute(f"PRAGMA user_version = {version + 1}")
                self._connection.execute("COMMIT")
            except BaseException:
                self._connection.execute("ROLLBACK")
                raise

    def add_snapshot(self, host: str, kind: str, collected_at: dt.datetime, payload: Any) -> None:
        self._connection.execute(
            "INSERT INTO snapshots (host, kind, collected_at, payload) VALUES (?, ?, ?, ?)",
            (host, kind, _stamp(collected_at), json.dumps(payload)),
        )

    def replace_snapshot(self, host: str, kind: str, moment: dt.datetime, payload: Any) -> None:
        """For large values of which only the latest matters."""
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            self._connection.execute(
                "DELETE FROM snapshots WHERE host = ? AND kind = ?", (host, kind)
            )
            self.add_snapshot(host, kind, moment, payload)
            self._connection.execute("COMMIT")
        except BaseException:
            self._connection.execute("ROLLBACK")
            raise

    def latest_snapshot(
        self, host: str, kind: str, *, answered: bool = False
    ) -> tuple[dt.datetime, Any] | None:
        """The latest value, or with `answered` the latest one from a server that was reachable."""
        reachable = f"AND {_REACHABLE} " if answered else ""
        row = self._connection.execute(
            "SELECT collected_at, payload FROM snapshots WHERE host = ? AND kind = ? "
            f"{reachable}ORDER BY collected_at DESC, id DESC LIMIT 1",
            (host, kind),
        ).fetchone()
        return (dt.datetime.fromisoformat(row[0]), json.loads(row[1])) if row else None

    def confirm_snapshot(self, host: str, kind: str, seen_at: dt.datetime, payload: Any) -> None:
        """Like add_snapshot, but an unchanged value only gets the new time."""
        latest = self.latest_snapshot(host, kind)
        if latest is None or latest[1] != payload:
            self.add_snapshot(host, kind, seen_at, payload)
            return
        self._connection.execute(
            "UPDATE snapshots SET collected_at = ? WHERE host = ? AND kind = ? "
            "AND collected_at = ?",
            (_stamp(seen_at), host, kind, _stamp(latest[0])),
        )

    # --- plans, and jobs that change servers -------------------------------------------

    def add_plan(self, name: str, host: str, created_at: dt.datetime, payload: Any) -> None:
        self._connection.execute(
            "INSERT INTO plans (id, host, created_at, payload) VALUES (?, ?, ?, ?)",
            (name, host, _stamp(created_at), json.dumps(payload)),
        )

    def plan(self, name: str) -> Any:
        row = self._connection.execute("SELECT payload FROM plans WHERE id = ?", (name,)).fetchone()
        return json.loads(row[0]) if row else None

    def add_job(self, name: str, host: str, created_at: dt.datetime, request: Any) -> None:
        self._connection.execute(
            "INSERT INTO jobs (id, host, created_at, request) VALUES (?, ?, ?, ?)",
            (name, host, _stamp(created_at), json.dumps(request)),
        )

    def open_jobs(self) -> list[tuple[str, str]]:
        """Id and server of all jobs whose end is not known, oldest first."""
        return self._connection.execute(
            "SELECT id, host FROM jobs WHERE finished_at IS NULL ORDER BY created_at"
        ).fetchall()

    def mark_job_seen(self, name: str) -> None:
        """The server has confirmed that it knows the job."""
        self._connection.execute("UPDATE jobs SET seen = 1 WHERE id = ?", (name,))

    def job_seen(self, name: str) -> bool:
        row = self._connection.execute("SELECT seen FROM jobs WHERE id = ?", (name,)).fetchone()
        return bool(row and row[0])

    def finish_job(self, name: str, finished_at: dt.datetime, result: Any) -> None:
        """The first result counts and is never replaced."""
        self._connection.execute(
            "UPDATE jobs SET finished_at = ?, result = ? WHERE id = ? AND finished_at IS NULL",
            (_stamp(finished_at), json.dumps(result), name),
        )

    def job_result(self, name: str) -> Any:
        row = self._connection.execute("SELECT result FROM jobs WHERE id = ?", (name,)).fetchone()
        return json.loads(row[0]) if row and row[0] else None

    def purge(self, retention_days: int, *, now: dt.datetime | None = None) -> int:
        """Delete everything older than the retention period. Returns the number of rows.

        After DETAIL_DAYS only the last value of each day is kept. Otherwise one
        server would take up gigabytes per year. The last answer of a server
        that is unreachable since then is kept, too.
        """
        now = now or dt.datetime.now(dt.UTC)
        limit = _stamp(now - dt.timedelta(days=retention_days))
        detail = _stamp(now - dt.timedelta(days=DETAIL_DAYS))
        # Jobs without a known end are kept until it is known.
        self._connection.execute("DELETE FROM jobs WHERE finished_at < ?", (limit,))
        self._connection.execute("DELETE FROM plans WHERE created_at < ?", (limit,))
        return self._connection.execute(
            "DELETE FROM snapshots WHERE collected_at < ? OR (collected_at < ? AND EXISTS ("
            "SELECT 1 FROM snapshots AS later WHERE later.host = snapshots.host "
            "AND later.kind = snapshots.kind AND later.collected_at > snapshots.collected_at "
            "AND substr(later.collected_at, 1, 10) = substr(snapshots.collected_at, 1, 10)) "
            "AND id NOT IN (SELECT id FROM (SELECT id, max(collected_at) FROM snapshots "
            f"WHERE {_REACHABLE} GROUP BY host, kind)))",
            (limit, detail),
        ).rowcount


def _stamp(moment: dt.datetime) -> str:
    """UTC with a fixed width, so that comparing text compares time."""
    if moment.tzinfo is None:
        raise ValueError("a timestamp needs a time zone")
    return moment.astimezone(dt.UTC).isoformat(timespec="microseconds")
