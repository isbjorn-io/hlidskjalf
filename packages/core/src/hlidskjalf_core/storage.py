# SPDX-License-Identifier: Apache-2.0
"""The local SQLite database of one workspace."""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import sqlite3
from collections.abc import Iterator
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
    # The protocol of changes. Entries are added and expire, but never change.
    """
    CREATE TABLE protocol (
        id INTEGER PRIMARY KEY,
        approval TEXT NOT NULL,
        kind TEXT NOT NULL,
        host TEXT NOT NULL,
        at TEXT NOT NULL,
        payload TEXT NOT NULL,
        UNIQUE (approval, kind, host)
    );
    ALTER TABLE jobs ADD COLUMN approval TEXT;
    CREATE TRIGGER protocol_is_final BEFORE UPDATE ON protocol
    BEGIN SELECT RAISE(ABORT, 'the protocol cannot be changed'); END;
    CREATE TRIGGER plans_are_final BEFORE UPDATE ON plans
    BEGIN SELECT RAISE(ABORT, 'a plan cannot be changed'); END;
    CREATE TRIGGER jobs_are_final
    BEFORE UPDATE OF id, host, created_at, request, approval ON jobs
    BEGIN SELECT RAISE(ABORT, 'a job cannot be changed'); END;
    CREATE TRIGGER results_are_final BEFORE UPDATE ON jobs WHEN OLD.finished_at IS NOT NULL
    BEGIN SELECT RAISE(ABORT, 'a result cannot be changed'); END;
    """,
    # Plans for clusters: merge requests, and changes directly in the cluster.
    """
    CREATE TABLE merge_plans (
        id TEXT PRIMARY KEY,
        cluster TEXT NOT NULL,
        created_at TEXT NOT NULL,
        payload TEXT NOT NULL
    );
    CREATE TRIGGER merge_plans_are_final BEFORE UPDATE ON merge_plans
    BEGIN SELECT RAISE(ABORT, 'a plan cannot be changed'); END;
    """,
    # Every request to an LLM: what for, where to and how it went. Never the texts.
    """
    CREATE TABLE llm_requests (
        id INTEGER PRIMARY KEY,
        at TEXT NOT NULL,
        task TEXT NOT NULL,
        address TEXT NOT NULL,
        model TEXT NOT NULL,
        sent INTEGER NOT NULL,
        received INTEGER NOT NULL,
        seconds REAL NOT NULL,
        outcome TEXT NOT NULL,
        problem TEXT NOT NULL
    );
    CREATE TRIGGER llm_requests_are_final BEFORE UPDATE ON llm_requests
    BEGIN SELECT RAISE(ABORT, 'the protocol cannot be changed'); END;
    """,
)
# Entries of the protocol that are written together with the job.
START, RESULT = "start", "result"
# And the others.
APPROVAL, BEGIN, PREFLIGHT, END = "approval", "begin", "preflight", "end"
REBOOT, REBOOTED, FOLLOW_UP = "reboot", "rebooted", "followup"
UNBLOCK = "unblock"
# A node of a cluster: drained before the update, and uncordoned when its server is fine.
CORDONED, UNCORDONED = "cordoned", "uncordoned"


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
                    for statement in _statements(MIGRATIONS[version]):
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

    def add_cluster_plan(
        self, name: str, cluster: str, created_at: dt.datetime, payload: Any
    ) -> None:
        self._connection.execute(
            "INSERT INTO merge_plans (id, cluster, created_at, payload) VALUES (?, ?, ?, ?)",
            (name, cluster, _stamp(created_at), json.dumps(payload)),
        )

    def cluster_plan(self, name: str) -> Any:
        row = self._connection.execute(
            "SELECT payload FROM merge_plans WHERE id = ?", (name,)
        ).fetchone()
        return json.loads(row[0]) if row else None

    def cluster_plans(self, cluster: str, limit: int = 50) -> list[Any]:
        """The latest plans for a cluster, newest first."""
        rows = self._connection.execute(
            "SELECT payload FROM merge_plans WHERE cluster = ? ORDER BY created_at DESC LIMIT ?",
            (cluster, limit),
        )
        return [json.loads(row[0]) for row in rows]

    def plans_since(self, moment: dt.datetime) -> list[tuple[Any, bool]]:
        """Plans and whether they were started, oldest first."""
        rows = self._connection.execute(
            "SELECT payload, EXISTS (SELECT 1 FROM jobs "
            "WHERE json_extract(jobs.request, '$.plan') = plans.id) "
            "FROM plans WHERE created_at >= ? ORDER BY created_at",
            (_stamp(moment),),
        )
        return [(json.loads(payload), bool(started)) for payload, started in rows]

    def add_job(
        self, name: str, host: str, created_at: dt.datetime, request: Any, approval: str
    ) -> bool:
        """False if this approval was already used for the server."""
        with self._transaction():
            if not self.add_entry(approval, START, host, created_at, {"job": name}):
                return False
            self._connection.execute(
                "INSERT INTO jobs (id, host, created_at, request, approval) VALUES (?, ?, ?, ?, ?)",
                (name, host, _stamp(created_at), json.dumps(request), approval),
            )
            return True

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
        with self._transaction():
            row = self._connection.execute(
                "UPDATE jobs SET finished_at = ?, result = ? WHERE id = ? AND finished_at IS NULL "
                "RETURNING approval, host",
                (_stamp(finished_at), json.dumps(result), name),
            ).fetchone()
            if row:
                # The output can be long and stays with the job.
                entry = {key: value for key, value in result.items() if key != "output"}
                self.add_entry(row[0], RESULT, row[1], finished_at, {"job": name, **entry})

    def job_result(self, name: str) -> Any:
        row = self._connection.execute("SELECT result FROM jobs WHERE id = ?", (name,)).fetchone()
        return json.loads(row[0]) if row and row[0] else None

    def blocks(self, host: str) -> dict[str, list[str]]:
        """Kernel modules that should be blocked, by what this app did on the server."""
        rows = self._connection.execute(
            "SELECT finished_at AS at, json_extract(request, '$.action'), "
            "json_extract(request, '$.modules') FROM jobs WHERE host = :host "
            "AND json_extract(request, '$.action') IN ('block', 'unblock') "
            "AND json_extract(result, '$.state') = 'done' "
            "UNION ALL SELECT at, 'unblock', json_extract(payload, '$.modules') FROM protocol "
            "WHERE host = :host AND kind = :kind AND json_extract(payload, '$.done') ORDER BY at",
            {"host": host, "kind": UNBLOCK},
        )
        found: dict[str, list[str]] = {}
        for _, action, modules in rows:
            for module in json.loads(modules):
                found.pop(module["name"], None)
                if action == "block":
                    found[module["name"]] = module["cves"]
        return found

    # --- the protocol -------------------------------------------------------------------

    def add_entry(
        self, approval: str, kind: str, host: str, moment: dt.datetime, payload: Any
    ) -> bool:
        """Each kind exists once per approval and server. False if it is there already."""
        return bool(
            self._connection.execute(
                "INSERT INTO protocol (approval, kind, host, at, payload) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT DO NOTHING",
                (approval, kind, host, _stamp(moment), json.dumps(payload)),
            ).rowcount
        )

    def entry(self, approval: str, kind: str, host: str = "") -> Any:
        row = self._connection.execute(
            "SELECT payload FROM protocol WHERE approval = ? AND kind = ? AND host = ?",
            (approval, kind, host),
        ).fetchone()
        return json.loads(row[0]) if row else None

    def entries(self, approval: str) -> list[tuple[str, str, dt.datetime, Any]]:
        """Kind, server, time and content, in the order they were written."""
        rows = self._connection.execute(
            "SELECT kind, host, at, payload FROM protocol WHERE approval = ? ORDER BY id",
            (approval,),
        )
        return [(k, h, dt.datetime.fromisoformat(at), json.loads(p)) for k, h, at, p in rows]

    def approvals(self) -> list[str]:
        """Newest first."""
        rows = self._connection.execute(
            "SELECT approval FROM protocol GROUP BY approval ORDER BY min(id) DESC"
        )
        return [row[0] for row in rows]

    # --- requests to an LLM ---------------------------------------------------------------

    def add_llm_request(self, moment: dt.datetime, **entry: Any) -> None:
        """task, address, model, sent and received (characters), seconds, outcome, problem."""
        self._connection.execute(
            "INSERT INTO llm_requests (at, task, address, model, sent, received, seconds, "
            "outcome, problem) VALUES (:at, :task, :address, :model, :sent, :received, "
            ":seconds, :outcome, :problem)",
            {"at": _stamp(moment), **entry},
        )

    def llm_requests(self, limit: int = 100) -> list[dict[str, Any]]:
        """Newest first."""
        cursor = self._connection.execute(
            "SELECT at, task, address, model, sent, received, seconds, outcome, problem "
            "FROM llm_requests ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        names = [column[0] for column in cursor.description]
        found = [dict(zip(names, row, strict=True)) for row in cursor]
        for entry in found:
            entry["at"] = dt.datetime.fromisoformat(entry["at"])
        return found

    @contextlib.contextmanager
    def _transaction(self) -> Iterator[None]:
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            yield
            self._connection.execute("COMMIT")
        except BaseException:
            self._connection.execute("ROLLBACK")
            raise

    def purge(self, retention_days: int, *, now: dt.datetime | None = None) -> int:
        """Delete everything older than the retention period. Returns the number of rows.

        After DETAIL_DAYS only the last value of each day is kept. Otherwise one
        server would take up gigabytes per year. The last answer of a server
        that is unreachable since then is kept, too.
        """
        now = now or dt.datetime.now(dt.UTC)
        limit = _stamp(now - dt.timedelta(days=retention_days))
        detail = _stamp(now - dt.timedelta(days=DETAIL_DAYS))
        # An approval and everything about it expire together. Jobs without a known
        # end are kept until it is known.
        with self._transaction():
            self._connection.execute(
                "DELETE FROM protocol WHERE approval IN (SELECT approval FROM protocol "
                "GROUP BY approval HAVING max(at) < ?) AND approval NOT IN "
                "(SELECT approval FROM jobs WHERE finished_at IS NULL AND approval IS NOT NULL)",
                (limit,),
            )
            self._connection.execute(
                "DELETE FROM jobs WHERE finished_at < ? AND NOT EXISTS "
                "(SELECT 1 FROM protocol WHERE protocol.approval = jobs.approval)",
                (limit,),
            )
            self._connection.execute(
                "DELETE FROM plans WHERE created_at < ? AND id NOT IN ("
                "SELECT json_extract(item.value, '$.plan') FROM protocol, "
                "json_each(protocol.payload, '$.items') AS item WHERE protocol.kind = 'approval')",
                (limit,),
            )
            self._connection.execute(
                "DELETE FROM merge_plans WHERE created_at < ? AND id NOT IN (SELECT "
                "json_extract(payload, '$.plan') FROM protocol "
                "WHERE kind IN ('merge_approval', 'direct_approval'))",
                (limit,),
            )
            self._connection.execute("DELETE FROM llm_requests WHERE at < ?", (limit,))
        return self._connection.execute(
            "DELETE FROM snapshots WHERE collected_at < ? OR (collected_at < ? AND EXISTS ("
            "SELECT 1 FROM snapshots AS later WHERE later.host = snapshots.host "
            "AND later.kind = snapshots.kind AND later.collected_at > snapshots.collected_at "
            "AND substr(later.collected_at, 1, 10) = substr(snapshots.collected_at, 1, 10)) "
            "AND id NOT IN (SELECT id FROM (SELECT id, max(collected_at) FROM snapshots "
            f"WHERE {_REACHABLE} GROUP BY host, kind)))",
            (limit, detail),
        ).rowcount


def _statements(script: str) -> Iterator[str]:
    """Split at the semicolons that end a statement. Triggers contain others."""
    statement = ""
    for part in script.split(";"):
        statement += part
        if sqlite3.complete_statement(statement + ";"):
            yield statement
            statement = ""
        else:
            statement += ";"
    if statement.strip("; \n"):
        yield statement


def _stamp(moment: dt.datetime) -> str:
    """UTC with a fixed width, so that comparing text compares time."""
    if moment.tzinfo is None:
        raise ValueError("a timestamp needs a time zone")
    return moment.astimezone(dt.UTC).isoformat(timespec="microseconds")
