# SPDX-License-Identifier: GPL-3.0-only
"""Plans, checks and carries out changes in the background, for all workspaces.

It belongs to the window and not to a page, so a change goes on and stays visible
while another workspace is open.
"""

from __future__ import annotations

import datetime as dt
import threading
from collections.abc import Callable, Collection, Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from hlidskjalf_core import credentials, inventory
from hlidskjalf_core.change import approval, preflight, protocol, rollout, workarounds
from hlidskjalf_core.change import plan as plans
from hlidskjalf_core.change.models import PREFLIGHT_AGE, End, Plan, Preflight, Result
from hlidskjalf_core.credentials import Credentials
from hlidskjalf_core.cve.trivy import Cancelled
from hlidskjalf_core.registry import Registry
from hlidskjalf_core.secrets import SecretStore
from hlidskjalf_core.storage import Database
from hlidskjalf_core.workspace import Workspace
from PySide6.QtCore import QObject, Signal, Slot

from hlidskjalf.background import Background

# Servers that are planned or checked at the same time. Matching needs a lot of memory.
PARALLEL = 3
# An approval takes a moment to read, and the check must still count afterwards.
SPARE = dt.timedelta(minutes=5)


@dataclass(frozen=True)
class Request:
    """What the user wants to be planned."""

    action: str = "update"
    scope: str = "security"
    # Packages for each server, only for the scope "packages".
    names: Mapping[str, Collection[str]] = field(default_factory=dict)
    removals: bool = False
    module: str = ""


@dataclass
class Run:
    """An approval that is carried out, or the look at what an earlier one left behind."""

    workspace: Workspace
    hosts: list[str]
    resumed: bool = False
    control: rollout.Control = field(default_factory=rollout.Control)
    # The latest news of each server, and what its package manager printed.
    progress: dict[str, rollout.Progress] = field(default_factory=dict)
    outputs: dict[str, str] = field(default_factory=dict)
    # Every step of every server with the time it began, for the log of the run.
    steps: list[tuple[dt.datetime, str, str]] = field(default_factory=list)
    plans: dict[str, Plan] = field(default_factory=dict)
    # What was approved, and what was found right before the change.
    preflights: dict[str, Preflight] = field(default_factory=dict)
    current: str = ""
    finished: bool = False
    ended_at: dt.datetime | None = None
    end: End | None = None
    problem: Exception | None = None
    # Whether it is still unknown how something ended. Only with `resumed`.
    left: bool = False


@dataclass
class Board:
    """The changes of one workspace that are being prepared or carried out."""

    workspace: Workspace
    # In the order in which they are carried out.
    plans: dict[str, Plan] = field(default_factory=dict)
    # By the id of the plan.
    preflights: dict[str, Preflight] = field(default_factory=dict)
    # Servers that are being worked on: "planning" or "checking".
    working: dict[str, str] = field(default_factory=dict)
    problems: dict[str, Exception] = field(default_factory=dict)
    excluded: set[str] = field(default_factory=set)
    reboots: set[str] = field(default_factory=set)
    run: Run | None = None
    cancel: threading.Event = field(default_factory=threading.Event)

    def preflight(self, host: str) -> Preflight | None:
        plan = self.plans.get(host)
        return self.preflights.get(plan.id) if plan else None

    def chosen(self) -> list[str]:
        """Servers to be approved, in their order."""
        return [
            host
            for host, plan in self.plans.items()
            if plan.executable and host not in self.excluded
        ]

    def outdated(self, hosts: Iterable[str], spare: dt.timedelta = SPARE) -> list[str]:
        """Servers whose last check no longer counts, or will not for long."""
        now = dt.datetime.now(dt.UTC)
        found = []
        for host in hosts:
            checked = self.preflight(host)
            if checked is None or now - checked.checked_at > PREFLIGHT_AGE - spare:
                found.append(host)
        return found

    @property
    def running(self) -> bool:
        return self.run is not None and not self.run.finished


class Changer(QObject):
    # The id of the workspace.
    changed = Signal(str)
    # A change has ended, so the servers look different now.
    finished = Signal(object)
    _call = Signal(object)

    def __init__(self, registry: Registry, secrets: SecretStore, parent: QObject) -> None:
        super().__init__(parent)
        self._registry = registry
        self._secrets = secrets
        self._boards: dict[str, Board] = {}
        # Discarded plans stay in the database, but are not offered again.
        self._discarded: set[str] = set()
        self._planners: dict[str, Background] = {}
        self._runners: dict[str, Background] = {}
        # Emitted in the working threads, received in this object's thread.
        self._call.connect(self._execute)

    @Slot(object)
    def _execute(self, function: Callable[[], None]) -> None:
        function()

    # --- what there is --------------------------------------------------------

    def board(self, workspace: Workspace) -> Board:
        board = self._boards.setdefault(workspace.id, Board(workspace))
        board.workspace = workspace  # its settings may have changed
        return board

    @property
    def runs(self) -> list[Run]:
        return [board.run for board in self._boards.values() if board.run]

    def busy(self, workspace: Workspace) -> bool:
        """Whether something uses the data of the workspace."""
        return any(
            workspace.id in pool and pool[workspace.id].busy
            for pool in (self._planners, self._runners)
        )

    def forget(self, workspace: Workspace) -> None:
        """The workspace is about to be deleted."""
        self._boards.pop(workspace.id, None)
        self.changed.emit(workspace.id)

    def load(self, workspace: Workspace, *, resume: bool = False) -> None:
        """Bring back plans from before. With `resume` also find out how changes ended."""
        board = self.board(workspace)

        def work() -> tuple[list[Plan], bool]:
            with self._registry.database(workspace) as database:
                return plans.pending(database), resume and protocol.unfinished(database)

        def done(found: tuple[list[Plan], bool]) -> None:
            known, left = found
            fresh = {p.host: p for p in known if p.id not in self._discarded}
            kept = {host: fresh.pop(host) for host in board.plans if host in fresh}
            board.plans = kept | fresh
            if left and not board.running:
                self._resume(board)
            self.changed.emit(workspace.id)

        self._pool(self._planners, workspace).run(work, done, lambda _: None)

    # --- preparing --------------------------------------------------------------

    def plan(self, workspace: Workspace, hosts: list[str], request: Request) -> None:
        """Work out a plan for each server, and check it right away."""
        board = self.board(workspace)

        def one(host: str, known: Credentials | None, cancel: threading.Event) -> None:
            with self._registry.database(workspace) as database:
                plan = self._create(database, workspace, host, request, known, cancel)
                if cancel.is_set():
                    return
                self._call.emit(lambda: self._planned(board, plan))
                self._check(database, board, plan, known, cancel)

        self._each(board, hosts, "planning", one)

    def _create(
        self,
        database: Database,
        workspace: Workspace,
        host: str,
        request: Request,
        known: Credentials | None,
        cancel: threading.Event,
    ) -> Plan:
        if request.action == "block":
            return workarounds.block(workspace, database, host, request.module)
        if request.action == "unblock":
            return workarounds.unblock(database, host, request.module)
        return plans.create(
            workspace,
            database,
            host,
            request.scope,
            cache=self._registry.cache,
            names=request.names.get(host, ()),
            removals=request.removals,
            credentials=known,
            cancel=cancel,
        )

    def _planned(self, board: Board, plan: Plan) -> None:
        board.plans[plan.host] = plan
        # An approved restart or an excluded server belonged to the plan before.
        board.reboots.discard(plan.host)
        board.excluded.discard(plan.host)
        board.working[plan.host] = "checking"
        self.changed.emit(board.workspace.id)

    def check(
        self, workspace: Workspace, hosts: list[str], then: Callable[[], None] | None = None
    ) -> None:
        """Look at the servers again. Nothing is changed."""
        board = self.board(workspace)
        wanted = {host: board.plans[host] for host in hosts}

        def one(host: str, known: Credentials | None, cancel: threading.Event) -> None:
            with self._registry.database(workspace) as database:
                self._check(database, board, wanted[host], known, cancel)

        self._each(board, hosts, "checking", one, then)

    def _check(
        self,
        database: Database,
        board: Board,
        plan: Plan,
        known: Credentials | None,
        cancel: threading.Event,
    ) -> None:
        found = preflight.check(
            board.workspace,
            database,
            plan,
            credentials=known,
            cancel=cancel,
            trust=self._registry.trust(board.workspace),
        )
        if cancel.is_set():
            return

        def done() -> None:
            board.preflights[plan.id] = found
            self.changed.emit(board.workspace.id)

        self._call.emit(done)

    def _each(
        self,
        board: Board,
        hosts: list[str],
        word: str,
        work: Callable[[str, Credentials | None, threading.Event], None],
        then: Callable[[], None] | None = None,
    ) -> None:
        workspace = board.workspace
        if board.cancel.is_set():
            board.cancel = threading.Event()
        cancel = board.cancel
        for host in hosts:
            board.working[host] = word
            board.problems.pop(host, None)

        def one(host: str, known: Credentials | None) -> None:
            problem: Exception | None = None
            try:
                if not cancel.is_set():
                    work(host, known, cancel)
            except Cancelled:
                pass
            except Exception as exc:  # handed over to the user interface
                problem = exc
            self._call.emit(lambda: ended(host, problem))

        def ended(host: str, problem: Exception | None) -> None:
            board.working.pop(host, None)
            if problem and not cancel.is_set():
                board.problems[host] = problem
            self.changed.emit(workspace.id)

        def run() -> None:
            known = self._credentials(workspace, hosts)
            with ThreadPoolExecutor(PARALLEL) as pool:
                for host in hosts:
                    pool.submit(one, host, known.get(host))

        def failed(error: Exception) -> None:
            for host in hosts:
                board.working.pop(host, None)
                board.problems[host] = error
            self.changed.emit(workspace.id)

        def done(_: object) -> None:
            if then and not cancel.is_set():
                then()

        self._pool(self._planners, workspace).run(run, done, failed)
        self.changed.emit(workspace.id)

    def _credentials(self, workspace: Workspace, hosts: Collection[str]) -> dict[str, Credentials]:
        listed = [host for host in inventory.read_hosts(workspace) if host.name in hosts]
        return credentials.for_hosts(workspace, self._secrets, listed)

    def cancel(self, workspace: Workspace) -> None:
        """Stop planning and checking."""
        self.board(workspace).cancel.set()

    def discard(self, workspace: Workspace, host: str) -> None:
        board = self.board(workspace)
        board.problems.pop(host, None)
        if plan := board.plans.pop(host, None):
            self._discarded.add(plan.id)
        self.changed.emit(workspace.id)

    def move(self, workspace: Workspace, host: str, step: int) -> None:
        board = self.board(workspace)
        order = list(board.plans)
        old = order.index(host)
        new = max(0, min(len(order) - 1, old + step))
        order.insert(new, order.pop(old))
        board.plans = {name: board.plans[name] for name in order}
        self.changed.emit(workspace.id)

    # --- carrying out -------------------------------------------------------------

    def start(
        self,
        workspace: Workspace,
        hosts: list[str],
        typed_name: str,
        removals: Mapping[str, Collection[str]],
    ) -> None:
        """Approve the plans of these servers as they were shown, and carry them out."""
        board = self.board(workspace)
        if board.running:
            return
        checks = [board.preflights[board.plans[host].id] for host in hosts]
        reboots = board.reboots.intersection(hosts)

        def work(run: Run, database: Database) -> End:
            known = self._credentials(workspace, hosts)
            given = approval.approve(
                workspace,
                database,
                checks,
                typed_name=typed_name,
                removals=removals,
                reboots=reboots,
            )
            return rollout.run(
                workspace,
                database,
                given.id,
                lambda news: self._call.emit(lambda: self._progress(run, news)),
                cache=self._registry.cache,
                credentials=known,
                control=run.control,
                trust=self._registry.trust(workspace),
            )

        run = Run(workspace, list(hosts), plans={host: board.plans[host] for host in hosts})
        run.preflights = dict(zip(hosts, checks, strict=True))
        self._run(board, run, work)

    def _resume(self, board: Board) -> None:
        workspace = board.workspace

        def work(run: Run, database: Database) -> None:
            names = {host.name for host in inventory.read_hosts(workspace)}
            rollout.resume(
                workspace,
                database,
                lambda news: self._call.emit(lambda: self._progress(run, news)),
                cache=self._registry.cache,
                credentials=self._credentials(workspace, names),
                control=run.control,
            )
            run.left = protocol.unfinished(database)

        self._run(board, Run(workspace, [], resumed=True), work)

    def _run(self, board: Board, run: Run, work: Callable[[Run, Database], End | None]) -> None:
        board.run = run

        def job() -> End | None:
            with self._registry.database(run.workspace) as database:
                return work(run, database)

        def ended(end: End | None = None, problem: Exception | None = None) -> None:
            run.finished, run.end, run.problem = True, end, problem
            run.ended_at = dt.datetime.now(dt.UTC)
            self.load(run.workspace)
            self.changed.emit(run.workspace.id)
            self.finished.emit(run)

        self._pool(self._runners, run.workspace).run(job, ended, lambda error: ended(problem=error))
        self.changed.emit(run.workspace.id)

    def _progress(self, run: Run, news: rollout.Progress) -> None:
        if news.host not in run.hosts:
            run.hosts.append(news.host)
        run.current = news.host
        before = run.progress.get(news.host)
        if before is None or before.phase != news.phase:
            run.steps.append((dt.datetime.now(dt.UTC), news.host, news.phase))
        run.progress[news.host] = news
        if news.preflight:
            run.preflights[news.host] = news.preflight
        if news.status and news.status.output:
            run.outputs[news.host] = news.status.output
        self.changed.emit(run.workspace.id)

    def stop(self, workspace_id: str) -> None:
        """Finish the current server and do not begin another one.

        Merely looking at what an earlier change did can end at once.
        """
        if (board := self._boards.get(workspace_id)) and board.run:
            if board.run.resumed:
                board.run.control.close()
            else:
                board.run.control.stop.set()
            self.changed.emit(workspace_id)

    def dismiss(self, workspace_id: str) -> None:
        """The user has seen how it ended."""
        board = self._boards.get(workspace_id)
        if board and board.run and board.run.finished:
            board.run = None
            self.changed.emit(workspace_id)

    def close(self) -> None:
        """The app ends. Servers go on by themselves with what they have begun."""
        for board in self._boards.values():
            board.cancel.set()
            if board.run:
                board.run.control.close()
        for pool in (*self._planners.values(), *self._runners.values()):
            pool.wait()

    def _pool(self, pools: dict[str, Background], workspace: Workspace) -> Background:
        if workspace.id not in pools:
            pools[workspace.id] = Background(self)
        return pools[workspace.id]


def blocked(board: Board, hosts: Iterable[str]) -> list[str]:
    """Servers whose checks do not allow the change."""
    found = []
    for host in hosts:
        checked = board.preflight(host)
        if checked is None or any(c.result is Result.BLOCKED for c in checked.checks):
            found.append(host)
    return found
