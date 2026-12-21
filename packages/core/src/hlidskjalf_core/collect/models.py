# SPDX-License-Identifier: Apache-2.0
"""The typed form of what the probe reports about a host.

One model per probe block. Blocks carry
their own status, so a rule cannot accidentally read an empty list as "nothing
wrong" when the real answer was "could not look":

    if snap.services.usable and snap.services.failed_units.total > 0:
        ...

Everything a rule needs is a typed attribute. Nothing here is a dict lookup by
string, because a typo in a rule must be an import-time error, not a silent
false negative in a customer's report.
"""

from __future__ import annotations

from datetime import date, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class ProbeStatus(StrEnum):
    OK = "ok"
    DEGRADED = "degraded"
    UNSUPPORTED = "unsupported"
    FAILED = "failed"
    SKIPPED = "skipped"


class ProbeMode(StrEnum):
    FULL = "full"
    IDENTITY_ONLY = "identity_only"
    UNREACHABLE = "unreachable"


class Category(StrEnum):
    AVAILABILITY = "availability"
    SECURITY = "security"
    PATCHING = "patching"
    CAPACITY = "capacity"
    CONFIGURATION = "configuration"


class CategoryStatus(StrEnum):
    OK = "ok"
    DEGRADED = "degraded"
    ASSESSMENT_FAILED = "assessment_failed"


class OsFamily(StrEnum):
    DEBIAN = "debian"
    RHEL = "rhel"
    SUSE = "suse"
    OTHER = "other"


class LifecycleStatus(StrEnum):
    SUPPORTED = "supported"
    EOL_SOON = "eol_soon"
    EOL = "eol"
    STALE = "stale"
    UNKNOWN = "unknown"


class CappedList[T](BaseModel):
    """A list the host truncated, plus the count it truncated from.

    ``total`` is exact — the probe counts before capping — so a rule can state
    magnitude ("312 failed units") while showing only the first 25 names.
    Reading ``len(items)`` where ``total`` was meant is the mistake this type
    exists to make visible.
    """

    model_config = ConfigDict(extra="ignore")

    total: int = 0
    truncated: bool = False
    items: list[T] = Field(default_factory=list)

    def __bool__(self) -> bool:
        return self.total > 0


def empty_list() -> CappedList:
    return CappedList()


class Block(BaseModel):
    """Base of every probe block: the data plus how trustworthy it is."""

    model_config = ConfigDict(extra="ignore")

    status: ProbeStatus = ProbeStatus.UNSUPPORTED
    reason: str = ""
    missing_privilege: str = ""
    duration_ms: int = 0

    @property
    def usable(self) -> bool:
        """True when the block carries data. ``degraded`` still does."""
        return self.status in (ProbeStatus.OK, ProbeStatus.DEGRADED)

    @property
    def broke(self) -> bool:
        """A mechanism that exists and failed — this zeroes a category score.

        ``unsupported`` and ``skipped`` deliberately do not: a probe that is
        absent, or a privilege the customer chose not to grant, is a normal
        state and must not look like a problem with the host.
        """
        return self.status is ProbeStatus.FAILED


# --- identity ---------------------------------------------------------------


class OsInfo(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str = ""
    id_like: list[str] = Field(default_factory=list)
    family: OsFamily = OsFamily.OTHER
    version_id: str = ""
    codename: str = ""
    pretty_name: str = ""


class KernelInfo(BaseModel):
    model_config = ConfigDict(extra="ignore")

    release: str = ""
    version: str = ""
    arch: str = ""


class Virtualization(BaseModel):
    model_config = ConfigDict(extra="ignore")

    type: str = "unknown"
    role: str = "unknown"


class Lifecycle(BaseModel):
    """Resolved centrally, never by the probe.

    The probe reports only what the host itself knows; the built-in table, the
    customer override and the ``stale`` state come from
    ``collectors/lifecycle.py``. See docs/probe-contract.md §7.
    """

    model_config = ConfigDict(extra="ignore")

    status: LifecycleStatus = LifecycleStatus.UNKNOWN
    eol_date: date | None = None
    days_to_eol: int | None = None
    source: str = "none"
    table_as_of: date | None = None
    note: str = ""


class IdentityBlock(Block):
    hostname: str = ""
    fqdn: str = ""
    os: OsInfo = Field(default_factory=OsInfo)
    kernel: KernelInfo = Field(default_factory=KernelInfo)
    machine_id_hash: str = ""
    product_uuid_hash: str = ""
    boot_id: str = ""
    uptime_seconds: int = 0
    booted_at: datetime | None = None
    virtualization: Virtualization = Field(default_factory=Virtualization)
    cloud: dict[str, str] = Field(default_factory=dict)
    product: dict[str, str] = Field(default_factory=dict)
    lifecycle: Lifecycle = Field(default_factory=Lifecycle)


# --- patching ---------------------------------------------------------------


class RebootBlock(Block):
    required: bool | None = None
    reason: str | None = None
    source: str = ""
    running_kernel: str = ""
    newest_installed_kernel: str = ""
    pending_packages: CappedList[str] = Field(default_factory=empty_list)


class PackageUpdate(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str = ""
    current_version: str | None = None
    new_version: str | None = None
    origin: str | None = None
    advisory: str | None = None
    severity: str | None = None


class UpdateCounts(BaseModel):
    model_config = ConfigDict(extra="ignore")

    security: int = 0
    regular: int = 0
    total: int = 0


class PackagesBlock(Block):
    manager: str = "unknown"
    cache_only: bool = True
    # None when the age could not be read at all. A large value is itself a
    # finding: cache-only counts are only as fresh as the metadata behind them.
    metadata_age_hours: float | None = None
    updates: UpdateCounts = Field(default_factory=UpdateCounts)
    security_packages: CappedList[PackageUpdate] = Field(default_factory=empty_list)
    held: CappedList[str] = Field(default_factory=empty_list)
    last_update_at: datetime | None = None


class UpdateAutomationBlock(Block):
    enabled: bool = False
    mechanism: str = "none"
    timer_state: str | None = None
    last_run_at: datetime | None = None
    config: dict[str, bool] = Field(default_factory=dict)


# --- availability -----------------------------------------------------------


class FailedUnit(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str = ""
    load: str = ""
    active: str = ""
    sub: str = ""
    n_restarts: int = 0


class NamedUnit(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str = ""


class RestartLoop(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str = ""
    n_restarts: int = 0
    since: datetime | None = None


class ServicesBlock(Block):
    system_state: str = "unknown"
    total_units: int = 0
    failed_units: CappedList[FailedUnit] = Field(default_factory=empty_list)
    enabled_but_dead: CappedList[NamedUnit] = Field(default_factory=empty_list)
    restart_loops: CappedList[RestartLoop] = Field(default_factory=empty_list)


# --- capacity ---------------------------------------------------------------


class Filesystem(BaseModel):
    model_config = ConfigDict(extra="ignore")

    mount: str = ""
    source: str = ""
    fstype: str = ""
    size_kb: int = 0
    used_kb: int = 0
    use_percent: int | None = None
    # None means "this filesystem has no fixed inode table" (btrfs, xfs without
    # ftype). Never read it as zero.
    inodes_total: int | None = None
    inodes_used: int | None = None
    inodes_percent: int | None = None
    readonly: bool = False
    flags: list[str] = Field(default_factory=list)


class NetworkMount(BaseModel):
    model_config = ConfigDict(extra="ignore")

    mount: str = ""
    fstype: str = ""


class FilesystemsBlock(Block):
    items: CappedList[Filesystem] = Field(default_factory=empty_list)
    network_mounts: CappedList[NetworkMount] = Field(default_factory=empty_list)
    excluded_fstypes: list[str] = Field(default_factory=list)


class MemoryBlock(Block):
    total_kb: int = 0
    available_kb: int = 0
    used_percent: int | None = None
    swap_total_kb: int = 0
    swap_used_kb: int = 0
    swap_used_percent: int | None = None
    oom_kills_since_boot: int = 0


class Process(BaseModel):
    model_config = ConfigDict(extra="ignore")

    comm: str = ""
    cpu_percent: float = 0.0
    rss_kb: int = 0


class LoadBlock(Block):
    load1: float = 0.0
    load5: float = 0.0
    load15: float = 0.0
    cpu_count: int = 1
    load15_per_cpu: float = 0.0
    pressure: dict[str, float] = Field(default_factory=dict)
    top_processes: CappedList[Process] = Field(default_factory=empty_list)


class SmartDevice(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str = ""
    type: str | None = None
    smart_status: str = "unknown"
    temperature_c: int | None = None
    power_on_hours: int | None = None
    reallocated_sectors: int | None = None
    media_errors: int | None = None
    wear_percent: int | None = None
    note: str = ""


class DiskHealthBlock(Block):
    devices: CappedList[SmartDevice] = Field(default_factory=empty_list)


# --- security ---------------------------------------------------------------


class SshdBlock(Block):
    permit_root_login: str | None = None
    password_authentication: bool | None = None
    pubkey_authentication: bool | None = None
    permit_empty_passwords: bool | None = None
    kbd_interactive_authentication: bool | None = None
    x11_forwarding: bool | None = None
    allow_tcp_forwarding: str | None = None
    max_auth_tries: int | None = None
    client_alive_interval: int | None = None
    use_dns: bool | None = None
    ports: list[int] = Field(default_factory=list)
    listen_addresses: list[str] = Field(default_factory=list)
    # sshd -T does not resolve Match blocks; a rule should phrase its finding
    # carefully when this is true rather than issue a false all-clear.
    has_match_blocks: bool = False


class SudoBlock(Block):
    self_privileges: CappedList[str] = Field(default_factory=empty_list)
    nopasswd_all: CappedList[str] = Field(default_factory=empty_list)
    wildcard_entries: CappedList[str] = Field(default_factory=empty_list)
    groups_with_all: CappedList[str] = Field(default_factory=empty_list)


class AccountsBlock(Block):
    uid0_accounts: CappedList[str] = Field(default_factory=empty_list)
    duplicate_uids: CappedList[str] = Field(default_factory=empty_list)
    system_accounts_with_shell: CappedList[str] = Field(default_factory=empty_list)
    empty_password: CappedList[str] = Field(default_factory=empty_list)
    password_never_expires: CappedList[str] = Field(default_factory=empty_list)
    shadow_readable: bool = False


class ListeningSocket(BaseModel):
    model_config = ConfigDict(extra="ignore")

    proto: str = ""
    local_addr: str = ""
    port: int | None = None
    scope: str = "unknown"
    process: str | None = None
    pid: int | None = None
    unit: str | None = None


class ListeningSocketsBlock(Block):
    items: CappedList[ListeningSocket] = Field(default_factory=empty_list)
    process_info_available: bool = False


class FirewallBlock(Block):
    backend: str = "none"
    active: bool | None = None
    default_policy_input: str | None = None
    rule_count: int | None = None


class MacBlock(Block):
    backend: str = "none"
    # None means unknown, not "no". A rule must be able to tell the two apart.
    enforcing: bool | None = None
    selinux: dict = Field(default_factory=dict)
    apparmor: dict = Field(default_factory=dict)


class WorldWritablePath(BaseModel):
    model_config = ConfigDict(extra="ignore")

    path: str = ""
    mode: str = ""
    owner: str = ""
    type: str = ""


class WorldWritableBlock(Block):
    paths: CappedList[WorldWritablePath] = Field(default_factory=empty_list)
    # In the snapshot so a report can scope its claim honestly: "in these
    # roots, to depth 6", never "on this host".
    searched_roots: list[str] = Field(default_factory=list)
    method: str = ""


class Certificate(BaseModel):
    model_config = ConfigDict(extra="ignore")

    path: str = ""
    subject_cn: str | None = None
    issuer_cn: str | None = None
    not_after: datetime | None = None
    days_remaining: int | None = None
    self_signed: bool = False


class CertsBlock(Block):
    items: CappedList[Certificate] = Field(default_factory=empty_list)
    searched_roots: list[str] = Field(default_factory=list)


# --- configuration ----------------------------------------------------------


class TimeSyncBlock(Block):
    service: str = "none"
    ntp_enabled: bool = False
    synchronized: bool = False
    timezone: str | None = None
    rtc_in_local_tz: bool = False
    offset_ms: float | None = None
    stratum: int | None = None
    last_sync_at: datetime | None = None


class DnsBlock(Block):
    resolver: str = "unknown"
    nameservers: list[str] = Field(default_factory=list)
    search: list[str] = Field(default_factory=list)
    options: list[str] = Field(default_factory=list)
    resolv_conf_mode: str | None = None
    managed_by: str = "unknown"


# --- logs -------------------------------------------------------------------


class LogWindow(BaseModel):
    # populate_by_name because "from" is a keyword: the wire name stays "from",
    # the attribute is from_.
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    mode: str = "window"
    from_: datetime | None = Field(default=None, alias="from")
    to: datetime | None = None
    cursor_end: str | None = None
    lines_scanned: int = 0
    truncated: bool = False
    sources: list[str] = Field(default_factory=list)


class LogSignature(BaseModel):
    model_config = ConfigDict(extra="ignore")

    sig_hash: str = ""
    signature: str = ""
    example: str = ""
    count: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    unit: str | None = None
    identifier: str | None = None
    priority_min: int | None = None
    priority_max: int | None = None
    matched_rule: str | None = None


class LogsBlock(Block):
    window: LogWindow = Field(default_factory=LogWindow)
    kernel_tainted: int = 0
    signatures: CappedList[LogSignature] = Field(default_factory=empty_list)
    # Deterministic counts over the whole window, uncapped. Binding for the
    # rules; the LLM may interpret them but never replace them.
    known: dict[str, int] = Field(default_factory=dict)

    @property
    def residual(self) -> list[LogSignature]:
        """Signatures no deterministic rule explained — the LLM's only input."""
        return [s for s in self.signatures.items if not s.matched_rule]


# --- host and fleet ---------------------------------------------------------


class Container(BaseModel):
    model_config = ConfigDict(extra="ignore")

    engine: str = ""
    name: str = ""
    image: str = ""
    image_id: str | None = None
    state: str = ""
    exit_code: int = 0
    restarts: int = 0
    started_at: str | None = None
    restart_policy: str = ""
    project: str | None = None
    health: str | None = None


class ContainerImage(BaseModel):
    model_config = ConfigDict(extra="ignore")

    engine: str = ""
    id: str | None = None
    tags: list[str] = Field(default_factory=list)
    digests: list[str] = Field(default_factory=list)


class ContainersBlock(Block):
    engines: list[str] = Field(default_factory=list)
    containers: CappedList[Container] = Field(default_factory=empty_list)
    images: CappedList[ContainerImage] = Field(default_factory=empty_list)


class BackupPath(BaseModel):
    model_config = ConfigDict(extra="ignore")

    path: str
    exists: bool = False
    readable: bool = True
    newest_at: datetime | None = None
    newest_bytes: int | None = None
    files: int = 0
    truncated: bool = False


class BackupTimer(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    active: bool = False
    last_run_at: datetime | None = None
    last_result: str | None = None


class BackupBlock(Block):
    paths: list[BackupPath] = Field(default_factory=list)
    timers: list[BackupTimer] = Field(default_factory=list)


class BlockedModule(BaseModel):
    """A kernel module that cannot be loaded."""

    model_config = ConfigDict(extra="ignore")

    name: str
    file: str = ""
    # Whether Hlidskjalf wrote the file.
    own: bool = False
    # Then the block has no effect yet.
    loaded: bool = False
    # Named in the file.
    cves: list[str] = Field(default_factory=list)


class ModulesBlock(Block):
    blocked: CappedList[BlockedModule] = Field(default_factory=empty_list)


class CategoryHealth(BaseModel):
    model_config = ConfigDict(extra="ignore")

    status: CategoryStatus = CategoryStatus.OK
    reasons: list[str] = Field(default_factory=list)
    missing_privileges: list[str] = Field(default_factory=list)

    @property
    def assessable(self) -> bool:
        return self.status is not CategoryStatus.ASSESSMENT_FAILED


class HostSnapshot(BaseModel):
    """One host, as the rules see it.

    A host that never answered is still a HostSnapshot with ``reachable=False``
    and a reason — never a missing entry. A fleet of 60 with 4 silent hosts is
    not a fleet of 56.
    """

    model_config = ConfigDict(extra="ignore")

    host: str
    reachable: bool = True
    unreachable_reason: str = ""
    error_kind: str = ""

    probe_mode: ProbeMode = ProbeMode.FULL
    probe_version: str = ""
    collected_at: datetime | None = None
    duration_ms: int = 0
    budget_exceeded: bool = False

    identity: IdentityBlock = Field(default_factory=IdentityBlock)
    reboot: RebootBlock = Field(default_factory=RebootBlock)
    packages: PackagesBlock = Field(default_factory=PackagesBlock)
    update_automation: UpdateAutomationBlock = Field(default_factory=UpdateAutomationBlock)
    services: ServicesBlock = Field(default_factory=ServicesBlock)
    filesystems: FilesystemsBlock = Field(default_factory=FilesystemsBlock)
    memory: MemoryBlock = Field(default_factory=MemoryBlock)
    load: LoadBlock = Field(default_factory=LoadBlock)
    disk_health: DiskHealthBlock = Field(default_factory=DiskHealthBlock)
    sshd: SshdBlock = Field(default_factory=SshdBlock)
    sudo: SudoBlock = Field(default_factory=SudoBlock)
    accounts: AccountsBlock = Field(default_factory=AccountsBlock)
    listening_sockets: ListeningSocketsBlock = Field(default_factory=ListeningSocketsBlock)
    firewall: FirewallBlock = Field(default_factory=FirewallBlock)
    mac: MacBlock = Field(default_factory=MacBlock)
    world_writable: WorldWritableBlock = Field(default_factory=WorldWritableBlock)
    certs: CertsBlock = Field(default_factory=CertsBlock)
    time_sync: TimeSyncBlock = Field(default_factory=TimeSyncBlock)
    dns: DnsBlock = Field(default_factory=DnsBlock)
    logs: LogsBlock = Field(default_factory=LogsBlock)
    containers: ContainersBlock = Field(default_factory=ContainersBlock)
    backup: BackupBlock = Field(default_factory=BackupBlock)
    modules: ModulesBlock = Field(default_factory=ModulesBlock)

    category_health: dict[Category, CategoryHealth] = Field(default_factory=dict)
    # Anything the document said that this version does not understand. Kept so
    # data from another version is noticed instead of silently dropped.
    parse_warnings: list[str] = Field(default_factory=list)

    def block(self, name: str) -> Block:
        return getattr(self, name)

    def health(self, category: Category) -> CategoryHealth:
        return self.category_health.get(category, CategoryHealth())

    @property
    def missing_privileges(self) -> list[str]:
        grants = {
            block.missing_privilege
            for block in (self.block(name) for name in BLOCK_NAMES)
            if block.missing_privilege
        }
        return sorted(grants)

    @property
    def display_os(self) -> str:
        os_info = self.identity.os
        return os_info.pretty_name or f"{os_info.id} {os_info.version_id}".strip()


BLOCK_NAMES: tuple[str, ...] = (
    "identity",
    "reboot",
    "packages",
    "update_automation",
    "services",
    "filesystems",
    "memory",
    "load",
    "disk_health",
    "sshd",
    "sudo",
    "accounts",
    "listening_sockets",
    "firewall",
    "mac",
    "world_writable",
    "certs",
    "time_sync",
    "dns",
    "logs",
    "containers",
    "backup",
    "modules",
)

BLOCK_MODELS: dict[str, type[Block]] = {
    "identity": IdentityBlock,
    "reboot": RebootBlock,
    "packages": PackagesBlock,
    "update_automation": UpdateAutomationBlock,
    "services": ServicesBlock,
    "filesystems": FilesystemsBlock,
    "memory": MemoryBlock,
    "load": LoadBlock,
    "disk_health": DiskHealthBlock,
    "sshd": SshdBlock,
    "sudo": SudoBlock,
    "accounts": AccountsBlock,
    "listening_sockets": ListeningSocketsBlock,
    "firewall": FirewallBlock,
    "mac": MacBlock,
    "world_writable": WorldWritableBlock,
    "certs": CertsBlock,
    "time_sync": TimeSyncBlock,
    "dns": DnsBlock,
    "logs": LogsBlock,
    "containers": ContainersBlock,
    "backup": BackupBlock,
    "modules": ModulesBlock,
}
