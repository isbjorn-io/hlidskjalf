# Implementation plan, step 2: Linux, changes with approval

Status: 2026-12-21

## Result

From the CVE list or the overview a plan is made: which packages arrive on which server in which version, which services are affected and whether a restart is needed. After the approval the app applies it server by server, stops at the first error, checks afterwards and records everything. If there is no update yet, it can block a kernel module and later remove the block again with the update.

Not in step 2: upgrades to a new release of the distribution, updates of container images, own playbooks, scheduled execution, Kubernetes nodes. The app still only shows affected images.

## Technical pre-test (2026-12-21)

Checked on VMs with Ubuntu 24.04.5, Debian 13 and AlmaLinux 9.9. There were no updates for Debian on that day, so only the module block is proven there.

| Question | Result |
|---|---|
| Can an update be worked out in advance? | Ubuntu: yes, also without root (`apt-get -s`). AlmaLinux: yes, but only with root (`dnf --assumeno`) |
| Can versions be fixed? | Yes, on both. If a version no longer exists, the command stops |
| Is the list of chosen packages enough? | No. Four packages pulled in seven more on Ubuntu, `openssl` three on AlmaLinux |
| Does an update survive the end of the SSH connection? | Yes, as its own systemd unit (`systemd-run`). Result and exit code stay available |
| Can an update be undone? | AlmaLinux: in the test yes (`dnf history undo`). Ubuntu: not reliably, the previous version was no longer in the package sources |
| Does the block for `tls` (kTLS) work? | Yes, on all three. The module could be unloaded, after that `modprobe` and the request through a socket failed |

Consequences for the plan:

1. The plan always shows the whole transaction with all dependencies, not only the selected packages.
2. Directly before the execution the app works it out once more. If it differs from the approved plan, nothing starts and the server needs a new approval.
3. Updates always run detached. A dropped connection must never leave a half-applied package.
4. The app does not promise a rollback. The plan states in advance what can be undone and asks about a backup or snapshot.
5. While the update runs, `dpkg` briefly reports open dependencies. The follow-up check therefore only runs after the end of the unit.

A module that is in use has been checked since package 6. `dnf` 5, AlmaLinux 8, Debian with updates and a full disk have been checked since package 1.

## Process

| Phase | Content | Changes the server |
|---|---|---|
| Plan | packages, versions, dependencies, fixed CVEs, restart, order | package data only |
| Preflight check | see package 3 | no |
| Approval | confirm the summary, for production workspaces type the name | no |
| Execution | one server after the other, work out again, compare, apply | yes |
| Follow-up check | compare versions, services, rating and CVEs with the state before | no |

An approval applies to exactly one plan with exactly these versions and expires after 24 hours. It cannot be reused for later or for other servers.

## Decisions

- **Scope:** Security updates are the default, all updates or single packages can be chosen. Packages that an update would remove are highlighted in the plan and must be ticked separately.
- **Restart:** It is a separate tick in the plan and never the default. Without a restart a kernel CVE stays open as "fixed after a reboot".
- **Order:** One server after the other in the order that the user sets in the plan. The next one only starts after a passed follow-up check.
- **Configuration files:** Own changes are kept. If a package puts a new version next to them, the follow-up check names the file.
- **Rights:** Changes need root or sudo. Without the right no plan can be approved. The app does not create sudo rules for this.
- **Automatic updates of the server:** If `unattended-upgrades` or `dnf-automatic` are active, the plan says so. The app will not switch them off.

## Work packages

### 1. Execution on the server

A small program like the probe (Python 3.6, without installation) starts the job as a systemd unit, reports progress and result and recognises a running or finished job after an interruption. At most one runs per server. It refuses servers without systemd.

Done when an update on every test VM survives the disconnection and the closing of the app and the app then shows the right result.

Implemented with these decisions:

- The server knows only two actions: apply packages with `apt` or with `dnf` in exactly named versions. It does not accept arbitrary commands.
- A job is first saved locally, then sent. If it arrives twice, it only runs once.
- On shutdown the server waits up to 15 minutes for a running job.
- After a crash of the server the job shows as "interrupted", never as done. The app then repairs nothing on its own.
- The exit code alone is not enough. A job is only done when all packages are installed in the requested version.
- If the server cannot answer or only refuses the follow-up query, for example because of a changed sudo password, the job stays open.
- Job and output are kept under `/var/lib/hlidskjalf` until the app has fetched the result. After that only an empty lock file stays there.
- Whether `apt` knows a package as a dependency is kept.
- On Ubuntu the `needrestart` present there restarts services according to its own setting.

Checked on 2026-12-21 with real updates on VMs with Ubuntu 24.04, Debian 13, AlmaLinux 8 and 9 and Fedora 44:

| Fault | Result on all five |
|---|---|
| App killed and SSH connection cut | Update runs to the end, the restarted app finds the result |
| Restart of the server during the update | Server waits, update is complete |
| Hard reset during the update | Job counts as interrupted. On Ubuntu this left a damaged package state, which the preflight check from package 3 must detect |

Only checked on Debian: with a full disk nothing starts. If it fills up during the update, the job counts as failed. If the package management is briefly busy, it waits. Only checked on AlmaLinux 8: login with a stored sudo password and refusal without a password.

### 2. Plan

Working out the whole transaction for `apt`, `dnf` 4 and `dnf` 5. For each package the plan shows old and new version, source and the CVEs it fixes. The plan also names which CVEs stay open and why.

Done when on every test VM the applied versions match the plan exactly and a change of the package sources between approval and execution prevents the start.

Implemented with these decisions:

- The server works out the transaction with exactly the versions that are applied later, and repeats this immediately before applying. If anything differs, the plan counts as outdated and nothing is changed.
- Answers from `dnf` that the program does not fully understand lead to no plan. It leaves nothing out silently.
- On Ubuntu and Debian every package for which the security source has a newer version counts as a security update, even if the newest comes from another source.
- The plan names deferred updates with a reason: held, not yet released for this server, or only possible by removing other packages.
- On Ubuntu and Debian an update only removes something if that was allowed when the plan was made. `dnf` removes old kernels and replaced packages on its own, this is in the plan as well.
- Fixed CVEs come from two matches: with the current package list and with the one that would apply after the update. Each CVE ends up in exactly one group: fixed, fixed after a restart, or open with a reason.
- If the data for this match is missing, the effect is "unknown" and not "0".
- If the package data cannot be fully refreshed, a plan is made anyway, and it names this as a gap.
- Every plan is saved, also a failed one. This records every refresh of the package data.

Checked on 2026-12-21 on VMs with Ubuntu 24.04, Debian 13, AlmaLinux 8 and 9 and Fedora 44:

- On all five the package list before and after the update differed by exactly what was in the plan.
- A plan with a differing version changed nothing on any system.
- A new version in the package source after the plan was made prevented the start on Ubuntu, Debian, AlmaLinux 9 and Fedora.
- The predicted open CVEs matched exactly after the update on all five. This revealed a bug from step 1, which is fixed: with two installed kernels the app on Debian also counted CVEs of the one not running.

### 3. Preflight check and locks

`policies.yaml` in the workspace with locks per server or group, held packages, maintenance windows and accepted risks, each with a reason and optionally with an expiry date. Holding on the server itself (`apt-mark hold`, `versionlock`) counts as well.

Checked are reachability, rights, disk space on `/`, `/boot` and `/var`, running package management, damaged package state, failed services, backup age, locks and maintenance windows. Each item ends with passed, warning, blocked or not checkable. Blocked items cannot be approved, warnings and items that are not checkable are shown in the approval.

Done when every item has tests for all four results and a locked server cannot be executed in any plan.

Implemented with these decisions:

- `policies.yaml` is optional and written by hand. An error in it, also an unknown field, blocks every update. A lock without effect would be worse.
- Unknown server or group names and expired locks appear as a warning.
- Without a maintenance window changes are allowed at any time. With a window they may only start inside it. The time of the computer the app runs on applies. A window over midnight belongs to the day on which it starts.
- The plan leaves held packages out and names them. If a package is only held after the plan was made, the preflight check blocks it.
- Accepted risks change nothing in the preflight check. The plan shows the reason at the CVE.
- Not every item knows all four results. A server without an answer is always blocked. A missing or old backup is only ever a warning or not checkable, otherwise such servers could never be updated.
- A job only starts with a preflight check that belongs to exactly this plan, is complete, is at most 15 minutes old and blocks nothing.
- The space needed is added up per volume. For `dnf` 4 it is estimated, because it only states the size of the downloads. A new kernel counts as 200 MB on `/boot`.

Example:

```yaml
version: 1
locks:
  - {hosts: [db1], reason: acceptance at the customer, until: 2027-01-31}
held_packages:
  - {hosts: [databases], packages: ["postgresql*"], reason: upgrade by hand only}
maintenance_windows:
  - {hosts: [all], days: [sat, sun], start: "22:00", end: "04:00", reason: business hours}
accepted_risks:
  - {hosts: [web], cves: [CVE-2026-0001], reason: service is not reachable}
```

Checked on 2026-12-21 on VMs with Ubuntu 24.04, Debian 13, AlmaLinux 8 and 9 and Fedora 44:

- A locked server could not be updated on any of the five systems.
- Updates with held packages changed exactly the planned packages and no held one on all five systems.
- Another running installation and the damaged package state after its hard abort were detected on Ubuntu and Fedora.
- Full updates on Debian, AlmaLinux 8 and Fedora ran through with uninterrupted querying and were reported correctly.

Two bugs came up in the trials on the VMs:

- A query of the download size with `apt-get --assume-no` already installed the updates when the plan was made. `apt` does not ask when all packages are named one by one. The call is removed. When planning and checking, the program now only allows fixed, named, harmless ones among the package commands that change things. On all five systems the package list stayed unchanged, even with `apt` and `dnf` set never to ask.
- A running job counted as interrupted while the update replaced systemd itself, because `systemctl` then briefly does not start. The bug comes from package 1. The program now asks the kernel through the cgroup.

### 4. Approval, run and protocol

Approval with the fixed rules, execution in order, stop at the first error, cancelling between two servers. A server that has started is always finished. The protocol in the database records plan, preflight check, approval with time and user, output and follow-up check. It is not changed afterwards and is subject to the retention period.

Done when a package that fails on purpose stops the run, the other servers stay untouched and a test proves that no change starts without a valid approval and no secret is in the protocol.

Implemented with these decisions:

- An approval names plans, their order and the preflight check that the user saw. The app reads plan and approval from the database before the start. There neither can be changed afterwards.
- Each approval applies to one run. What is left after an error or cancellation needs a new one.
- Packages that the update removes are confirmed for each server separately.
- Whether the workspace is production is read again from `workspace.yaml` at the approval and at the start. If it became production in between, the old approval no longer counts.
- Directly before each server the preflight check runs again. If it shows a warning or an item that is not checkable which was not in the approval, the run stops. Only changed numbers, for example for free space, do not count as new.
- At most one run takes place per workspace, even if the app is open twice.
- If the app is closed, the server that has started runs to the end. The app fetches its result at the next start. The other servers do not start on their own.
- If the end of an earlier update on a server is unknown, no new run starts there.
- Approval, preflight checks, jobs, output and end expire together after the retention period, and the plan that belongs to them with them.
- From output and error messages the app removes the passwords in use as well as credentials in common notation, for example in URLs, after `password=` or private keys. A password that a package script prints without marking and that the app does not know is not detected. Known passwords with fewer than four characters also stay.

The protocol is protected against changes by the app. Whoever has access to the database file can still edit it. It is therefore not fit as proof towards third parties.

Checked on 2026-12-21 on VMs in a production workspace:

- Ubuntu, Debian, AlmaLinux 9 one after the other, on Debian with a package broken on purpose: Ubuntu was updated, the run stopped on Debian, AlmaLinux stayed unchanged. Credentials from the package script were not in the protocol.
- App closed during the update on Fedora: the update ran to the end, its result came into the protocol later. AlmaLinux 8 stayed unchanged.
- All updates on Ubuntu and AlmaLinux 9 one after the other: both servers were updated as planned.

### 5. Follow-up check and restart

A full query before and after the change, comparing package versions, services, open ports, containers and rating. Anything newly faulty counts as an error and stops the run. On a restart the app waits for a new boot ID and checks the running kernel.

Done when a service that failed after the update is detected and a server that does not come back stops the run.

Implemented with these decisions:

- The state before comes from the preflight check directly before the update and is in the protocol. The state after is queried at the earliest 20 seconds after the end. If something is wrong, the app keeps asking for up to two minutes, after a restart for up to five.
- Only what is new counts. A service that had already failed before holds nothing up.
- The run stops when a service has failed, no longer runs or has restarted on its own at least twice, a TCP port is closed, a container no longer runs, packages do not match the plan, or memory and file systems are newly red.
- Shown only as a hint: timers no longer active, new open ports, closed UDP ports, services that only run on demand, other worsening of the rating, and CVEs that are open despite the update. Ports from 32768 are not compared, they are assigned at random.
- If reachability, packages, restart or services cannot be checked, the run stops as well. For the other items the protocol says "not checkable".
- New or replaced configuration files put under `/etc` are named. The app does not search other folders.
- The restart is allowed per server with the approval. Directly before it the app checks locks and maintenance windows once more, because the update can take longer than the window. If it is closed, the restart does not happen and the run stops.
- The app waits 15 minutes for the restart. If the old kernel is still running after that, it counts as an error.
- After a failed update a follow-up check runs, but no restart.
- If the app is closed in between, it does the follow-up check at the next start. An approved restart that has not yet begun is not done later.

Not yet possible is a restart without an update, for example when a new kernel has been installed for some time.

Checked on 2026-12-21 on VMs:

- Full updates with restart on Ubuntu, Debian, AlmaLinux 8 and 9 and Fedora: all kept running with the new kernel and passed the follow-up check. The fixed CVEs matched the plan. On Fedora they could not be compared, because `dnf` there had named no security updates before the first refresh.
- A package on Ubuntu whose service fails three seconds after the start: service and closed port were detected, AlmaLinux 9 stayed untouched. The own configuration file was kept, the new version next to it was named.
- AlmaLinux 9 switched off during the restart: the run stopped, AlmaLinux 8 stayed untouched. For this the waiting time was shortened to one minute.
- App closed during the restart of Fedora: after the next start the follow-up check was done.

Containers are only checked with unit tests, not on a VM.

The first run on Debian gave a false alarm: a timer had switched itself off after its work was done, and a socket created by systemd was missing after the restart. Both are only a hint since then.

### 6. Workarounds

First one type: block a kernel module, with its own file under `/etc/modprobe.d` and unloading. Before that the app checks whether the module is built into the kernel or in use. In both cases it says that the block does not work or only works after a restart. Which CVE can be mitigated with which module is in a maintained list in the core with a source. Own entries are possible in the workspace.

The state "mitigated, waiting for fix" appears in the CVE list and the rating (yellow). Once an update is there, the plan includes the removal of the block. It is only removed when the corrected kernel is running. On every query the app checks whether the block still works.

Done when the kTLS case runs through on all three test VMs from the block to the removal.

Implemented with these decisions:

- The block is the file `/etc/modprobe.d/hlidskjalf-MODUL.conf` with `install MODUL /bin/false`. It goes the same way as an update: plan, preflight check, approval, execution, follow-up check.
- Only modules from the maintained list or from `module_workarounds` in `policies.yaml` (`cve`, `module`, `source`) are blocked. The list has one entry so far: `tls` for CVE-2026-145930, the source is the page of Ubuntu.
- The block is refused when the module is built into the kernel, when the server needs it for storage or network, when other loaded modules need it, or when the kernel belongs to the host of a container. `bonding` for example needs `tls` and would be missing after the next restart.
- If the module is in use, the block only works after a restart. Until then new programs can also use it. The preflight check says so, and the rating is red until then.
- A mitigated CVE no longer makes the rating red or yellow as a CVE, but yellow through its own rule "Workarounds". If a block that the app created is missing, this rule is red.
- The app also recognises blocks created by hand for modules of the maintained list. It can only remove its own.
- With an update the block is removed when the restart was approved, the follow-up check passed and a new match no longer reports the CVE. Otherwise it stays, and the run continues anyway.
- Without an update a block can be removed with its own plan, even if the CVE is still open. The preflight check then says so.

Limits: Fedora names no CVEs without an update. There the app does not suggest the block on its own and does not remove it with the update, but both are possible with its own plan. If the boot image (initramfs) already loads a module, the block does not work there. After an approved restart the follow-up check reports this.

Checked on 2026-12-21 on VMs:

- Debian 13, real case: `tls` was in use and was blocked with a restart. The kernel update to 6.12.122 then removed the block itself.
- Ubuntu 24.04, AlmaLinux 8 and 9: for CVE-2026-145930 there is no corrected kernel there yet. The real case ran up to the block. The whole way to the removal was replayed with another kernel CVE that is already fixed.
- Fedora 44: block, update and removal with its own plan.
- On all five systems, after the block both `modprobe` and the request through a socket with root failed.
- Ubuntu with `bonding` loaded: the preflight check refused the block. A block created by hand and one deleted by hand were detected on Ubuntu and Fedora.

### 7. User interface

Tabs for plans and protocol, selection from CVE list and overview, preflight check with reasons, approval dialog, running progress per server. Running jobs stay visible also after switching the workspace. German and English.

Done when the kTLS case can be carried out over two workspaces in the interface alone, one of them production.

Implemented with these decisions:

- Planning starts from the overview or from the CVE list. From the CVE list the affected servers are already ticked. If there is no update but a workaround, the workaround is preselected.
- The choice "only the packages of this vulnerability" is missing for kernel CVEs. A new kernel is a new package, the installed one is not updated by it.
- A plan is followed at once by the preflight check. If it is older than 10 minutes at the approval, it runs again first, then the dialog opens.
- The approval dialog shows per server the effect, the restart and every open item of the preflight check. Every package that would be removed has its own tick there. The default button is "Cancel".
- A bar above all pages shows running and finished runs of all workspaces until the user closes it.
- During a run nothing can be planned in the same workspace. It cannot be deleted then either.
- Plans stay in the list for 24 hours, also after a restart of the app. A discarded plan shows up again after the restart, because plans in the database cannot be changed. It is checked again before the approval.
- At the start of the app and when a workspace is opened, the app asks how earlier changes ended. If that stays open, the bar shows it.
- Approvals and runs start at exactly one place in the code, a test makes sure of that. Whether an approval is valid is still decided by the core and not by the dialog.

Checked on 2026-12-21 on VMs, only by clicks and input in the interface:

- Test environment with Debian 13, production workspace with Ubuntu 24.04 and AlmaLinux 9. On Debian and Ubuntu the module `tls` was blocked, both runs ran at the same time.
- On Debian the security updates with restart followed. After that the CVE had gone from the list and the block was removed. 975 CVEs stayed open, exactly as many as in the plan. On Ubuntu there is no fix yet, there the CVE is in the list as mitigated.
- App closed and restarted during the security updates on Ubuntu: the result came into the protocol, AlmaLinux stayed unchanged and its plan is still waiting.

The operation was checked without a screen, using pictures of the windows. Nobody has tried it on a real desktop yet.

## Order

1, 2, 3, 4, 5, then 6. The user interface (7) grows from package 2 on.

## Tests

- Unit tests with recorded output of `apt` and `dnf`
- Throwaway VMs with Ubuntu 24.04, Debian 13, AlmaLinux 9 and Fedora. For Debian with an older image, so that there are updates
- Faults: connection dropped, app closed, disk full, package management busy, package source changed, package script fails, server does not come back after the restart
- Real systems only when all faults are passed, own ones first

## Limits

- An update can only partly be undone, on Ubuntu mostly not at all. Only backup or snapshot are reliable.
- Whether an application works correctly in its domain after the update, the app does not see. It checks services, ports and containers.
- It does not update software outside the package management.

## Refreshing package data

A plan is only right with current package data. `apt-get update` and `dnf makecache` install nothing, but write to the server. "Create plan" triggers them for the chosen servers, without a separate approval, and records them in the protocol. This is the only exception to rule 1 of the concept. The app refreshes nothing every 15 minutes.
