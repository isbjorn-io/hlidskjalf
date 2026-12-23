# Implementation plan, step 1: Linux, read only

## Result

An RPM for Fedora. After installation the user creates a workspace, sees the state of their Linux servers and containers, gets a prioritised CVE list and opens an SSH terminal. The queries change nothing on the servers. In the terminal the user can of course do anything.

## Existing parts

| Part | Use |
|---|---|
| Heimdall: `heimdall_probe.py` and contract with 20 blocks | Data collection for health, Python 3.6 on the target system is enough |
| Heimdall: `transport/`, `snapshot/models.py`, `collectors/parse.py`, `collectors/lifecycle.py` | Connection to Ansible, data model, end of support |
| Yggdrasil: `assessment/rules.py`, `schemas.py` | Model for the rule catalogue |
| `cve-triage.py` | Deduplication, ranking, completeness check |

Not yet there are Linux rules, container inventory, backup age and package databases for matching.

## Technical pre-test (2026-12-21)

Checked with Trivy 0.69.3, each time `trivy rootfs` on a folder with a few copied files against the full scan of the container image. Only OS packages were compared.

| System | Copied files | Findings | Full scan | Difference |
|---|---|---|---|---|
| Ubuntu 24.04 | `/etc/lsb-release`, `/usr/lib/os-release`, `/var/lib/dpkg/status` | 51 | 51 | 0 |
| Debian 12.5 | `/etc/debian_version`, `/usr/lib/os-release`, `/var/lib/dpkg/status` | 366 | 366 | 0 |
| AlmaLinux 9.4 | `/etc/redhat-release`, `/usr/lib/os-release`, `/var/lib/rpm/rpmdb.sqlite` | 600 | 600 | 0 |
| Fedora 44 | as Alma, database under `/usr/lib/sysimage/rpm` | 0 | not checked | Trivy reports "Unsupported os" |

Consequences for the plan:

- The chosen approach works for Ubuntu, Debian and the RHEL family.
- Without `/etc/lsb-release` Trivy does not recognise Ubuntu, but ends with exit code 0 and zero findings. An empty result is therefore only valid when the operating system and packages were recognised.
- Fedora needs its own way through `dnf updateinfo`. It only shows CVEs for which an update already exists. The app must state this limit.
- An RPM database can be large, 271 MB on a desktop with 3,906 packages. It is compressed and only transferred after changes.

### Kernel on real VMs

Checked on the same day on VMs from the official cloud images: local matching with files copied by a user without special rights, against a Trivy run directly on the VM.

| System | Kernel | Findings local | Findings on the VM | Difference |
|---|---|---|---|---|
| Ubuntu 24.04.5 | 6.8.0-155 | 18,717 | 18,717 | 0 |
| Ubuntu 24.04.5, second kernel 6.8.0-31 | 6.8.0-155 | 31,160 | 31,160 | 0 |
| Debian 13.8 | 6.12.122 | 1,053 | 1,053 | 0 |
| AlmaLinux 9.9 | 5.14.0-741.27.1 | 1,335 | 1,335 | 0 |

AlmaLinux 8.10 with the older RPM format matches as a container as well (83 findings). CentOS 7 is read (1,842 findings), a comparison run is missing.

Equal results do not mean they are complete. This leads to fixed requirements for packages 3 and 4:

1. **Debian kernel:** Trivy finds not a single kernel vulnerability there, not even directly on the VM, because the kernel package carries the source name `linux-signed-amd64`. When it is replaced by `linux` in the local copy, 402 findings appear. With a version set to 6.12.100-1 for testing, CVE-2026-145930 with a fix in 6.12.122-1 is reported as well.
2. **AlmaLinux:** The data only contains vulnerabilities for which an update already exists. CVE-2026-145930 is therefore missing. The same packages checked against the data of Red Hat give "affected, no fix". This is not checked for Rocky.
   Decision: For AlmaLinux and Rocky a second match runs against the Red Hat data. What only appears there is listed separately as "affected according to Red Hat, no fix yet" and counts as a hint, because both build their own packages.
3. **Several kernels:** Trivy rates every installed kernel and every kernel subpackage on its own. Only the running kernel according to `uname -r` counts, once per CVE. In the Ubuntu test this turns 30,713 kernel lines into 2,610. If a newer kernel is installed but not booted, the app reports "Restart needed".
4. **RPM database:** `rpmdb.sqlite` and `rpmdb.sqlite-wal` are copied together. Trivy does not read the second file, it must be merged locally first. 60 copies during a running installation were all consistent. Without the second file up to 68 of 458 packages were missing.
   Since superseded: Instead of the database the app transfers the package list that `rpm` prints on the server, packed about 8 instead of 7,000 to 11,000 KB. Passed to Trivy as a bill of materials (CycloneDX), it gives the same findings as the database: AlmaLinux 9 (1,335), AlmaLinux 8 (83) and CentOS 7 (1,842), each without difference. On RPM systems with modules this is not yet checked.
5. **Trivy in the package:** The statically built Trivy of the vendor is shipped. The database takes 2 GB unpacked.

The transfer stayed small at 88 KB (Debian), 172 KB (Ubuntu) and 7 to 11 MB (AlmaLinux).

## Repository layout

```text
packages/core/     hlidskjalf_core, Apache 2.0, without Qt and without importing Ansible
packages/app/      hlidskjalf, GPLv3, PySide6
ansible/           playbooks and probe
packaging/         RPM, later DEB
tests/
```

Python 3.12 or later, as set by Heimdall.

## Work packages

### 1. Skeleton

Repository structure, licence texts, lint, tests and GitLab CI. `hlid` opens an empty window.

Done when CI is green and a test makes sure that the core imports neither Qt nor Ansible.

### 2. Workspaces and credentials

Create, open and delete. Servers by hand, from `~/.ssh/config` or from an existing inventory. Keyring access behind an interface, SQLite with migrations and retention period.

Done when `ansible-inventory` reads the generated inventory unchanged, comments are kept on saving and no secret ends up in the folder.

### 3. Data collection

Take Heimdall's probe and transport into the core and add containers, backup age and package database. Queries run in the background, with limited parallelism and can be cancelled.

Done when Ubuntu, Debian and Alma deliver complete data on test VMs and unreachable servers appear with a reason.

Implemented with these decisions:

- Without a sudo password the query runs from the memory of the server. With a sudo password it runs as root and lies briefly as a file under `/tmp`, because otherwise sudo logs the whole script on every query.
- A `become` setting in the inventory does not apply to queries as long as no sudo password is stored.
- Credentials apply to one server, one group or all. `workspace.yaml` only holds the name, such as `sudo:group:web`.
- After a refused login or a wrong sudo password the app only queries the server at the press of a button, so that no account and no address gets locked.
- Backup locations are in the inventory in the variable `hlid_backup_paths`. The app finds known backup timers itself.
- Environment variables, commands and output of containers are not queried, because they often contain passwords. Containers of single users (rootless Podman) are missing.
- Logs and world-writable files are not queried every 15 minutes, because that is expensive.
- Single values are kept for seven days, after that the last value of each day until the retention period.

Proof on the three VMs, file lists before and after queries as a plain user, with passwordless sudo and with a sudo password: package state the same, no configuration changed. What remains are the traces of a normal SSH login and of sudo (logs, timestamps), the last access to lock files of `ufw` and `dnf` and to the companion files of the RPM database. The time query briefly starts the service `systemd-timedated`.

### 4. CVE matching

Trivy with its own database cache, Fedora through `dnf updateinfo`, images by digest, plus KEV and EPSS. Ranking and completeness check from `cve-triage.py`. New CVEs are checked against the stored inventory without contacting the servers.

Done when the matching on every test VM gives at least the findings of a scan directly on it, the requirements from the pre-test are stored as tests (above all the Debian kernel) and every gap is listed with a reason.

Implemented with these decisions:

- "Check CVEs" loads the Trivy database, KEV, EPSS and the contents of the images in use. After every query the app matches on its own once the database is there. Then it keeps the database and lists current daily, but loads no images.
- Images are examined by the user's own computer, not by the server. The app keeps a bill of materials per digest and later only checks that. For private images the login from `~/.docker/config.json` applies.
- Trivy runs without telemetry and version check and without the user's personal Trivy settings. No server data goes to outside services. Registries learn which images are fetched.
- If a server cannot be reached, its last known state counts.
- Ranking: known exploitation (KEV), severity, available update, EPSS, CVSS. Hints from the data of Red Hat come last and do not count.
- An entry stands for one CVE per source package. For the kernel only the running one counts, a fix that is already installed appears as "fixed after a reboot".
- Reported as gaps are among others missing package lists, unsupported systems (also CentOS Stream), expired versions, self-built kernels and images, images that cannot be fetched, invisible containers and outdated data.
- Only the latest version of results is stored.

Comparison of 2026-12-21 with a Trivy run directly on the VMs, counted as pairs of CVE and package:

| System | On the VM | In the app | Only on the VM | Only in the app |
|---|---|---|---|---|
| Ubuntu 24.04 | 18,717 | 3,057 | 15,660 | 0 |
| Debian 13 | 1,053 | 1,455 | 0 | 402 |
| AlmaLinux 9 | 1,335 | 313 | 1,022 | 0 |

"Only on the VM" are exclusively kernel subpackages such as headers and tools. Each of these CVEs appears once in the app under the running kernel, so none is missing. The 402 on Debian are the kernel vulnerabilities that Trivy otherwise does not find there. CVE-2026-145930 appears on Ubuntu as affected and on AlmaLinux as a hint according to the data of Red Hat.

Not yet checked: RPM systems with modules, Oracle Linux, a real Rocky Linux and private images with login.

### 5. Rating

Rules for all values from the concept, each with reason and threshold. Thresholds can be set per workspace.

Done when every rule has tests for green, yellow, red and unknown.

Twelve rules are implemented. The defaults can be changed per workspace in `workspace.yaml`:

| Rule | Key | Yellow | Red |
|---|---|---|---|
| Disk space and inodes in percent | `disk_percent` | from 80 | from 90 |
| Memory in percent | `memory_percent` | from 90 | from 95 |
| Load per processor, average over 15 minutes | `load_per_cpu` | from 1 | from 2 |
| failed or constantly restarting services | `failed_services` | from 1 | from 3 |
| pending restart, days since the last boot | `reboot_days` | immediately | from 90 |
| end of support in days | `support_days` | under 180 | expired |
| age of the backup in hours | `backup_hours` | from 26 | from 72 |
| remaining validity of certificates in days | `certificate_days` | under 21 | under 7 |
| restarts of a container started in the last hour | `container_restarts` | from 3 | from 10 |
| pending security updates, days since the last update | `update_days` | immediately | from 30 |
| exploited CVEs (KEV) | `exploited_cves` | – | from 1 |
| critical CVEs with available fix | `critical_cves_fixable` | – | from 1 |
| critical CVEs without update | `critical_cves_unfixed` | from 1 | – |
| high CVEs with available fix | `high_cves_fixable` | from 1 | – |

```yaml
thresholds:
  disk_percent: {red: 95}      # yellow stays at 80
  backup_hours: {yellow: 170, red: 200}
  update_days: {red: null}     # never red
```

Without a threshold these apply:

- Red: server does not answer, backup is missing, empty or failed, container restarts constantly or reports "unhealthy".
- Yellow: container is stopped although it should run, or ended with an error. A file system is mounted read only. The query failed on the server.
- Unknown: login refused, host key unknown, name cannot be resolved. This says nothing about the state of the server.

Further decisions:

- The overall result is the worst single result in the order red, yellow, unknown, green. So what could not be checked prevents green.
- Good news goes stale: after 24 hours (`data_hours`), for package data after 48 hours (`package_data_hours`) and for vulnerability data after three days (`cve_data_days`) green turns into unknown. Yellow and red stay.
- On Debian the hint about a needed restart is missing depending on the installed packages. The app therefore also compares the running kernel with the newest installed one.
- The app looks for certificates under `/etc/ssl`, `/etc/pki` and at Let's Encrypt. Shipped certificate authorities and replaced Let's Encrypt certificates do not count. Certificates in other places, such as under `/etc/nginx`, it does not find. It does not report the folder `/etc/pki/rsyslog` as locked, because it is normally empty.
- Urgent CVEs that only appear in the data of Red Hat give unknown.

Still open: rule for active workarounds (comes with step 2).

### 6. User interface

Overview with ratings, server details, CVE list with filter, area "Not checked", terminal and settings. The active workspace is always visible, production ones are marked in colour. German and English.

Done when the interface stays usable during a query of 20 servers and runs under KDE and GNOME with Wayland.

Decisions:

- The header with name and marking is above all tabs, also above a terminal. For production workspaces it has a red frame.
- "Reachable from the internet" is set as `hlid_exposed` in the inventory. Such servers come first in the CVE list at equal severity. The rating does not change because of it.
- Hints from Red Hat for AlmaLinux and Rocky Linux are hidden in the CVE list at first.
- The terminal starts the normal `ssh` with the connection data from the inventory. It does not pass on stored passwords, `ssh` asks for them. It does not evaluate templates in the connection data and reports that.
- A terminal with a running connection only closes after a confirmation.
- Settings are in `workspace.yaml`. Of the thresholds only those that differ are written.
- A separate process cuts down the output of Trivy, because Python stalls the interface while reading large JSON files.

Checked with 20 entries pointing to three virtual machines: during the query the interface stood still for at most 25 ms, during the CVE matching for at most 0.3 s, and once for up to 0.7 s when opening the first terminal. KDE and GNOME ran as their own Wayland session without a screen.

### 7. RPM

Package with its own Python environment, Qt, Ansible and Trivy in fixed versions. Licence notices of the shipped programs are included.

Done when it can be installed and started on a fresh Fedora without further steps.

Decisions:

- The environment is under `/usr/lib/hlidskjalf` and uses Fedora's Python 3.14. Security updates for Python and OpenSSL therefore come from Fedora. In return a package only fits Fedora releases with this Python version, currently 43 and 44.
- All shipped packages are pinned with a checksum.
- Of Qt only the loaded parts stay in the package. It is 177 MB in size and takes about 550 MB installed.
- Python runs isolated (`-I`), so that packages in the home directory do not interfere.

Still open: signing (comes with the publication in step 4) and the licence texts of the Go libraries in Trivy. The Trivy project only includes its own licence with its program.

## Order

1 and 2 first, then 3. Packages 4 and 5 both build on 3 and do not depend on each other. 6 grows from package 2 on, 7 concludes.

The kernel matching was checked on VMs before package 3 and works, see pre-test. The approach for the CVE matching therefore stays.

## Tests

- Unit tests with recorded probe documents, without network and without servers
- Integration tests on throwaway VMs with Ubuntu 24.04, Debian 13 and AlmaLinux 9
- Proof that only reading takes place: compare file lists and package state before and after the query
- then own systems, customer systems only at the end

## Limits of step 1

- Software outside the package management is not recognised, nor are programs with built-in libraries.
- Very old systems without a usable Python 3 only deliver basic data.
- Without root or suitable sudo rights single values are missing, such as the sshd configuration. The app names the missing right.
- Private images can only be checked with stored registry credentials.
