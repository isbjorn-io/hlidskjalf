# Concept

As of: 2026-12-21

## Goal

Hlidskjalf brings existing tools (Ansible, Trivy, kubectl, Helm, later OpenTofu) together in one interface. Version 1 covers vulnerabilities and updates: take stock, match CVEs, recommend a measure, carry it out after approval, check the result and report.

The app is used as a single-user application, also at customer sites. Each user has their own data.

## Fixed rules

1. Every change goes through plan, preflight, approval, execution and follow-up. The only exception: "Create plan" refreshes the package data of the chosen servers (`apt-get update`, `dnf makecache`). This installs nothing, happens only on a click and is recorded in the protocol.
2. For production workspaces the name is typed in to approve.
3. Execution stops at the first error.
4. Code decides whether a system is affected. The LLM explains and words things, it carries out nothing.
5. What could not be checked is named with the same weight as the findings. Not reachable never counts as green.
6. Blocks per server are respected in every plan.
7. No telemetry. Credentials are never in plain text in files, protocols, reports or LLM requests.

## Technology

| Topic | Decision |
|---|---|
| Language | Python |
| Interface | PySide6. QtWebEngine shows reports, the terminal (xterm.js) and later Grafana |
| Interventions | Ansible, called as a separate program. Linux packages are installed on the server by a small program of our own, see below |
| Core | own library, later also used by Heimdall (Linux) and Yggdrasil (Kubernetes) |
| Continuous operation | Heimdall and Yggdrasil optionally run at the customer, the app reads their reports once they exist |
| Licence | core Apache 2.0, app GPLv3, no contributor agreement |
| Distribution | signed RPM and DEB packages with all tools, x86_64, for Fedora, Ubuntu 24.04 or later and Debian 13 |

The core imports no Ansible code, because Ansible is under the GPLv3.

### Installing packages without Ansible modules

Ansible makes the connection, uses the inventory and the sudo password and hands over the job. The installation is done by a program of our own that runs as a systemd unit and calls `apt-get` or `dnf`. The Ansible modules `apt` and `dnf` are not used for this:

- An update must not depend on the SSH connection. Ansible's `async` mode solves that, but on shutdown the server does not specifically wait for such processes. It does wait for the systemd unit.
- After a crash of the server, a job must be recognizable as interrupted.
- The modules of the bundled Ansible version do not run with Python 3.6, which AlmaLinux 8 ships.

The price is code of our own that runs as root. It therefore knows only a few built-in actions and no arbitrary commands.

## Workspace

A workspace is a folder that can be kept in Git. The user handles Git.

```text
example/
  workspace.yaml     name, production yes/no, interval, LLM address, report design
  inventory/         Ansible inventory
  clusters.yaml      kubeconfig path, context, id of the cluster
  policies.yaml      blocks, accepted risks, maintenance windows
  playbooks/         own playbooks
```

Metrics, inventory data and protocols are kept apart from it in one SQLite database per workspace under `~/.local/share`, for one year by default. They are deleted together with the workspace.

Ansible reads the inventory itself. An inventory can contain executable scripts and its own `ansible.cfg`, which run along. Workspaces from a foreign source should therefore be looked at before opening them, like any Ansible repository.

When an inventory is imported, the app leaves out values that look like credentials and lists them. The detection relies on names and typical patterns and does not find every hidden password.

## Credentials

- SSH runs through the system's OpenSSH with `~/.ssh/config`, agent, jump hosts and hardware keys. The app does not store private keys.
- When a server is added, the place of its private key can be given. It goes into the inventory as `ansible_ssh_private_key_file`, below the home folder as `~/…`. The app checks that the file exists, is not the public key and is readable only by its owner, but it never reads the key.
- The nodes of a cluster can be added as servers, with one user, port and key for all of them, to update their packages and kernel by SSH. The internal address of each node is suggested. Nodes that already are servers, matched by name or address, and nodes that are not Linux are not offered.
- kubeconfigs are remembered as path and context, not copied.
- Passwords and tokens are kept in the desktop keyring (Secret Service).
- Access is encapsulated so that external stores can be added later.
- The app points out when an SSH key appears in more than one workspace.

## Version 1: vulnerabilities and updates

### Health

Traffic light with reason and age of the data. The active workspace is queried every 15 minutes, the others at the push of a button.

- Linux: reachability, disk space, RAM, load, failed services, pending reboot, end of support, backup age, certificates
- Container hosts: stopped containers, containers that keep restarting and containers reported as "unhealthy"
- Kubernetes: nodes, faulty pods, full volumes, certificates, drift in ArgoCD
- Security: critical CVEs, active workarounds, pending updates

### CVE matching

The app fetches the inventory data over SSH and matches it locally with Trivy. Nothing is installed on the servers. Container images are checked by their digest. Priority goes by severity, available fix, KEV and EPSS. The user enters whether a system is reachable from outside.

Workarounds have a state of their own: "mitigated, waiting for a fix". Once the update is there, the app reminds the user and includes removing the block in the plan.

### Updates in clusters

| Layer | Path |
|---|---|
| Workload under ArgoCD or Flux | Merge request, then follow the sync. Existing merge requests from Renovate are used |
| Helm without GitOps | `helm upgrade` with diff |
| plain manifests | API with diff |
| Operating system of the nodes | Ansible, rolling with cordon and drain |
| Kubernetes itself | display only |

### LLM

Any LLM with an OpenAI-compatible interface, local, self-hosted or as a cloud service, by choice and on the responsibility of whoever sets up the workspace. Switched on per workspace, off by default. Passwords and tokens are removed before every request, unencrypted HTTP only goes to this computer or into a private network. Tasks: explain a CVE, classify failed updates, draft report texts. Without an LLM the app stays fully usable.

### Report

One maintenance report per workspace and period with summary, what was done, what is open, what was not checked and a technical appendix. Output as PDF and HTML, raw data as JSON, in German or English.

### Build steps

| Step | Result | Interventions |
|---|---|---|
| 1 | Workspaces, terminal, health and CVEs for Linux including containers, RPM | none |
| 2 | Plan, approval, updates, workarounds, protocol | Linux |
| 3 | Clusters: health, image CVEs, merge requests, node updates | Kubernetes |
| 4 | Report, LLM, DEB, publication | no new ones |

### Acceptance

The case CVE-2026-145930 (kTLS) runs through completely in two workspaces: find affected systems, block the module after approval, report the kernel update and install it in a rolling way, remove the block, write the report. If the real case is resolved by then, it is reproduced on test VMs.

## Later versions

**Version 2, observability:** `kube-prometheus-stack` per workspace, existing stacks are reused. Servers send through Grafana Alloy over HTTPS with their own credentials. Each server has an alert for missing values. Alerts are made from templates or own PromQL and take the same path as updates.

**Version 3, Windows:** Windows Server 2019, 2022 and 2025. Management over SSH and Ansible, screen through FreeRDP in a separate window. Missing updates come from Windows Update or WSUS, the matching CVEs from Microsoft's data.

**Version 4, provisioning:** k3s on Ubuntu at Hetzner and on Proxmox, with OpenTofu and Ansible. One node or three control plane nodes with workers. Costs are shown in the plan, the state is encrypted, the generated files stay usable without the app.

## Not included

Team server, web interface, free LLM chat, changes without approval, sending reports by mail, management of Active Directory, Exchange, SQL Server and Hyper-V.

Possible later: audit evidence, external password stores, RKE2, Flatpak.

## Assumptions and open points

- Interface in German and English, code and technical documentation in English.
- Development in a private GitLab repository, publication on GitHub after step 4.
- The core is first built in this repository. Heimdall and Yggdrasil stay unchanged until it is stable.
- Trademarks and domains for the name have not been checked yet.
