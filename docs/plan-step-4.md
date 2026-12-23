# Implementation plan, step 4: report, LLM, DEB, publishing

Status: 2026-12-23

## Result

One maintenance report per workspace and period as HTML, PDF and JSON. An LLM of the user's choice helps with texts. DEB packages for Ubuntu 24.04 and Debian 13. A repository that is public. There are no new interventions in servers or clusters.

## Existing parts

- The protocol of every approval in the database of the workspace: updates, blocks of kernel modules, merge requests and direct changes in clusters, with preflight, result, restart, follow-up and drained nodes.
- The latest vulnerability report of every server and cluster, and the list of what could not be checked, as shown in the app.
- The RPM in `packaging/rpm`, which brings Python, Qt, Ansible and Trivy along.
- QtWebEngine, which is already part of the package and can print PDF.

## Decisions

- Every number and every rating in the report is worked out by code. The LLM only drafts texts, marked as drafts, and the user takes them over or changes them.
- PDF through QtWebEngine (`printToPdf`). No further program.
- Report design in `workspace.yaml`: company name, logo file, one accent colour. Language German or English per report.
- The LLM is switched on per workspace and off by default: an OpenAI-compatible address and a model in `workspace.yaml`, a token in the keyring. Any such service can be used, local, self-hosted or in the cloud, on the responsibility of whoever sets up the workspace. Requests go to that address only and never contain credentials. Values that look like secrets are filtered out before.
- Without an LLM everything stays usable. If it does not answer or answers too late, the app says so, and the report is made anyway.
- For tests and acceptance the LLM is Ollama, started as a separate `ollama serve` on a free port with its models under `~/.cache/hlidskjalf-dev`: `qwen3:4b` during development, `qwen3:4b-instruct` for the acceptance, see package 7.
- Documentation is English. The user interface stays German and English.

## Work packages

### 1. Report data

Choose a period, and work out from it a summary, what was done (servers, nodes, merge requests, direct changes), what is open, what was not checked, and a technical appendix. Raw data as JSON with a schema version.

Done when the numbers for a test period match the protocol and the vulnerability list.

Implementation:

- `report/models.py` holds the report as it is saved. `schema_version` starts at 1 and only goes up when a field changes its meaning or goes away.
- `report/build.py` works it out from the database. A change belongs to the period when it was approved in it. The period runs from the start of the first day to the start of the day after the last one, in a given time zone. `previous_month` gives the calendar month before a day.
- Done: one entry per server or application under an approval, with who approved it and when, start, end, state, reason, restart and node. Servers that were not reached because the change stopped before carry that as their reason.
- Fixed vulnerabilities: for an update those of the plan, after a restart including those that need it. They count as confirmed when the follow-up found them gone. For a merge request those that the follow-up found gone. For a direct change those of the plan, not confirmed. In the summary each vulnerability counts once, however often it was fixed.
- Open: the latest vulnerability reports of all servers and clusters, one entry per vulnerability with all its packages and places, the most urgent first. Hints from another distribution are left out, as in the list of the app. The open list is as at the time the report is made, because older results are not kept.
- Needs attention: everything red or yellow in the ratings of servers and clusters apart from vulnerabilities, and nodes that this app left cordoned.
- Not checked: the same list as in the app, each reason once per place.
- Appendix: per server address, system, kernel, rating, time of the last query and of the last vulnerability check. Per cluster version, number of nodes and the same times. The age of the vulnerability data.
- The JSON file is readable by its owner only. The output of jobs stays with the job and is not part of the report.

Checked:

- Tests with a protocol written as the rollout writes it: updates done, failed and before the period, a merge request, a block, a drained node left cordoned, and servers after a stop.
- Copies of seven databases from the acceptance runs of steps 2 and 3, compared with plain SQL over the same data: results per server, open vulnerabilities by severity and fixed vulnerabilities all matched. Among them a kernel update over nodes with 10064 fixed vulnerabilities, a failed update that stopped the rest, and an app closed during an update.

### 2. HTML and PDF

Template with the design from `workspace.yaml`, preview in the app, saving as HTML, PDF and JSON.

Done when the same report is readable as PDF in German and English and contains no credentials.

Implementation:

- `workspace.yaml` takes the design under `report`: `company`, `logo` (a PNG, JPEG or SVG file inside the workspace folder, at most 1 MB) and `color` as `#rrggbb`. The logo is embedded into the page.
- The button "Report…" opens a dialog with period (the previous month by default), language and a field for notes, which appear in the summary. The report is worked out in the background and shown as a preview.
- The page is one self-contained HTML file: no scripts, nothing it loads, a content security policy that allows only inline styles and embedded images. Everything that comes from servers, files or the user is escaped. The preview runs in its own web profile without JavaScript and keeps nothing on disk.
- Sections: summary as tiles with the numbers from package 1, done, open vulnerabilities, needs attention, not checked, technical appendix. The open list shows the 100 most urgent and says how many there are. All of them are in the JSON file.
- The language of the report is chosen in the dialog, independent of the language of the app. Dates have four-digit years.
- Saving asks for the PDF and writes the HTML and the raw data next to it under the same name. The PDF is printed from the page by QtWebEngine on A4.

Checked:

- Tests for escaping, both languages, design and notes, the cut list, an empty report, a logo outside the workspace, a wrong period, and saving all three files. A password in the keyring and in the output of a job appears in none of them.
- Reports from copies of two databases from the acceptance of step 2 in both languages as PDF: three and ten pages, checked by eye.

### 3. LLM connection

Settings, connection test, time limit, filter for secrets, a protocol entry for every request without the content of the answer. Tested against a fake server and with Ollama and `qwen3:4b`.

Done when a request that cannot be answered leaves the app fully usable and no request contains a password.

Implementation:

- `workspace.yaml` takes the LLM under `llm`: `enabled`, `url` (with the version, as in `http://localhost:11434/v1`), `model` and `timeout_seconds` (5 to 600, 120 by default). Only values that differ from the default are written. A token, if the LLM wants one, is the keyring entry `llm`, entered under Credentials.
- Addresses: `http` or `https` without login, query or fragment. Plain HTTP only to this computer or a private network, so a request with names of servers never crosses the internet unencrypted. Cloud services such as OpenAI, Anthropic, Mistral or Google can be used through their OpenAI-compatible endpoints. The connection test says when requests leave this computer and the private network. A proxy from the environment is not used.
- `llm/client.py` speaks the OpenAI chat API without further libraries: list the models, ask with a time limit. It sets no temperature, because some services refuse every value but their default. Text that a model writes between `<think>` tags is dropped.
- `llm/ask.py` takes every password and token of the workspace out of each message, also those inside registry and GitLab logins, and then applies the patterns that already clean the output of servers. Every request goes into the new table `llm_requests`: time, task, address, model, characters sent and received, duration, outcome and the reason of a failure. Never the texts. The table expires with the retention period.
- The settings have a section for the LLM with a connection test. The test runs in its own background queue: it lists the models, checks that the chosen one is there, and asks for one word. A service that lists no models is only asked. The test saves nothing.

Checked:

- Tests against a fake OpenAI server: allowed and refused addresses, a service without a list of models, the note on requests that leave the network, the token as bearer, model missing, no password, registry login, token or private key in the request, the protocol without texts, a failed request recorded, nothing sent while switched off, a slow and an absent LLM, a proxy in the environment ignored.
- Against Ollama 0.12 with `qwen3:4b` on this computer, which runs on the processor only: the connection test took about 9 seconds, a short question about 55 to 85 seconds. Asked about CVE-2026-145930 without further facts, the model claimed the CVE does not exist and took TLS for thread-local storage. The tasks in package 4 therefore give the model the facts from the app and ask it to stay within them.

### 4. LLM tasks

Explain a CVE (vulnerability list), classify a failed update (protocol), draft report texts (report).

Done when a draft changes nothing before the user takes it over, and a request provably contains no password.

Implementation:

- `llm/tasks.py` builds the three requests. Each one gives the model the facts the app has worked out and asks it to stay within them, to say when they do not suffice, and to answer in the language of the app or of the report, as plain text.
  - Explain a vulnerability: id, title, severity, CVSS, whether it is exploited, EPSS, package, installed and fixed versions, how many places are affected and whether one of them is exposed, a pending reboot, a blocked module, a hint from another distribution.
  - Classify a failed or interrupted update: its state and reason and the last 6000 characters of its output. The model picks one of ten categories, such as `lock`, `space` or `repository`. A word that is not offered counts as `unclear`.
  - Draft the summary of a report: period, kind of environment, the numbers of the summary, at most ten open vulnerabilities that are critical or exploited, and the areas of what needs attention.
- No names of servers, clusters, addresses or the workspace are sent. Explanations and summaries only carry counts. In the output of a failed update every such name is replaced by `<server>`, as a whole word.
- Qwen3 thinks before it answers unless told not to. On a processor that took minutes. For models whose name starts with `qwen3` the app adds `/no_think` to the system message.
- The app shows each answer in a draft dialog that names the model and says that an LLM can be wrong. Explanations and classifications can only be read and copied. A summary can be edited and taken over into the notes of the report, below what is already written. Before that it changes nothing.
- The buttons appear only when the LLM is switched on: in the vulnerability list, in the protocol for a failed or interrupted server, and in the report dialog once the report is made. Requests run in the background queue of the LLM and are recorded like the connection test.

Checked:

- Tests: the facts in each request and no names in it, names taken out of the output as whole words only, categories parsed also from Markdown, the summary from numbers only, `/no_think` only for Qwen3, the buttons only with an LLM, a failed request shown without a draft, a summary used only after taking it over, credentials filtered as in package 3.
- With Ollama and `qwen3:4b` on the processor: an explanation took about 5 minutes with thinking and about 50 seconds without, with nothing else running. `/no_think` in the user message instead of the system message still took almost 5 minutes. The classification of an apt lock found `lock`.
- With OpenAI and `gpt-6.2-sol`, on made-up data only: connection test about 1 second, explanation about 4 seconds, classification about 2 seconds. Both kept to the facts. An earlier wording of the summary made the model write that there was no production environment; the fact now reads "test or development, not production".

### 5. DEB packages

One build each for Ubuntu 24.04 (Python 3.12) and Debian 13 (Python 3.13) after the pattern of the RPM. Installation and start checked in containers. Signing described as for the RPM.

Done when both packages install, start and find Ansible and Trivy on a fresh system.

Implementation:

- `packaging/payload.sh` holds what RPM and DEB share: the wheels of the app, the environment with the pinned libraries, Trivy, licence texts, scripts pointed at the environment. `rpm/build.sh` and `deb/build.sh` source it and only pack. `prepare.py` moved up from `rpm/` and now writes the needed system libraries as plain names.
- `lock.sh` pins one set of versions with checksums for Python 3.12, 3.13 and 3.14 and for glibc 2.39 or later, the oldest C library among the systems. Four libraries with compiled code got a checksum per Python version, all versions stayed the same. `--keep` renews only the checksums.
- The environment names the interpreter of its exact version, `/usr/bin/python3.12` and so on. On Debian and Ubuntu `/usr/bin/python3` comes from another package than the one the DEB depends on.
- The DEB depends on `python3.X`, `openssh-client`, `hicolor-icon-theme` and the package of each system library, looked up with `dpkg -S` on the build system. The libraries to install there are in `deb/libraries.txt`. The version carries the system, as in `0.1.0-1~debian13`. Licences are in `/usr/share/doc/hlidskjalf` with a `copyright` file, as Debian expects.
- `packaging/check-installed.sh` checks an installed package: version, all modules including the web engine, the app still running after 15 seconds, the bundled Trivy and Ansible and the system ssh found the way the app looks for them, and an Ansible ping to localhost. The RPM job uses it as well.
- The CI builds and installs both DEBs like the RPM (since package 6 in `.github/workflows/packages.yml`). Signing is described in `packaging/README.md`: Debian and Ubuntu check the signed `Release` file of an APT repository, not single DEB files.

Checked:

- Built in `ubuntu:24.04` and `debian:13` containers, installed with `apt` in fresh containers of the same system, then `check-installed.sh`: the app ran, found the bundled Trivy 0.77.0 and Ansible 2.21.3 and the system ssh, and Ansible answered a ping to localhost. `apt purge` left nothing behind. Both DEBs are about 160 MB, 557 MB installed.
- The RPM, now built through `payload.sh`, on Fedora 43 and installed on Fedora 44 with the same checks.
- The new lock file against all three Pythons: every build installed with `--require-hashes`.

### 6. Preparing the publication

Search for private data over the whole Git history, licence headers and `THIRD-PARTY.txt`, documentation in English (README, concept, plans, `packaging/README.md`), `SECURITY.md`, notes for contributors without a contributor agreement, CI as GitHub Actions after the pattern of the current CI. The repository `isbjorn-io/hlidskjalf` is public, step 3 is there. It is pushed after each package.

Done when the CI on GitHub is green and the search finds nothing private.

Implementation:

- The search ran over all 32 commits: author and committer addresses, commit messages and every file of every commit, for names of customers and hosts, private addresses, paths of the home directory, private keys and tokens of OpenAI, GitLab, GitHub and AWS. It found the private keys in tests, which are placeholders, IP addresses from private and documentation ranges in made-up probe results under `example.internal`, and the name of the author in the commits, both `pyproject.toml` and the changelog of the RPM.
- Licence headers: every source file names its licence with `SPDX-License-Identifier`, now also the shell scripts, `role.yaml`, the spec, the desktop file and the icon. The files of xterm.js keep their own licence, which is in `xterm/LICENSE`.
- The concept and the plans of steps 1 to 3 are translated to English as `docs/concept.md` and `docs/plan-step-1.md` to `-3.md`; the German files are gone. Words quoted from the interface use the English texts of the app. The README is English as well.
- `SECURITY.md` asks for private reports through GitHub and lists the promises a report can be about. `CONTRIBUTING.md` says that a contribution is licensed like the part it changes, with no contributor agreement, and names the rules of the code.
- `.github/workflows/ci.yml` runs lint, the core alone, the keyring test and all tests under Python 3.12 and 3.14, each in a plain Python container as before. `.github/workflows/packages.yml` builds the RPM and both DEBs and installs each on a fresh system with `check-installed.sh`, for tags, by hand, and when something that goes into the packages changes on `main`. Actions are pinned to commits. `.gitlab-ci.yml` is removed, because the repository lives on GitHub.

### 7. Acceptance

The kTLS case through to the report in two workspaces, one of them production, with a report text from the local model. Packages installed and started on Fedora, Ubuntu and Debian.

Changes found by the acceptance:

- While a report for another period was worked out, the button for a summary stayed enabled and would have drafted for the period shown before. It is now disabled until the new report is there.
- The request for a summary told the model to say that nothing was monitored if there were no servers and no clusters. A small model applied that also to one server. The sentence is now only sent when it applies.
- A failed update can end in a script of the package manager, a hook or a maintainer script. There was no category for that, and the model chose "missing permission". The category "A script of the package manager failed" is new.
- `qwen3:4b` thinks before it answers, also with `/no_think`, and on the processor that varied between under one and over five minutes for the same request. The instruct model of the same size does not think. Models whose name contains "instruct" no longer get `/no_think`.

Checked on 2026-12-23 through the user interface only, with a script that operates the buttons, fields and dialogs of the app as in step 3. Outside the app ran the VMs, the workspaces with their inventory, and a failing hook of apt for one update. Both servers were VMs with Debian 13 and kernel 6.12.38. The LLM was `qwen3:4b-instruct` in Ollama on this computer, on the processor, switched on in the settings of each workspace.

- Test environment: connection test in 0.3 seconds. The explanation of CVE-2026-145930 came after 17 seconds and kept to the facts except that it called the EPSS value of 0.6% a high probability. Module `tls` blocked. Then the update of the kernel with a hook of apt that fails: the change ended as failed with exit code 100, and the follow-up named the kernel packages as not updated. The classification came after 13 seconds: "A script of the package manager failed", with a fitting explanation. Hook removed, update with restart: 6.12.122 running, block removed by the app, the CVE no longer in the list.
- An earlier attempt held the lock of dpkg during the update. The check right before the update found it, and the app left the server untouched ("not cleared by the checks"). Without the output of a failed update the app offers no classification, which is right.
- Production: the same without the failure, every approval only with the name of the workspace.
- Reports for the day, made in the report dialog: test environment with three changes (block, failed update, update with restart) and production with two. 9647 fixed vulnerabilities in each, all confirmed by the follow-up, CVE-2026-145930 among them and no longer open. 1837 open, two of them exploited, three things not checked. Saved as PDF (9 pages), HTML and JSON.
- The summaries of `qwen3:4b-instruct` came after about 20 seconds and changed nothing until taken over. Both had mistakes: in the test environment "2 changes, 2 done and 1 failed", in production the 9647 fixed vulnerabilities as "potentially exploitable". The same request to `gpt-6.2-sol` gave a correct summary in 4 seconds. A model of 4B parameters is enough to explain and classify, a summary of numbers needs checking or a larger model.
- The requests were recorded in each workspace with task, model, duration and outcome, without texts.
- Packages: the RPM on Fedora 44 and the DEBs on Ubuntu 24.04 and Debian 13, each installed on a fresh system by the CI on GitHub and checked with `check-installed.sh`: the app starts and finds its Trivy and Ansible.

Not checked: the packages on a real desktop instead of a container, the drafts in English, and an LLM on a graphics card.

## Order

1 and 2 first, then 3 and 4. 5 and 6 do not depend on the others. 7 at the end.

## Tests

- Unit tests with protocols written as the rollout writes them, and with copies of real databases from earlier acceptance runs.
- The LLM against a fake OpenAI server, then against Ollama with a small model.
- DEB installation in Ubuntu and Debian containers.

## Limits

- The report describes what the app did and found. Work done outside the app is not in it.
- Texts from an LLM can be wrong. They stay drafts until the user takes them over.
