# Security

Hlidskjalf logs in to servers and clusters and can change them. A flaw in it can therefore do
harm on other systems than the one it runs on.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: on the repository page, open
**Security**, then **Report a vulnerability**. Do not open a public issue for them.

Useful in a report are the version (`hlid --version`), the system, how the package was installed,
and the steps that show the problem. Leave out real hostnames, addresses, credentials and data
of customers. Made-up examples are enough.

You get an answer within a week. Once a fix is released, the advisory is published, with your
name if you want it.

## Supported versions

Only the newest release gets fixes. There is no long-term support.

## What the app promises

These are the rules the code is built on, so a way around one of them is a vulnerability:

- Nothing changes on a server or in a cluster without a plan that the user approved.
- Passwords and tokens are kept in the keyring of the desktop, never in files, logs, reports or
  requests to an LLM.
- Nothing is installed on the servers.
- The app sends no telemetry. It only connects to the servers and clusters of a workspace, the
  sources of vulnerability data (the database of Trivy, the CISA list of exploited
  vulnerabilities, EPSS), container registries to examine images, GitLab if a token is entered,
  and the LLM if one is switched on.

Not covered: what Ansible playbooks, inventories or `ansible.cfg` files in a workspace do. They
run as written, like in any Ansible repository, so a workspace from an unknown source should be
looked at before it is opened.
