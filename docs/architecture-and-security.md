# Architecture and security model

🇬🇧 **English** · 🇹🇷 [Türkçe](mimari-ve-guvenlik.md) · ⏱️ Reading time: about 15 minutes

This document describes how netio.patchman is built, which parts trust which, how data moves between them and which
controls protect it. It is meant for operators deciding where to run it, for security reviewers and for contributors.
Back to the [README](../README.md) · [Wiki](https://github.com/alptekinsunnetci/netio.patchman/wiki)

> [!WARNING]
> netio.patchman runs package updates, service restarts and reboots on your servers. You use it entirely at your own
> risk; see the [Disclaimer](../README.md#disclaimer).

## Contents

- [1. Components](#1-components)
- [2. Data flows](#2-data-flows)
- [3. Trust boundaries](#3-trust-boundaries)
- [4. The agent](#4-the-agent)
- [5. The server and the web interface](#5-the-server-and-the-web-interface)
- [6. Data at rest](#6-data-at-rest)
- [7. Outbound connections](#7-outbound-connections)
- [8. Updates of netio.patchman itself](#8-updates-of-netiopatchman-itself)
- [9. Audit trail and evidence integrity](#9-audit-trail-and-evidence-integrity)
- [10. Threat model](#10-threat-model)
- [11. Hardening checklist](#11-hardening-checklist)
- [12. Reporting a vulnerability](#12-reporting-a-vulnerability)

## 1. Components

```mermaid
flowchart LR
    subgraph Managed servers
        A1[Agent<br/>Linux: root, systemd/OpenRC<br/>Windows: LocalSystem service]
    end
    subgraph Central server - Docker Compose
        S[netio-patchman-server<br/>web UI, agent API, REST API,<br/>scanner, scheduler, evidence collector]
        DB[(PostgreSQL 17<br/>no published port)]
        U[updater<br/>optional profile]
    end
    B[Browser] -- HTTPS, session cookie --> S
    C[Automation, Prometheus] -- HTTPS, API key --> S
    A1 -- HTTPS, agent secret<br/>poll: check-in, report, job result --> S
    S --> DB
    S -- HTTPS, read-only --> F[OSV.dev, CISA KEV, FIRST EPSS,<br/>Microsoft MSRC, endoflife.date,<br/>VERSION file on GitHub]
    S -- optional --> N[SMTP, Slack, Teams, Telegram,<br/>webhooks, Jira, ServiceNow, GLPI, Zabbix]
    U -. Docker socket, repository .-> S
```

| Component | Role | Runs as |
|---|---|---|
| `netio-patchman-server` | One Go binary (CGO off): web interface, agent API, REST API, Prometheus metrics, vulnerability scanner, scheduler, rollouts, notifications, evidence collector, backups | Container, unprivileged user, port 8080 |
| PostgreSQL 17 | All state (SQLite remains supported for small or test installations) | Container on the internal Compose network, no published port |
| `netio-patchman-agent` | Collects inventory and pending updates, runs jobs, reports resource usage | `root` (Linux), `LocalSystem` (Windows): package managers need it |
| `updater` (optional) | Updates the server from the Git repository when an administrator asks for it in the panel | Container with the Docker socket, only with the `updater` Compose profile |

## 2. Data flows

**The agent always starts the connection.** It never listens on a port. Every minute (configurable) it checks in; the
response carries the jobs queued for it, whether an inventory report is due and the monitoring schedule.

| Flow | Direction | Content |
|---|---|---|
| Registration | agent → server | Enrollment token and host facts; the server returns a host id and a new agent secret |
| Check-in | agent → server | Host facts; response: jobs, report schedule, monitoring schedule |
| Report | agent → server (gzip) | Installed packages, pending updates, reboot state, services, product versions |
| Job result | agent → server | Exit code, output (bounded), packages still pending, structured results (health, preview, rollback) |
| Monitoring | agent → server | Health check results, CPU, memory, swap and disk usage |
| Agent download | agent → server | Agent binary for self-update, checked against a SHA-256 the job carries and, on agents with signing keys, a release signature |
| Feeds | server → internet | Vulnerability and support data (read-only requests, see [section 7](#7-outbound-connections)) |
| Notifications | server → channels | Messages to e-mail and chat/ticket systems you configure |

Vulnerability matching happens on the server: the agent only reports package names and versions. Windows hosts report
pending KB updates; the server asks the Microsoft Security Update Guide which CVEs they fix.

## 3. Trust boundaries

| Boundary | What crosses it | How it is protected |
|---|---|---|
| Browser ↔ server | User actions | TLS (built in or reverse proxy), session cookie, CSRF token, Origin/Referer check, CSP, roles |
| Automation ↔ server | REST API calls | TLS, API keys (`npat_…`), read-only keys, per-IP failure limit |
| Agent ↔ server | Inventory, jobs, results | TLS (optional custom CA), per-host agent secret, per-IP failure limit, input validation on both sides |
| Server ↔ database | Everything | Internal network, generated password from a read-only volume |
| Server ↔ internet | Public security data | HTTPS to fixed, configurable addresses; responses parsed as data, never executed |
| Server ↔ Docker host | Self-update (optional) | Updater container only exists with the `updater` profile; it takes no input from the request |
| Server ↔ identity provider | OIDC sign-in (optional) | HTTPS discovery and token requests, authorization code flow with PKCE, signed ID token checked against the provider's JWKS (issuer, audience, expiry, nonce) |
| Server ↔ directory | LDAP sign-in (optional) | `ldaps://` or StartTLS (plain only to localhost), optional internal CA, escaped search filter, password checked with the user's own bind |
| Agent ↔ containers | Image inventory (Linux, optional) | Read-only access to the container root through `os.Root` (no symlink escapes), no exec into containers |

The **agent trusts the server** to tell it which jobs to run, so the server is the most valuable target: whoever
controls it can update packages, restart services and reboot every managed host (but cannot send commands, see
below). It can also hand agents without signing keys an agent binary of its own, which runs as root: use
[signed agent updates](#4-the-agent) to close that path. Protect the server like any other configuration management system.

## 4. The agent

**No listening port, no shell, no remote commands.**

- Jobs are a fixed set of types (`refresh`, `upgrade_security`, `upgrade_all`, `upgrade_packages`, `restart_services`,
  `reboot`, `agent_update`, `health_check`, `preview`, `rollback`). Each maps to fixed package manager commands
  (apt, dnf/yum, zypper, apk, Windows Update) started with `exec`, never through a shell.
- Package names are validated on the server and again on the agent (`protocol.ValidPackageName`); service names likewise
  (`ValidServiceName`). Exclusion patterns are parsed with the same rules.
- The panel cannot send a command line. Custom health checks of type `command` only run files in
  `<config dir>/health.d/` that are owned by root and not writable by group or others; the server only names the file.
- Services the agent never restarts: D-Bus, logind, getty, display managers, network services and the agent itself.
  A reboot only happens as an explicit `reboot` job (or a schedule with the opt-in reboot option) and is delayed by a minute
  so the result reaches the server first.
- `PATCHMAN_REMOTE_UPDATES=false` makes a host inventory-only: it reports but runs no package jobs.
- **Containers** (Linux, `PATCHMAN_CONTAINERS`): the agent lists running containers with `docker`/`podman ps` and
  `inspect`, then reads `os-release` and the package database of each image through the container's root file system
  (`/proc/<pid>/root` or the overlay directory), opened with `os.Root` so a symbolic link inside a container cannot point
  at a host file. Nothing runs inside containers; rpm databases are read with the host's `rpm --root` (query only).
  Container data is validated and size-limited on the server and kept apart from host findings.
  On Kubernetes nodes, containerd/CRI-O containers are listed with `crictl ps` and `crictl inspect` (read-only CRI
  calls) and read the same way.
- **Application dependencies** (`PATCHMAN_APPS`): a background walk of the application directories
  (`PATCHMAN_APP_PATHS`) reads lock files, installed package metadata, Go build information and `pom.properties` in
  Java archives. It only opens files for reading and runs no package manager or other program; it does not follow
  symbolic links below a root, stays on the root's file system (no network mounts) and is limited in depth, entries,
  file sizes (64 MiB text, 256 MiB Go binaries, 512 MiB archives) and file count. The result is validated and
  size-limited on the server (`protocol.CleanApps`) and kept apart from host findings.
- **Credentials:** the enrollment token is used once to register; afterwards the agent authenticates with its own secret
  (32 random bytes) kept in the state directory (`/var/lib/netio-patchman`, mode 0700; `C:\ProgramData\netio-patchman`
  on Windows). The server stores only its SHA-256 hash. Deleting the host on the server revokes the secret.
- **TLS:** the agent verifies the server certificate against the system roots plus an optional CA file
  (`PATCHMAN_CA_FILE`). Plain HTTP is accepted only if you configure an `http://` URL.
- **Self-update:** the job names a version, a SHA-256 and a download path under `/downloads/agent/`. The agent
  downloads, compares the hash, runs the new binary with `-version`, keeps the old one as `.previous` and only then
  replaces itself. `PATCHMAN_AUTO_UPDATE=false` disables it.
- **Signed agent updates:** an agent that trusts release signing keys (Ed25519, `PATCHMAN_UPDATE_KEYS` in its
  configuration, or keys from the server's setting saved once in `<state dir>/update-keys`) installs only versions whose
  signature over version, platform and SHA-256 one of those keys verifies, and never a version older than its own. The
  private key is created and used away from the server (`netio-patchman-server agent-key` / `agent-sign`); the server only
  distributes the `.sig` files, so a compromised server cannot sign a binary. Saved keys never change from the server;
  saving them the first time trusts the server at that moment, keys in the configuration do not.
- **Windows:** the Windows Update script is embedded in the binary and started with `-EncodedCommand`; its input comes
  from environment variables and job messages come from the message catalog, so no user text ever becomes script code.
- The agent runs as root because package managers require it. Under systemd it uses `PrivateTmp`; file system
  sandboxing is deliberately not used because package maintainer scripts must be able to write where a normal upgrade
  writes.

## 5. The server and the web interface

**Accounts and sessions**

- Passwords: PBKDF2-SHA256 with 600,000 iterations and a random salt.
- Sessions: 32 random bytes in an `HttpOnly`, `SameSite=Lax` cookie (`Secure` over HTTPS); only the SHA-256 hash is
  stored; sessions end after 12 hours without activity.
- Two-step verification: TOTP (RFC 6238), replayed codes are rejected, ten single-use recovery codes stored as hashes.
  Administrators can require it for every user; the pending second step lives in memory for 5 minutes and 5 attempts.
- Passkeys (WebAuthn) as a second step: ES256, EdDSA or RS256 public keys; the server checks the relying party id hash
  (from the HTTPS base URL), the user-presence flag, the challenge (single use, in memory), the origin and the signature
  counter (a counter that goes back is refused). Attestation is not verified: a passkey proves possession, not a model.
- Single sign-on (OIDC): authorization code flow with PKCE (S256), state and nonce bound to a short-lived cookie;
  the ID token signature (RS/PS/ES keys from the provider's JWKS), issuer, audience/azp, expiry and nonce are verified;
  addresses the provider marks unverified are refused. OIDC accounts have no local password and use the provider's MFA.
- LDAP/Active Directory: a service account (or anonymous bind) searches the user with an escaped filter, exactly one
  entry must match, the password is checked with the user's own bind; empty passwords are refused. Passwords are only
  sent over `ldaps://` or StartTLS (plain only to localhost).
- External accounts are linked by provider subject or directory DN; a local account is never taken over by an external
  sign-in with the same email. Group mappings set the role and host-group limit at every sign-in; the last administrator
  is never demoted. `reset-password` turns any account into a local one (break-glass access).
- Failed sign-ins are limited per IP address (8 per 15 minutes); failed API keys and agent secrets likewise.

**Authorization**

- Roles: administrator > operator > viewer. Every route declares the minimum role.
- Operators and viewers can be limited to host groups. The limit is enforced in the data layer: every query that reads
  hosts, findings, updates, jobs, notifications, evidence or reports applies the scope, so a page cannot leak hosts by
  forgetting a check. Fleet-wide pages (schedules, agents, rollouts) are closed to limited users.
- REST API keys (`npat_…`) act as their user, can be read-only and expire; only their hash is stored. The API does not
  accept cookies, so it needs no CSRF protection.

**Request protection**

- Every POST checks a per-session CSRF token and the `Origin`/`Referer` header.
- Content Security Policy: `default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self';
  frame-ancestors 'none'; base-uri 'self'; form-action 'self'`, plus `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`. The interface has no inline scripts or styles and
  loads nothing from other hosts (works air-gapped).
- Templates escape all output; vulnerability descriptions from feeds are shown as text, never as HTML.
- CSV exports prefix cells that a spreadsheet would treat as formulas.
- Behind a reverse proxy set `PATCHMAN_TRUST_PROXY=true` so client addresses (rate limits, audit log) come from
  `X-Forwarded-For`; otherwise the header is ignored.

## 6. Data at rest

| Data | Stored as |
|---|---|
| User passwords | PBKDF2-SHA256 hash |
| Session tokens, enrollment tokens, agent secrets, API keys, MFA recovery codes | SHA-256 hash only |
| TOTP secrets | Plain (needed to verify codes) |
| SMTP password, channel tokens and webhook secrets | Plain in the database (needed to send); never shown in full in the panel and removed from stored error messages |
| OIDC client secret, LDAP service account password | Plain in the database (needed to sign in users); never shown in the panel, not written to the audit log |
| Passkey public keys | Plain (public keys; no private key material reaches the server) |
| Syslog channel CA certificate | Plain (public certificate, used to verify the SIEM's TLS certificate) |
| Offline vulnerability data | Public OSV records imported from `<data>/offline`, gzip-compressed in the database |
| Database password | Generated at first start into the `netio-patchman-db` volume, mounted read-only into the server |
| Inventory, findings, jobs, audit log, evidence | Database |

- **Backups** (`<data>/backups`, daily, also CLI `backup`) are complete SQLite copies of the database. They contain the
  configuration secrets above: store and transfer them like credentials. Downloading one from the panel is admin-only
  and audited.
- Retention: resolved findings, finished jobs and notifications follow `retention.days` (default 90); the audit log is
  kept 365 days; compliance evidence has its own retention (default 1095 days, minimum 400).
- Imported offline vulnerability data is part of the database and therefore of every backup; backups grow by its size.
- The database URL is never written to logs.

## 7. Outbound connections

The server needs no inbound connection from the internet. It makes read-only HTTPS requests to:

| Destination | Purpose | Setting |
|---|---|---|
| `api.osv.dev` | Vulnerability records | `PATCHMAN_OSV_URL` / Server configuration |
| CISA KEV catalog | Actively exploited vulnerabilities | `sources.kev_*` |
| FIRST EPSS | Exploit probability | `sources.epss_*` |
| Microsoft Security Update Guide | CVEs fixed by Windows KB updates | `PATCHMAN_MSRC_URL` |
| endoflife.date | Support calendars | `PATCHMAN_EOL_URL` |
| `VERSION` file on GitHub | New release notice (only the User-Agent is sent) | `PATCHMAN_UPDATE_CHECK_URL=off` disables it |
| Your identity provider / directory | Sign-in (only when configured) | Settings → Sign-in |

Each address can be changed (for example to an internal mirror) or the feature turned off. No inventory or host
data leaves your network through these requests; OSV queries contain package names and versions only.
Notifications go only to the channels you configure. A syslog channel with audit forwarding sends every audit record
(user, IP address, action, target) to your SIEM: use the TLS transport (the certificate is verified, optionally
against a private CA) unless the SIEM is on a trusted network segment.

**Offline mode** (`PATCHMAN_OFFLINE`, Server configuration) turns off the requests to OSV, CISA KEV, EPSS, the
Microsoft Security Update Guide and endoflife.date. Vulnerability data is then read only from the files an operator
places in `<data>/offline` (OSV ecosystem archives, the KEV catalog, the EPSS file), downloaded on another machine
with `netio-patchman-server offline-download`. The archives are parsed as data (JSON records inside ZIP files, size
limits per record); nothing in them is executed. The version check and sign-in are separate settings.

## 8. Updates of netio.patchman itself

- **Agents** update themselves as described in [section 4](#4-the-agent), from the binaries bundled with the server image
  or, when present, from the signed build an operator put into `<data dir>/agent`.
- **The server** is updated with `git pull` and `docker compose up -d --build`, or from the panel with the optional
  `updater` service. That service mounts the Docker socket, which is equivalent to root on the Docker host. It is not
  started unless you enable the `updater` profile; the server only writes a request file and the updater runs the fixed
  script from the repository (pull, backup, build, restart, health check) without taking any parameters from the request.
  If you do not want any container with the Docker socket, leave the profile off.

## 9. Audit trail and evidence integrity

- Security-relevant actions (sign-ins and failures, user and role changes, MFA changes, settings, jobs, approvals,
  schedules, rollouts, token and API key changes, backups, exports, compliance reports) are written to the audit log
  with user and IP address.
- The compliance evidence repository copies jobs, resolved findings, the audit log, drift, backups and daily host states
  into an append-only table. Every item's SHA-256 covers its content and the hash of the item before it; the chain head
  is stored separately. **Audit History → Evidence integrity** recomputes the chain and reports changed, removed or
  inserted items. Final report versions are frozen and carry their own hash.
- These mechanisms make tampering detectable, not impossible: an attacker with database and server access can rebuild a
  chain. Export final report versions (PDF/JSON with hashes) and keep them outside the server if you need independent proof.

## 10. Threat model

| Threat | Mitigation | Residual risk |
|---|---|---|
| Stolen admin password | PBKDF2, rate limiting, optional mandatory MFA, audit log | Phished TOTP codes |
| Compromised server | Agents accept only fixed job types, validated names, no commands; hashed agent secrets; agents with signing keys install only agent releases signed away from the server | Attacker can update, restart services and reboot every host, and hand agents without signing keys a binary of its own; protect the server accordingly |
| Malicious agent or stolen agent secret | Secret per host, server validates and bounds all input, cannot read other hosts' data | It can send false inventory for its own host |
| Network attacker between agent and server | TLS with certificate verification, custom CA option | Only if you use `http://` |
| CSRF, clickjacking, XSS | CSRF token + Origin check, `frame-ancestors 'none'`, strict CSP, escaped templates | — |
| Malicious feed data | Parsed as data, shown as text, never executed | Wrong or missing vulnerability data affects findings |
| Leaked backup file | Hashes for all tokens and passwords | Configuration secrets (SMTP, channels) and inventory are readable |
| Docker socket in the updater | Off by default, fixed script, no request parameters | Root-equivalent on the Docker host while enabled |
| Tampering with evidence | Hash chain, final versions, exports | An attacker with full access can rebuild the chain |

## 11. Hardening checklist

1. Serve the panel over HTTPS only (built-in TLS with `PATCHMAN_TLS_CERT_FILE`/`PATCHMAN_TLS_KEY_FILE`, or a reverse
   proxy with `PATCHMAN_TRUST_PROXY=true`) and set `PATCHMAN_BASE_URL` to the `https://` address.
2. Do not expose the panel to the internet if you do not need to; agents only need to reach the server.
3. Require two-step verification for all users (**System settings → Security**).
4. Give people the lowest role they need, use group limits for teams, and use read-only API keys with an expiry.
5. Use short-lived enrollment tokens with a use limit and revoke them after rollout.
6. Keep the `updater` profile off unless you use panel-driven updates.
7. Protect backup files like credentials; copy them off the server encrypted.
8. Leave remote updates off (`PATCHMAN_REMOTE_UPDATES=false`) on hosts that must only be inventoried.
9. Point feeds at internal mirrors in air-gapped networks, or disable the ones you do not use.
10. Review the audit log and the evidence integrity check regularly.
11. Sign agent releases with a key kept away from the server and give the agents its public key, ideally through
    `PATCHMAN_UPDATE_KEYS` in their configuration (installation guide, "Signed agent updates").

## 12. Reporting a vulnerability

Please report security issues privately through GitHub ([Report a vulnerability](https://github.com/alptekinsunnetci/netio.patchman/security/advisories/new)) and do not open a public
issue for them. Include the version, the affected component and the steps to reproduce. Supported versions, scope and
what to expect: [security policy](../SECURITY.md).
