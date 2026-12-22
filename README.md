# Endpoint Health Agent

[![CI](https://github.com/Skull4721/endpoint-health-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/Skull4721/endpoint-health-agent/actions/workflows/ci.yml)

A small device-monitoring system for an IT team that does not have Intune or an RMM tool.
An agent on each Windows or Linux computer reports health and security posture to a central
server. The server checks every report against a YAML compliance policy and shows the help desk
which devices need attention, why, and how to fix them.

![Fleet overview](docs/overview.png)

## Monitoring scope

The agent collects endpoint health and security information that can be difficult to track manually, including disk usage, antivirus status, encryption and update history. The server evaluates these reports against a configurable policy.

## Features

**Agent** (Python, Windows and Linux, one dependency: `psutil`)

| Check | Windows | Linux |
|---|---|---|
| OS, version, build | `Win32_OperatingSystem` + registry (UBR, 23H2) | `/etc/os-release`, kernel |
| Uptime, CPU, RAM, free disk % per volume | psutil | psutil |
| Pending reboot | CBS / Windows Update registry keys | `/var/run/reboot-required`, `needs-restarting -r` |
| Last patch date | `Get-HotFix` | apt history (incl. rotated `.gz`), `dnf history` (dnf4 + dnf5) |
| Firewall | `Get-NetFirewallProfile` (every profile must be on) | ufw, firewalld, nftables input chains |
| Antivirus + signature age | `Get-MpComputerStatus`, falls back to IWSCProductList for third-party AV | ClamAV database age |
| Disk encryption | `Get-BitLockerVolume` (suspended counts as off) | `lsblk` tree, LUKS and LVM-on-LUKS |
| Local administrators | `Get-LocalGroupMember -SID S-1-5-32-544`, ADSI fallback | UID 0 accounts, sudo/wheel/admin groups |
| Logged-in users | psutil | psutil |

- Every collector is its own function. A failing collector reports `"status": "unknown"` with the
  error and the others carry on.
- PowerShell runs with `-NoProfile -NonInteractive`, a timeout and `ConvertTo-Json`. The parsers
  also accept Windows PowerShell 5.1 output: `/Date(ms)/` timestamps, numeric enums, `1/0`
  booleans, and a single object where you expected an array.
- Reports go over HTTPS with a per-device bearer token. Plain `http://` is refused except for
  `localhost`.
- If the server is unreachable, reports wait in an on-disk queue (atomic writes, bounded size,
  oldest dropped first). Sends are retried a few times with jittered backoff, and later scheduled
  runs back off exponentially (15 min doubling to 6 h) while still queueing fresh reports.
- Each enrollment uses a new subdirectory under the queue root. Securely archive or
  retire old queues according to your retention policy. A permanent report rejection
  returns exit code 4. Configure the final HTTPS URL directly, as redirects are refused.
- Install helpers: a PowerShell script that registers a Task Scheduler task running as SYSTEM, and
  a systemd service + timer.

**Server** (FastAPI, SQLAlchemy, PostgreSQL or SQLite)

- Enrollment with one-time codes (`K7QH-2MXP-9TRD-4WVB` format, expire after 72 h by default).
  Each code gives one device token. Only SHA-256 hashes of codes and tokens are stored, and tokens
  can be revoked.
- Ingest endpoint with a strict, size-bounded Pydantic schema (256 KB limit, enforced on the actual
  bytes received, not just the `Content-Length` header), duplicate report rejection (replay
  protection), clock-skew and report-age checks.
- Compliance policy in YAML ([config/policy.yaml](config/policy.yaml)): rule type, threshold,
  severity, which OS it applies to, what to do when a value could not be read, and fix guidance
  written separately for Windows and Linux.
- A device is **stale** when its newest data is more than 24 h old (configurable).
- Dashboard: fleet overview (non-compliant / stale / compliant / awaiting first report), most
  common failures, and a device page with failing rules, fix steps, compliance timeline and
  history charts for disk, memory, CPU and AV signature age.
- CSV export of everything that is non-compliant (one row per failing rule, protected against
  spreadsheet formula injection).
- A simulator that enrolls 25 fake devices with different problems and sends five days of history
  through the real API.

| Device detail (failing rule with fix guidance) | Stale device |
|---|---|
| ![Low disk device](docs/device-low-disk.png) | ![Stale device](docs/device-stale.png) |

## Architecture

```mermaid
flowchart LR
    subgraph Endpoint["Each Windows / Linux computer"]
        T["Task Scheduler (SYSTEM)<br/>or systemd timer, every 15 min"] --> A["eha_agent run"]
        A --> C["Collectors<br/>(PowerShell / files / psutil)"]
        C --> R["JSON report"]
        R --> Q[("On-disk queue<br/>bounded, atomic")]
        Q --> S["Sender<br/>retry + backoff"]
    end

    S -- "HTTPS + Bearer device token" --> I

    subgraph Server["eha_server (FastAPI)"]
        E["POST /api/v1/enroll<br/>one-time code -> token"]
        I["POST /api/v1/reports<br/>auth, size limit, schema,<br/>replay + age checks"]
        P["Policy engine<br/>(pure functions, YAML rules)"]
        D["Dashboard + CSV export<br/>(HTTP Basic, read-only)"]
        I --> DB[("PostgreSQL / SQLite<br/>devices, codes (hashed),<br/>reports (JSON)")]
        E --> DB
        DB --> P --> D
    end

    Tech["Help desk tech"] --> D
```

Code layout:

```
eha_agent/                 agent (stdlib + psutil only)
  collectors/windows.py    PowerShell snippets + pure parse_* functions
  collectors/linux.py      file/command readers + pure parse_* functions
  collectors/common.py     psutil collectors
  outbox.py, sender.py     offline queue, retry and backoff
  transport.py, cli.py     HTTPS client, `enroll` / `run` / `collect`
eha_server/
  policy.py                policy model and rule evaluation (no I/O)
  fleet.py                 stale/compliant classification, sorting, CSV, sparklines (no I/O)
  services.py              enrollment, auth, ingest (database)
  api.py, web.py           JSON API and dashboard routes
  simulator.py             demo fleet
config/policy.yaml         the compliance policy
install/windows/           Install-HealthAgent.ps1, Uninstall-HealthAgent.ps1
install/linux/             systemd service + timer, install.sh
tests/fixtures/            recorded Windows (JSON) and Linux (text) command output
```

## Run the demo

You need Python 3.11 or newer.

**Windows (PowerShell)**

```powershell
git clone https://github.com/Skull4721/endpoint-health-agent.git
cd endpoint-health-agent
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m eha_server demo
```

**macOS / Linux**

```bash
git clone https://github.com/Skull4721/endpoint-health-agent.git
cd endpoint-health-agent
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m eha_server demo
```

Open http://127.0.0.1:8112/ and log in as `admin` / `demo-only-password`. That password exists
only for the local demo; the real server refuses admin access until you configure credentials.

`demo` ignores production settings and requires a new database path. For later runs use
`python -m eha_server demo --db demo-2.db` with a fresh filename. Use synthetic data only.

The demo creates a fresh `demo.db` (SQLite), starts the server, enrolls 25 simulated devices through
the API and sends about 500 reports (509 in the recorded demo). The simulated fleet comes out as 13 non-compliant,
3 stale and 9 compliant. The screenshots also include one real agent (the `vm` device) enrolled as
shown below, which is why they show 14 non-compliant.

To try an agent on a disposable test machine, open a second terminal (same venv). Keep sensitive data out of the demo.

```bash
# create a one-time enrollment code
curl -u admin:demo-only-password -H "X-EHA-Admin: 1" -H "Content-Type: application/json" -d "{}" \
     http://127.0.0.1:8112/api/v1/admin/enrollment-codes

python -m eha_agent enroll --server http://127.0.0.1:8112 \
       --config ./agent.json --queue-dir ./queue
python -m eha_agent run --config ./agent.json
```

Run `python -m eha_agent collect --pretty` to print a report without sending anything.
(On Windows some checks need an elevated PowerShell, for example BitLocker.)

## Real agent run on a Linux machine

The following output is from an Ubuntu 24.04 test environment. Output has been shortened and timestamps removed. It is a container-like VM, so it has no firewall rules, no LUKS, no apt
upgrade history and an extra sudo user.

```text
$ python -m eha_agent collect --pretty
"os":             {"status": "ok", "data": {"family": "linux", "name": "Ubuntu 24.04.5 LTS", "version": "24.04", "kernel": "6.18.44-fc-v1252", ...}}
"disks":          {"status": "ok", "data": {"volumes": [{"mount": "/", "fstype": "ext4", "total_gb": 251.97, "free_gb": 24.32, "free_percent": 9.7}, ...]}}
"pending_reboot": {"status": "ok", "data": {"pending": false, "reasons": [], "packages": []}}
"patches":        {"status": "unknown", "data": null, "error": "no package upgrades recorded in apt history"}
"firewall":       {"status": "ok", "data": {"enabled": false, "backend": "nftables", "profiles": {"nftables": false}}}
"antivirus":      {"status": "ok", "data": {"product": null, "enabled": false, "source": "none-found", ...}}
"encryption":     {"status": "ok", "data": {"backend": "luks", "system_volume_encrypted": false, ...}}
"local_admins":   {"status": "ok", "data": {"members": [{"name": "root", "source": "uid0"}, {"name": "ubuntu", "source": "group:sudo"}]}}
```

Enrolling it, then stopping the server to show the offline queue, then revoking it:

```text
$ python -m eha_agent run --config agent.json            # server up
{"sent": 1, "duplicates": 0, "rejected": 0, "queued": 0, "skipped_until": null, "error": null}

$ python -m eha_agent run --config agent.json            # server stopped
WARNING eha_agent.sender: server unreachable: [Errno 111] Connection refused; next attempt after 2026-12-06T05:08:31Z
{"sent": 0, "duplicates": 0, "rejected": 0, "queued": 1, "skipped_until": null, "error": "server unreachable: [Errno 111] Connection refused"}

$ python -m eha_agent run --config agent.json            # still inside the backoff window: queue only
{"sent": 0, "duplicates": 0, "rejected": 0, "queued": 2, "skipped_until": "2026-12-06T05:08:31Z", "error": null}

$ python -m eha_agent run --config agent.json --force    # server back
{"sent": 3, "duplicates": 0, "rejected": 0, "queued": 0, "skipped_until": null, "error": null}

$ python -m eha_agent run --config agent.json --force    # after revoking the device (exit code 2)
WARNING eha_agent.sender: device token rejected (revoked or wrong); re-enroll this device; next attempt after ...
```

How the dashboard shows it:

![Real Linux agent on the dashboard](docs/device-real-linux-agent.png)

## Production setup

Read [the operations guide](docs/operations.md) before upgrading. Back up the database, upgrade the server first and test on a disposable host. Review local administrator groups in the policy. Use dedicated accounts and keep the dashboard behind a managed VPN.

1. Copy `.env.example` to `.env`, point `DATABASE_URL` at PostgreSQL and configure `ADMIN_USERS_FILE` as described in the guide. Install with `python -m pip install -r requirements.txt`. Run `python -m eha_server init-db` and `python -m eha_server serve --host 127.0.0.1 --port 8112` behind a TLS proxy.
2. Build on a trusted workstation from reviewed source with `python -m pip wheel --no-deps . -w dist`. Record the approved wheel's SHA-256 using `Get-FileHash` or `sha256sum` and distribute the digest separately. Stage the installers, `requirements-agent.lock` and wheel in an administrator-controlled release directory. Linux requires root ownership through all parent directories. Use a new installation directory. For upgrades, stop the old scheduler, preserve queued reports and credentials securely, and remove the old virtual environment before installing.
3. Generate a one-time code with `python -m eha_server create-code --label "Front desk PC"` in a private terminal. Use the hidden enrollment prompt. The old `--code` and `-EnrollmentCode` arguments were removed. Automation can use `--code-stdin` or `-CodeStdin` with protected standard input.
4. On Windows, use elevated PowerShell with a trusted all-users Python 3.11+ installation. Set `$approvedDigest` to the separately verified digest and adjust the interpreter path if needed.

   ```powershell
   .\install\windows\Install-HealthAgent.ps1 -ServerUrl https://health.example.internal `
     -PythonExe 'C:\Program Files\Python312\python.exe' `
     -Wheel .\dist\endpoint_health_agent-0.1.0-py3-none-any.whl -Sha256 $approvedDigest
   ```

   The installer creates private folders, enrolls and registers a SYSTEM task every 15 minutes. Use `-WhatIf` for a preview or `-StageOnly` to verify installation without enrolling or scheduling. Review existing folders with unexpected permissions. Uninstall with `.\install\windows\Uninstall-HealthAgent.ps1` and add `-RemoveData` only if the token and local queue should also be discarded.

5. On Linux, set `APPROVED_DIGEST` from the trusted release record. The timer runs every 15 minutes.

   ```bash
   sudo ./install/linux/install.sh --server https://health.example.internal \
     --wheel dist/endpoint_health_agent-0.1.0-py3-none-any.whl --sha256 "$APPROVED_DIGEST"
   ```

6. Retire old device identities with `python -m eha_server revoke <device-id>`.

## API

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/api/v1/enroll` | one-time code in body | exchange a code for a device token |
| POST | `/api/v1/reports` | `Authorization: Bearer <device token>` | submit a report (202, 401, 409 duplicate, 413, 422) |
| POST | `/api/v1/admin/enrollment-codes` | HTTP Basic (admin) | create a code |
| POST | `/api/v1/admin/devices/{id}/revoke` | admin | revoke a device token |
| GET | `/api/v1/devices` | admin | JSON, limit 1–500 (default 100), offset 0+, X-Total-Count |
| GET | `/api/v1/exports/noncompliance.csv` | admin | non-compliance report |
| GET | `/` and `/devices/{id}` | admin | dashboard |

All admin POSTs require the header `X-EHA-Admin: 1` in addition to HTTP Basic.
Code creation accepts application/json up to 4096 bytes. Leave cross-origin writes disabled.
Interactive docs at `/docs`.

## Tests

```bash
pip install -r requirements-dev.txt
ruff check . && ruff format --check .
pytest --cov                     # SQLite
# Use a dedicated *_test database. The test role needs CREATE SCHEMA.
TEST_DATABASE_URL=postgresql+psycopg://user:pass@localhost:5432/endpoint_health_test pytest
```

The test suite exercises SQLite and PostgreSQL 16. The CI coverage floor is 85%.
They cover:

- **Every collector parser** with recorded output from both OSes in `tests/fixtures/`, including
  PowerShell 5.1 date and enum formats, single-object JSON, Defender in passive mode next to a
  third-party AV, BitLocker suspended, orphaned SIDs, LVM-on-LUKS, Docker-only nftables rules,
  dnf4 and dnf5 history, and apt logs in local time.
- **Failure isolation:** a collector that errors, times out or crashes does not stop the others.
- **Policy engine:** every rule type, thresholds at the boundary, `on_unknown`, per-OS rules and
  fix text, and invalid policy files.
- **Enrollment and auth:** wrong, expired, reused and lower-case codes; missing, wrong and revoked
  tokens; replayed reports (same device and a different device); only hashes stored.
- **Offline queue and retry:** queue bound, corrupt files, in-run retry, persisted backoff growth
  and reset, verified duplicate acknowledgments, 422 dropped, 401 stops.
- **Ingest validation:** schema violations, size limit with and without `Content-Length`, clock
  skew, report age, OS mismatch, out-of-order queued reports.
- **Round trip:** a report built by the real Windows collectors (from fixtures) goes through the
  real sender into the server and is evaluated.

CI (GitHub Actions) runs lint, ShellCheck, the full suite on SQLite and PostgreSQL, and a real agent
run on the Ubuntu runner validated against the server schema. A Windows job runs the full suite, checks a staged installation and removal,
parses the PowerShell scripts, runs PSScriptAnalyzer and does a real agent run on the Windows runner.

## Tech stack

| Area | Tools |
|---|---|
| Language | Python 3.11+, PowerShell |
| Agent | psutil (cross-platform Linux and Windows collectors) |
| Server | FastAPI, Uvicorn, Pydantic |
| Database | SQLAlchemy 2 with SQLite or PostgreSQL |
| Dashboard | Jinja2 templates |
| Policy | YAML compliance rules |
| Quality | pytest, Ruff, PSScriptAnalyzer |
| CI | GitHub Actions on Linux and Windows |

## What CI checks

The weekly scheduled run also checks resolved dependencies with pip-audit. Every push and pull request runs [GitHub Actions](.github/workflows/ci.yml):

- **Lint + tests (Linux, SQLite and PostgreSQL)**: Ruff, ShellCheck, installed wheel, SQLite coverage, PostgreSQL and schema validation of real Linux data
- **Agent tests + PowerShell checks (Windows)**: Full suite, script parsing, PSScriptAnalyzer, disposable install and removal, validated live collection

## Design decisions and trade-offs

- **Pure parsers, thin collectors.** Each `parse_*` function takes command output and returns data,
  so every OS-specific path is tested on any machine. The collectors only choose what to run.
- **Format PowerShell output on the Windows side.** Dates are converted to ISO 8601 UTC and enums
  to strings inside the script, so PS 5.1 and 7 produce the same JSON. The parsers still accept the
  5.1 defaults.
- **Agent uses only the standard library plus psutil.** No `requests` or `httpx` on endpoints, so
  there is less to patch and install.
- **"Unknown" is not "pass".** A check that could not be read is shown as "could not verify". Each
  rule decides whether that counts as a failure (`on_unknown: fail`) or a warning. The default
  policy fails unverified firewall, Windows antivirus activity and administrator inventory.
- **Current policy.** Restart after changing YAML. The dashboard caches failure summaries for immutable reports until the next time-dependent transition. History uses the current rules at each report time.
- **Stale means old data, not old contact.** A device that flushes a week-old queue still has an
  out-of-date picture unless it also sends a fresh report (the agent always does).
- **SHA-256 for tokens, not bcrypt.** Tokens and codes are random (256 and about 79 bits), so a slow
  hash adds cost without adding security. A slow hash is for passwords people choose.
- **Duplicate acknowledgments.** A 409 only confirms delivery when the device and stored payload
  match the retry. Other conflicts stay queued for investigation. Update the server before the agent.
- **Server-rendered dashboard, no JavaScript.** Jinja templates and inline SVG charts, with a strict
  Content-Security-Policy. There is nothing to build, and it is easy to audit.
- **SQLite or PostgreSQL** through SQLAlchemy. SQLite is enough for one office; CI runs the full
  suite on both.

## Limitations

- Hosted and fixture tests cannot cover every fleet configuration. Verify the installer, task, permissions and telemetry on your target Windows images.
- `Get-HotFix` only lists updates installed through Component Based Servicing. Some cumulative
  updates installed by other paths do not appear, so the patch date can look older than it is.
- Windows Home has no BitLocker cmdlets, so encryption shows as "could not verify". Device
  Encryption on Home is not detected.
- Linux checks: firewall detection covers ufw, firewalld and nftables (not legacy iptables rules
  without nft). Sudo rights given directly in `/etc/sudoers.d` are not checked, only group
  membership and UID 0. ZFS native encryption and eCryptfs are not detected.
- Rate limits and score caches are per worker. Deploy edge limits and monitor readiness. Named accounts all have the same privileges.
- macOS is not supported.

## Roadmap

- Retention rollups for historical trends.
- Direct SSO integration with per-technician roles.
- Email or Teams/Slack alerts when a device turns non-compliant or stale.
- Ticket creation in the help desk system with the rule's fix guidance prefilled.
- Signed agent releases and self-update, plus an MSI package for Group Policy / Intune deployment.
- More collectors: Secure Boot and TPM state, Windows Update service health, browser versions,
  installed software inventory.
- Policy scoping by device group (servers vs. laptops) and per-rule exceptions with an expiry date.

## License

MIT
