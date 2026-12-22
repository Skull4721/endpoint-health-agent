# Endpoint Health Agent

A help desk can see which Windows and Linux machines are running low on disk space, which ones have stopped reporting, and which checks need a closer look. A Python agent collects system information on each computer. A FastAPI server evaluates the reports against a [shared policy](config/policy.yaml).

![Fleet overview grouped by device status](docs/overview.png)

## Following a device over time

A machine with little free space and a laptop that hasn’t checked in present different problems. The first has a recent measurement that failed a rule. For the second, the most recent measurement may no longer reflect the machine’s condition. The default policy marks a report stale after 24 hours.

| Low disk space | Stale report |
| --- | --- |
| ![Free space below the configured threshold](docs/device-low-disk.png) | ![Device with an overdue check-in](docs/device-stale.png) |

Each device page shows the evidence behind a finding, the relevant policy rule, and a history of recent measurements. A CSV export lists one row per failed rule so technicians can group work by device or by issue.

## What the agent can verify

The agent checks disk space, CPU, memory, uptime, pending restarts, update history, firewall state, antivirus, encryption, and local administrator membership. When a collector can’t read a value, it reports an unknown result and the other checks continue.

The Linux example below shows why that distinction matters. The test machine had no recorded package upgrades, so the agent couldn’t establish a patch date.

![Linux device detail with unavailable patch history](docs/device-real-linux-agent.png)

## Delivery and storage

Each computer enrolls with a single-use code and receives its own revocable token. The agent queues reports locally through outages and retries delivery when the server returns. The server stores accepted reports in SQLite or PostgreSQL.

[Report handling and access controls](docs/operations.md) covers delivery failures, retention, and what the dashboard can infer from the data.
