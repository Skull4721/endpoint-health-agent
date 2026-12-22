# Report handling and access controls

## Offline reporting

A scheduled collection can succeed while delivery is still pending. Each enrollment has its own bounded queue. When it fills, the oldest queued report is dropped. Queue depth and the age of the oldest entry help distinguish a brief connection problem from a growing backlog.

The agent requires HTTPS outside loopback and refuses redirects. The server checks the device token, report size, timestamps, and report identifier. Repeated delivery of the same report leaves a single record. Reuse of an identifier for different content produces a conflict.

## Access and monitoring

Device tokens authorize reporting. The dashboard and administration API use separate credentials. Named administrator accounts have equal privileges. The [reverse proxy configuration](../deploy/endpoint-health.nginx.conf) illustrates separate rules for device traffic and administrative access.

The server records the request ID, route, status, and authenticated identity when available. Liveness and database readiness are separate checks. Application rate limits and policy caches operate per worker.

## Historical results

Retention preserves the latest report for each device and keeps retired report identifiers to prevent reuse. The identifier table grows as history is pruned. The timeline evaluates historical observations against the current policy, so changing a threshold can change how older reports appear.

Windows update history and Linux package logs show observed activity. They cannot establish that every applicable security update is installed. Linux administrator checks cover UID 0 and selected groups. Individual grants in sudoers files can fall outside that view.
