# Deployment and maintenance

## Upgrade order

1. Stop writes and make a consistent SQLite backup or PostgreSQL dump. Restore into a separate database and check a sample device and its history.
2. Upgrade the server first. Point it at the restored copy and run `python -m eha_server init-db`. Check device totals, latest reports and `/readyz` before repeating on the original. Startup also runs the migration. Revision 2 adds a schema marker, a cleanup index and a table of retired report UUIDs. Allow a maintenance window for index creation.
3. Bind the service to loopback. Adapt [the nginx example](../deploy/endpoint-health.nginx.conf) for your certificate, DNS and VPN addresses. Test with `nginx -t` before reloading. Permit only the proxy to connect to the application. Replace forwarded headers at the trusted edge. Adjust limits for shared NAT. Confirm endpoint networks cannot access the dashboard, documentation or admin API. Keep administration off the public internet.
4. Replace the example CONTOSO groups and local administrator names in the policy with the exact groups you trust. Restart after account or policy edits. Older servers cannot reliably distinguish a duplicate from a conflicting report.
5. Pilot on disposable Windows and Linux hosts. Test enrollment, collection, offline recovery, duplicate delivery and revocation. Compare WSC, Defender, firewall, disk and encryption readings to system tools. A recent transaction only establishes upgrade activity. Check security coverage separately with your patch manager. WSC alone cannot confirm real-time scanning. The default policy fails that check until there is evidence. The Linux group collector cannot enumerate all directory and sudoers privileges.

## Named accounts and monitoring

Run `python -m eha_server admin-record tech1` in a private terminal. Enter a unique password at both hidden prompts. Keep one output line per account in a protected UTF-8 file outside the checkout. Configure `ADMIN_USERS_FILE` with its absolute path and leave `ADMIN_PASSWORD` unset. The file contains salted password verifiers and must be writable only by administrators. Every named account has administrator access.

For SSO, put the help desk VPN behind a managed identity provider with MFA, group assignment and automated offboarding. Map technicians to individual application accounts. Remove their records on offboarding. Keep HTTP Basic until a dedicated integration validates issuer, audience, expiry and group membership. Client-supplied identity headers grant no permissions.

Use `/healthz` for liveness and `/readyz` for database readiness. Forward server JSON log messages to your monitoring system. Join `request_id` to the `X-Request-ID` response header. Logs include the matched route template, method, status, authenticated actor and device ID when known. Do not collect authorization headers, enrollments, report bodies or raw URLs at the proxy.

- Investigate sustained 401, 403 and 429 responses, any 413 and repeated 422 responses. Separate enrollment, report and admin routes. The application allows 12 failed or in-flight attempts per source, route group and process per minute. The proxy applies independent limits.
- Alert on readiness failures, nonzero drops or conflicts, and queued data older than two reporting intervals. Collect the scheduler's JSON output. `high_water` records peak queue depth for this enrollment. `oldest_seconds` measures file age. An offline run can exit successfully after queueing. Exit 2 indicates failed authentication and 4 indicates a rejected or disputed report. A disputed item remains subject to ordinary age rejection and oldest-first eviction. Archive it privately before troubleshooting.
- The agent reads up to 2 MiB per command stream or decompressed log plus a one-byte overflow check. An oversized check becomes unknown. Disk inventory has a 15-second deadline. The Linux service limit is 300 seconds for the entire run. Verify these limits on machines with slow storage and large queues.

## Retention

Preview with `python -m eha_server prune --days 90`. After testing restore, use `python -m eha_server prune --days 90 --apply` for a scheduled cleanup. The default is a preview. The server keeps each device's latest report, even for revoked devices, and retains the UUID of every pruned report to prevent reuse. The UUID table grows over time. Choose a period longer than the acceptance window plus clock skew. Each batch of 500 commits independently. If interrupted, rerun the command.

## Capacity

The API defaults to 100 devices per page with a maximum of 500. Read `X-Total-Count` and advance `offset` by the number of returned devices. Rankings reflect live state and can change between calls. CSV streams all matching rows. The server pages device metadata by key in batches of 64, keeps compact ranking keys for active devices and caches up to 20,000 recent scores per worker. Ranking still scans the fleet. A policy restart, new report or time-dependent rule transition requires fresh evaluation. The timeline applies today's policy at each report's original collection time. It cannot establish which policy was in force historically.
