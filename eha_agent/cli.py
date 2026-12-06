"""Command line entry point: ``python -m eha_agent {collect,enroll,run}``."""

from __future__ import annotations

import argparse
import json
import logging
import platform
import socket
import sys
from pathlib import Path

from .config import AgentConfig, default_config_path, default_queue_dir
from .outbox import Outbox
from .report import collect_local_report
from .sender import Sender
from .timeutil import isoformat, utcnow
from .transport import HttpTransport, TransportError

EXIT_OK = 0
EXIT_QUEUED = 0  # the server being down is expected and handled; not an error for the scheduler
EXIT_AUTH = 2
EXIT_ENROLL_FAILED = 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="eha-agent", description="Endpoint health agent")
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    collect = sub.add_parser("collect", help="collect a report and print it (sends nothing)")
    collect.add_argument("--pretty", action="store_true")

    enroll = sub.add_parser("enroll", help="exchange a one-time enrollment code for a device token")
    enroll.add_argument("--server", required=True, help="e.g. https://health.example.internal")
    enroll.add_argument("--code", required=True, help="one-time enrollment code from the server")
    enroll.add_argument("--config", type=Path, default=default_config_path())
    enroll.add_argument("--ca-bundle", help="CA bundle for a server with an internal certificate")
    enroll.add_argument("--queue-dir", default=str(default_queue_dir()))

    run = sub.add_parser("run", help="collect, queue and send (what the scheduler runs)")
    run.add_argument("--config", type=Path, default=default_config_path())
    run.add_argument("--force", action="store_true", help="ignore the backoff window")
    return parser


def cmd_collect(args: argparse.Namespace) -> int:
    report = collect_local_report()
    print(json.dumps(report, indent=2 if args.pretty else None))
    return EXIT_OK


def cmd_enroll(args: argparse.Namespace) -> int:
    transport = HttpTransport(args.server, ca_bundle=args.ca_bundle)
    payload = {
        "enrollment_code": args.code.strip(),
        "hostname": socket.gethostname(),
        "os_family": platform.system().lower(),
    }
    try:
        response = transport.post("/api/v1/enroll", payload)
    except TransportError as exc:
        print(f"enrollment failed: server unreachable: {exc}", file=sys.stderr)
        return EXIT_ENROLL_FAILED
    if response.status != 201:
        print(f"enrollment failed ({response.status}): {response.body.get('detail')}", file=sys.stderr)
        return EXIT_ENROLL_FAILED
    config = AgentConfig(
        server_url=transport.base_url,
        device_id=response.body["device_id"],
        device_token=response.body["device_token"],
        ca_bundle=args.ca_bundle,
        queue_dir=args.queue_dir,
    )
    config.save(args.config)
    print(f"enrolled as device {config.device_id}; config written to {args.config}")
    return EXIT_OK


def cmd_run(args: argparse.Namespace) -> int:
    config = AgentConfig.load(args.config)
    now = utcnow()
    outbox = Outbox(Path(config.queue_dir), max_items=config.queue_max_items)
    outbox.enqueue(collect_local_report(now=now))
    sender = Sender(
        outbox=outbox,
        transport=HttpTransport(config.server_url, timeout=config.request_timeout, ca_bundle=config.ca_bundle),
        token=config.device_token,
        state_path=Path(config.queue_dir) / "backoff.json",
        backoff_base=config.backoff_base_seconds,
        backoff_cap=config.backoff_cap_seconds,
    )
    result = sender.flush(now, force=args.force)
    summary = {
        "sent": result.sent,
        "duplicates": result.duplicates,
        "rejected": result.rejected,
        "queued": result.remaining,
        "skipped_until": isoformat(result.skipped_until),
        "error": result.error,
    }
    print(json.dumps(summary))
    for rejection in result.rejections:
        logging.getLogger("eha_agent").error("report rejected by server: %s", rejection)
    if result.error and "token" in result.error:
        return EXIT_AUTH
    return EXIT_OK if result.ok else EXIT_QUEUED


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    handlers = {"collect": cmd_collect, "enroll": cmd_enroll, "run": cmd_run}
    return handlers[args.command](args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
