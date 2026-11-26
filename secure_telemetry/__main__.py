"""Entry point: ``python -m secure_telemetry <service> [options]``."""

from __future__ import annotations

import argparse
import logging
from pathlib import Path


def _ingest(argv: list[str]) -> None:
    from secure_telemetry.ingest_server import IngestConfig, create_ingest_server

    p = argparse.ArgumentParser(prog="secure_telemetry ingest")
    for flag in (
        "--tls-certificate",
        "--tls-private-key",
        "--client-ca",
        "--db",
        "--db-key",
        "--row-key",
        "--access-policy",
    ):
        p.add_argument(flag, type=Path, required=True)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8443)
    a = p.parse_args(argv)
    cfg = IngestConfig(
        a.tls_certificate,
        a.tls_private_key,
        a.client_ca,
        a.db,
        a.db_key,
        a.row_key,
        a.access_policy,
        a.host,
        a.port,
    )
    with create_ingest_server(cfg) as server:
        logging.getLogger("secure_telemetry").info("ingest listening on %s:%s", a.host, a.port)
        server.serve_forever()


def _gateway(argv: list[str]) -> None:
    from secure_telemetry.gateway.__main__ import run

    run(argv)


def _cli(argv: list[str]) -> None:
    from secure_telemetry.cli import main as cli_main

    cli_main(argv)


def _api(argv: list[str]) -> None:
    from secure_telemetry.api_main import run

    p = argparse.ArgumentParser(prog="secure_telemetry api")
    for flag in ("--tls-certificate", "--tls-private-key", "--db", "--db-key", "--row-key"):
        p.add_argument(flag, type=Path, required=True)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9443)
    a = p.parse_args(argv)
    run(a.host, a.port, a.tls_certificate, a.tls_private_key, a.db, a.db_key, a.row_key)


SERVICES = {"ingest": _ingest, "api": _api, "gateway": _gateway, "cli": _cli}


def main(argv: list[str] | None = None) -> None:
    import sys

    args = sys.argv[1:] if argv is None else argv
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    if not args or args[0] not in SERVICES:
        raise SystemExit(f"usage: python -m secure_telemetry {{{','.join(SERVICES)}}} [options]")
    SERVICES[args[0]](args[1:])


if __name__ == "__main__":
    main()
