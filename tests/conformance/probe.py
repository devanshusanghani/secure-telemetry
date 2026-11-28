"""Credential-free conformance probe for a deployed Secure Telemetry API."""

from __future__ import annotations

import argparse
import http.client
import json
import socket
import ssl
import urllib.parse
from pathlib import Path

Result = tuple[str, bool, str]


def _target(base_url: str) -> tuple[str, int, str]:
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("base_url must be an https URL")
    return parsed.hostname, parsed.port or 443, parsed.path.rstrip("/")


def _request(base_url: str, ca: Path, path: str) -> tuple[int, dict, str]:
    host, port, prefix = _target(base_url)
    context = ssl.create_default_context(cafile=str(ca))
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    conn = http.client.HTTPSConnection(host, port, context=context, timeout=5)
    conn.request("GET", prefix + path)
    response = conn.getresponse()
    raw = response.read().decode("utf-8", "replace")
    conn.close()
    try:
        body = json.loads(raw)
    except json.JSONDecodeError:
        body = {}
    return response.status, body, raw


def run(base_url: str, ca: Path) -> list[Result]:
    """Run seven credential-free transport and contract checks."""
    results: list[Result] = []
    host, port, _ = _target(base_url)

    try:
        context = ssl.create_default_context(cafile=str(ca))
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        with (
            socket.create_connection((host, port), timeout=5) as raw,
            context.wrap_socket(raw, server_hostname=host) as tls,
        ):
            ok = tls.version() == "TLSv1.3"
            results.append(("tls13_negotiated", ok, tls.version() or "no version"))
    except Exception as exc:  # noqa: BLE001 - probe reports failures rather than crashing
        results.append(("tls13_negotiated", False, type(exc).__name__))

    try:
        legacy = ssl.create_default_context(cafile=str(ca))
        legacy.maximum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection((host, port), timeout=5) as raw:
            legacy.wrap_socket(raw, server_hostname=host)
        results.append(("tls12_refused", False, "TLS 1.2 connected"))
    except (ssl.SSLError, ConnectionError, OSError) as exc:
        results.append(("tls12_refused", True, type(exc).__name__))

    try:
        with socket.create_connection((host, port), timeout=5) as plain:
            plain.sendall(b"GET / HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n")
            try:
                data = plain.recv(256)
            except (ConnectionResetError, TimeoutError):
                data = b""
        ok = not data.startswith(b"HTTP/")
        results.append(("plaintext_refused", ok, "no HTTP response" if ok else "served HTTP"))
    except OSError as exc:
        results.append(("plaintext_refused", True, type(exc).__name__))

    try:
        status, body, _ = _request(
            base_url, ca, "/v1/assets/A-ENG-45/telemetry?signal=engine_speed"
        )
        ok = status == 401 and body == {"error": "unauthenticated"}
        results.append(("unauthenticated_401_uniform", ok, f"{status} {body}"))
    except Exception as exc:  # noqa: BLE001
        results.append(("unauthenticated_401_uniform", False, type(exc).__name__))

    try:
        status, body, _ = _request(base_url, ca, "/v1/does-not-exist")
        ok = status == 404 and body == {"error": "not_found"}
        results.append(("unknown_route_404_uniform", ok, f"{status} {body}"))
    except Exception as exc:  # noqa: BLE001
        results.append(("unknown_route_404_uniform", False, type(exc).__name__))

    try:
        status, body, _ = _request(base_url, ca, "/v1/auth/register")
        ok = status == 404 and body == {"error": "not_found"}
        results.append(("no_registration_route", ok, f"{status} {body}"))
    except Exception as exc:  # noqa: BLE001
        results.append(("no_registration_route", False, type(exc).__name__))

    try:
        status, schema, _ = _request(base_url, ca, "/v1/openapi.json")
        paths = schema.get("paths", {}) if isinstance(schema, dict) else {}
        ok = status == 200 and all("register" not in path for path in paths)
        results.append(("openapi_has_no_register", ok, f"{status}; {len(paths)} paths"))
    except Exception as exc:  # noqa: BLE001
        results.append(("openapi_has_no_register", False, type(exc).__name__))

    return results


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("base_url")
    parser.add_argument("ca", type=Path)
    args = parser.parse_args()
    results = run(args.base_url, args.ca)
    for name, passed, detail in results:
        print(f"{'PASS' if passed else 'FAIL'} {name}: {detail}")
    passed = sum(item[1] for item in results)
    print(f"PASS {passed}/{len(results)}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
