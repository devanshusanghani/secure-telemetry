"""TLS 1.3 only server and client contexts, plus certificate fingerprints.

Every listener and client in this system pins ``minimum_version`` and
``maximum_version`` to TLS 1.3. The server requires a client certificate
iff a client CA is supplied.
"""

import hashlib
import ssl
from pathlib import Path

from secure_telemetry.config import ConfigError


def server_context(cert: Path, key: Path, client_ca: Path | None) -> ssl.SSLContext:
    """Build a TLS 1.3 server context.

    ``client_ca`` enables mutual TLS (``CERT_REQUIRED``); without it the
    server accepts unauthenticated clients (``CERT_NONE``).
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    if client_ca is None:
        context.verify_mode = ssl.CERT_NONE
    else:
        context.load_verify_locations(cafile=str(client_ca))
        context.verify_mode = ssl.CERT_REQUIRED
    try:
        context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    except ssl.SSLError as error:
        raise ConfigError(
            "TLS certificate and private key do not match or are unreadable"
        ) from error
    return context


def client_context(
    ca: Path, cert: Path | None = None, key: Path | None = None
) -> ssl.SSLContext:
    """Build a TLS 1.3 client context trusting ``ca``.

    A client certificate is presented when ``cert`` is given.
    """
    context = ssl.create_default_context(cafile=str(ca))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = True
    if cert is not None:
        context.load_cert_chain(certfile=str(cert), keyfile=None if key is None else str(key))
    return context


def fingerprint(der: bytes) -> str:
    """Lowercase SHA-256 hex fingerprint of a DER-encoded certificate.

    Must equal what ``secure_telemetry.policy`` computes for the same bytes.
    """
    return hashlib.sha256(der).hexdigest()
