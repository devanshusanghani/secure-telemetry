"""Issue a server or gateway (client) certificate from the private CA.

    python deploy/pki/make_leaf.py --ca ~/st-secrets/ca --name server --kind server --out DIR
    python deploy/pki/make_leaf.py --ca ~/st-secrets/ca --name gw-A-ENG-45 --kind gateway --out DIR

Server certificates always carry daily-server's DNS name plus the loopback and
subnet addresses the services bind to, so clients never need to turn hostname
checking off. Prints the certificate's SHA-256 fingerprint for the policy file.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import new_key, refuse_existing, write_key  # noqa: E402

SERVER_DNS = ["daily-server.research.colostate.edu", "localhost"]
SERVER_IPS = ["127.0.0.1", "192.168.1.1"]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ca", type=Path, required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--kind", choices=("server", "gateway", "client"), required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--days", type=int, default=90)
    a = ap.parse_args()
    ca_cert = x509.load_pem_x509_certificate((a.ca / "ca.pem").read_bytes())
    ca_key = serialization.load_pem_private_key((a.ca / "ca-key.pem").read_bytes(), password=None)
    a.out.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = a.out / f"{a.name}.pem", a.out / f"{a.name}-key.pem"
    refuse_existing(cert_path, key_path)

    key = new_key()
    now = dt.datetime.now(dt.timezone.utc)
    server = a.kind == "server"
    san: list[x509.GeneralName] = (
        [x509.DNSName(d) for d in SERVER_DNS]
        + [x509.IPAddress(ipaddress.ip_address(i)) for i in SERVER_IPS]
        if server
        else [x509.UniformResourceIdentifier(f"urn:secure-telemetry:{a.kind}:{a.name}")]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, a.name)]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=a.days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, True, False, False, False, False),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]
            ),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )  # type: ignore[arg-type]
        .sign(ca_key, hashes.SHA256())  # type: ignore[arg-type]
    )
    write_key(key, key_path)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    print(f"certificate: {cert_path}\nkey (0600): {key_path}\nsha256 fingerprint: {fp}")


if __name__ == "__main__":
    main()
