"""Create the private CA for Secure Telemetry. Keep the CA key OFF the server.

python deploy/pki/make_ca.py --out ~/st-secrets/ca
"""

from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import new_key, refuse_existing, write_key  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--days", type=int, default=365)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True, mode=0o700)
    cert_path, key_path = a.out / "ca.pem", a.out / "ca-key.pem"
    refuse_existing(cert_path, key_path)
    key = new_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CANopy Security Telemetry CA")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=a.days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    write_key(key, key_path)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print(f"CA certificate: {cert_path}\nCA key (keep offline, 0600): {key_path}")


if __name__ == "__main__":
    main()
