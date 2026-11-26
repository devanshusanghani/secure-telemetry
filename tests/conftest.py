"""Shared pytest fixtures: a throwaway PKI for TLS and config tests."""

from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.helpers.pki import make_ca, make_leaf


@dataclass(frozen=True)
class PKI:
    """A small in-memory PKI written to disk.

    The ``*_obj`` fields carry the cryptography objects so tests can inspect
    them; every other field is a ``Path`` on disk.
    """

    ca_cert: Path
    ca_key_obj: object
    ca_obj: object
    server_cert: Path
    server_key: Path
    client_cert: Path
    client_key: Path
    other_ca_cert: Path


@pytest.fixture
def pki(tmp_path: Path) -> PKI:
    ca_obj, ca_key_obj, ca_cert, _ = make_ca(tmp_path, "test-ca")
    server_cert, server_key = make_leaf(ca_obj, ca_key_obj, tmp_path, "server", server=True)
    client_cert, client_key = make_leaf(ca_obj, ca_key_obj, tmp_path, "client", server=False)
    _, _, other_ca_cert, _ = make_ca(tmp_path, "other-ca")
    return PKI(
        ca_cert=ca_cert,
        ca_key_obj=ca_key_obj,
        ca_obj=ca_obj,
        server_cert=server_cert,
        server_key=server_key,
        client_cert=client_cert,
        client_key=client_key,
        other_ca_cert=other_ca_cert,
    )
