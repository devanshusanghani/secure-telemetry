"""Machine identities: client-certificate fingerprint -> allowed actions + bound asset.

Extends Daniel Way's deny-by-default fingerprint allowlist (b4a1617). A
certificate signed by the trusted CA proves only *who* the machine is; this
file decides *what* it may do. A publisher is bound to exactly one asset, so a
gateway's certificate can never publish for another vehicle (Ziv lesson: no
fleet-wide credentials).

Format::

    {"clients": {"<64 lowercase hex sha256>": {"actions": ["publish", "health"],
                                               "asset": "A-ENG-45"}}}
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

_FINGERPRINT = re.compile(r"[0-9a-f]{64}\Z")
_ASSET = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
ACTIONS = frozenset({"publish", "health"})


@dataclass(frozen=True)
class MachineIdentity:
    fingerprint: str
    actions: frozenset[str]
    asset: str | None


class AccessPolicy:
    def __init__(self, identities: dict[str, MachineIdentity]) -> None:
        self._identities = identities

    @classmethod
    def load(cls, path: Path) -> AccessPolicy:
        try:
            document = json.loads(Path(path).read_text(encoding="utf-8"))
        except json.JSONDecodeError as error:
            raise ValueError("access policy must be valid JSON") from error
        if not isinstance(document, dict) or set(document) != {"clients"}:
            raise ValueError("access policy must contain only a clients object")
        clients = document["clients"]
        if not isinstance(clients, dict):
            raise ValueError("access policy clients must be an object")

        identities: dict[str, MachineIdentity] = {}
        for fp, entry in clients.items():
            if not isinstance(fp, str) or not _FINGERPRINT.fullmatch(fp):
                raise ValueError("client keys must be lowercase SHA-256 fingerprints")
            if not isinstance(entry, dict) or not set(entry) <= {"actions", "asset"}:
                raise ValueError("each client must be an object with actions and optional asset")
            actions = entry.get("actions")
            if (
                not isinstance(actions, list)
                or not actions
                or any(not isinstance(a, str) for a in actions)
                or len(set(actions)) != len(actions)
                or not set(actions) <= ACTIONS
            ):
                raise ValueError("each client needs a non-empty list of unique supported actions")
            asset = entry.get("asset")
            if asset is not None and (not isinstance(asset, str) or not _ASSET.fullmatch(asset)):
                raise ValueError("asset must match [A-Za-z0-9_.-]{1,64}")
            if "publish" in actions and asset is None:
                raise ValueError("a publishing client must be bound to exactly one asset")
            identities[fp] = MachineIdentity(fp, frozenset(actions), asset)
        return cls(identities)

    def identity_for_fingerprint(self, fp: str) -> MachineIdentity | None:
        return self._identities.get(fp)

    def identity(self, certificate_der: bytes | None) -> MachineIdentity | None:
        if not certificate_der:
            return None
        return self._identities.get(hashlib.sha256(certificate_der).hexdigest())

    def allows(self, certificate_der: bytes | None, action: str) -> bool:
        ident = self.identity(certificate_der)
        return ident is not None and action in ident.actions
