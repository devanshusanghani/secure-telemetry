import hashlib
import json
import re
from pathlib import Path


_FINGERPRINT_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
_ACTIONS = frozenset({"read", "publish", "health", "admin"})


class AccessPolicy:
    def __init__(self, client_actions: dict[str, frozenset[str]]) -> None:
        self._client_actions = client_actions

    @classmethod
    def load(cls, path: Path) -> "AccessPolicy":
        try:
            document = json.loads(Path(path).read_text(encoding="utf-8"))
        except json.JSONDecodeError as error:
            raise ValueError("access policy must be valid JSON") from error

        if not isinstance(document, dict) or set(document) != {"clients"}:
            raise ValueError("access policy must contain only a clients object")
        clients = document["clients"]
        if not isinstance(clients, dict):
            raise ValueError("access policy clients must be an object")

        client_actions: dict[str, frozenset[str]] = {}
        for fingerprint, actions in clients.items():
            if not isinstance(fingerprint, str) or not _FINGERPRINT_PATTERN.fullmatch(
                fingerprint
            ):
                raise ValueError("client keys must be lowercase SHA-256 fingerprints")
            if (
                not isinstance(actions, list)
                or not actions
                or any(not isinstance(action, str) for action in actions)
                or len(set(actions)) != len(actions)
                or not set(actions).issubset(_ACTIONS)
            ):
                raise ValueError(
                    "each client must have a non-empty list of unique supported actions"
                )
            client_actions[fingerprint] = frozenset(actions)

        return cls(client_actions)

    def allows(self, certificate_der: bytes | None, action: str) -> bool:
        if certificate_der is None or action not in _ACTIONS:
            return False
        fingerprint = hashlib.sha256(certificate_der).hexdigest()
        return action in self._client_actions.get(fingerprint, frozenset())
