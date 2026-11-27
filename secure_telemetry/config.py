"""Startup configuration checks: fail closed on bad key files.

The three secret files (TLS private key, ``K_db``, ``K_row``) must exist, be
distinct, and (on POSIX) be private to their owner. Errors name the *role*
of the file, never its path or contents.
"""

import hmac
import logging
import os
from collections.abc import Mapping
from itertools import combinations
from pathlib import Path

logger = logging.getLogger(__name__)

_NOTICE_EMITTED = False


class ConfigError(ValueError):
    """A startup setting is unusable; the message names the setting."""


def check_key_files(files: Mapping[str, Path]) -> None:
    """Validate role-named key files, raising :class:`ConfigError` on failure.

    ``files`` maps a role name (e.g. ``"tls_private_key"``, ``"db_key"``,
    ``"row_key"``) to the path configured for it. The checks run in order:
    every file must exist, no two roles may share a path, and on POSIX each
    file must not be readable by group or others.
    """
    resolved: dict[str, Path] = {}
    for role, path in files.items():
        candidate = Path(path)
        if not candidate.is_file():
            raise ConfigError(f"{role} file is missing")
        resolved[role] = candidate.resolve()

    for role_a, role_b in combinations(files, 2):
        a, b = resolved[role_a], resolved[role_b]
        same_inode = (a.stat().st_dev, a.stat().st_ino) == (b.stat().st_dev, b.stat().st_ino)
        if a == b or same_inode:  # same path, symlink or hard link
            raise ConfigError(f"{role_a} and {role_b} must be different files")
        if hmac.compare_digest(a.read_bytes(), b.read_bytes()):  # a byte copy of one key
            raise ConfigError(f"{role_a} and {role_b} must hold different keys")

    if os.name == "nt":
        _warn_once()
        return

    for role, candidate in resolved.items():
        if candidate.stat().st_mode & 0o077:
            raise ConfigError(
                f"{role} file must not be readable by group or others (chmod 600)"
            )


def _warn_once() -> None:
    global _NOTICE_EMITTED
    if not _NOTICE_EMITTED:
        logger.warning("skipping key-file permission checks on Windows")
        _NOTICE_EMITTED = True
