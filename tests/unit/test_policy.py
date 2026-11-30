"""Machine-identity policy: certificate fingerprint -> actions + bound asset."""

from __future__ import annotations

import json

import pytest

from secure_telemetry.policy import AccessPolicy

FP = "a" * 64


def write(tmp_path, doc) -> object:
    p = tmp_path / "policy.json"
    p.write_text(json.dumps(doc) if not isinstance(doc, str) else doc, encoding="utf-8")
    return p


@pytest.mark.unit
def test_identity_binds_actions_and_asset(tmp_path) -> None:
    pol = AccessPolicy.load(write(tmp_path, {"clients": {FP: {"actions": ["publish"], "asset": "A-ENG-45"}}}))
    ident = pol.identity_for_fingerprint(FP)
    assert ident is not None and ident.asset == "A-ENG-45" and ident.actions == frozenset({"publish"})
    assert pol.identity_for_fingerprint("b" * 64) is None


@pytest.mark.unit
@pytest.mark.parametrize("doc", [
    "{not json",
    {"clients": {FP: {"actions": ["publish"]}}},              # publish needs an asset
    {"clients": {FP: {"actions": ["read"], "asset": "A-1"}}},   # unknown action
    {"clients": {"ABC": {"actions": ["health"]}}},              # bad fingerprint
    {"clients": {FP: {"actions": [], "asset": "A-1"}}},         # empty actions
    {"clients": {FP: {"actions": ["publish"], "asset": "A|1"}}},  # bad asset id
    {"clients": {}, "extra": 1},
    {"clients": {FP: ["publish"]}},                             # old list format
])
def test_invalid_policy_fails_startup(tmp_path, doc) -> None:
    with pytest.raises(ValueError):
        AccessPolicy.load(write(tmp_path, doc))
