"""Replays TLC's counterexample (models/traces/TelemetryPolicy_bug_counterexample.txt)
against the real code: a grant made in epoch 1 must not survive the transfer
to epoch 2, and even if such a grant row existed it must authorize nothing.
"""

from __future__ import annotations

import pytest

from secure_telemetry.model import Action, GrantView, Mode, Subject
from secure_telemetry.ownership import (
    accept_transfer,
    create_grant,
    load_decision_inputs,
    offer_transfer,
)
from secure_telemetry.pdp import decide
from tests.unit.test_ownership import ASSET, T0, _enrolled, person, world  # noqa: F401


@pytest.mark.regression
def test_reg_tlc_stale_grant_does_not_survive_transfer(world) -> None:  # noqa: F811
    conn, ids = _enrolled(world)  # state 3: alice (owner) enrolls the asset, epoch 1
    create_grant(conn, person(ids["owner"]), ASSET, "service", {"engine_speed"},
                 {Mode.STORED}, T0 + 3600, T0)  # state 5: grant at epoch 1
    tid = offer_transfer(conn, person(ids["owner"]), ASSET, "buyer", T0 + 1)  # state 7
    accept_transfer(conn, person(ids["buyer"], T0 + 2), tid, T0 + 2)  # state 9: epoch 2
    asset, grants = load_decision_inputs(conn, ASSET, person(ids["service"], T0 + 3))
    assert asset is not None and asset.epoch == 2
    assert grants == []  # the epoch-1 grant was deleted in the accept transaction
    stale = GrantView(ASSET, ids["service"], frozenset({"engine_speed"}),
                      frozenset({Mode.STORED}), T0, T0 + 3600, 1)
    d = decide(Subject("person", ids["service"], None, T0 + 3), Action.READ_STORED,
               asset, [stale], T0 + 3, signal="engine_speed")
    assert not d.allow and d.reason == "no_grant"
