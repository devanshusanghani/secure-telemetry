"""Property test: random histories, including attacker moves, keep the
invariants that models/TelemetryPolicy.tla states.

A tiny reference state machine changes only when decide() allows an operation,
exactly as the real ownership service will. After every step the invariants
are checked against what decide() actually allowed.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from secure_telemetry.model import Action, AssetState, GrantView, Mode, OfferView, Subject
from secure_telemetry.pdp import decide

USERS = (1, 2, 3)
ASSETS = ("A", "B")
SIGNALS = ("S1", "S2", "S3", "S4", "S5")


@dataclass
class World:
    now: float = 1_000.0
    owner: dict[str, int | None] = field(default_factory=lambda: dict.fromkeys(ASSETS))
    epoch: dict[str, int] = field(default_factory=lambda: dict.fromkeys(ASSETS, 0))
    grants: dict[str, list[GrantView]] = field(default_factory=lambda: {a: [] for a in ASSETS})
    pending: dict[str, OfferView | None] = field(default_factory=lambda: dict.fromkeys(ASSETS))
    retired: list[tuple[str, GrantView]] = field(default_factory=list)

    def state(self, asset: str) -> AssetState:
        return AssetState(asset, self.owner[asset], self.epoch[asset])


def who(uid: int, fresh: bool, now: float) -> Subject:
    return Subject("person", uid, None, now - (10.0 if fresh else 400.0))


op = st.one_of(
    st.tuples(st.just("enroll"), st.sampled_from(USERS), st.sampled_from(ASSETS), st.booleans()),
    st.tuples(
        st.just("grant"), st.sampled_from(USERS), st.sampled_from(ASSETS), st.booleans(),
        st.sampled_from(USERS), st.frozensets(st.sampled_from(SIGNALS), min_size=1),
        st.frozensets(st.sampled_from(list(Mode)), min_size=1),
    ),
    st.tuples(st.just("revoke"), st.sampled_from(USERS), st.sampled_from(ASSETS), st.booleans()),
    st.tuples(st.just("offer"), st.sampled_from(USERS), st.sampled_from(ASSETS), st.booleans(), st.sampled_from(USERS)),
    st.tuples(st.just("cancel"), st.sampled_from(USERS), st.sampled_from(ASSETS), st.booleans()),
    st.tuples(st.just("accept"), st.sampled_from(USERS), st.sampled_from(ASSETS), st.booleans()),
    st.tuples(st.just("takeover"), st.sampled_from(USERS), st.sampled_from(ASSETS), st.booleans()),
    st.tuples(
        st.just("read"), st.sampled_from(USERS), st.sampled_from(ASSETS), st.booleans(),
        st.sampled_from(SIGNALS), st.sampled_from(list(Mode)),
    ),
)


@pytest.mark.unit
@pytest.mark.fuzz
@settings(max_examples=300, deadline=None)
@given(st.lists(op, min_size=1, max_size=40))
def test_random_histories_hold_invariants(ops: list[tuple]) -> None:  # type: ignore[type-arg]
    w = World()
    # Seed every history with an owned asset and a pending offer so that
    # attacker accept/takeover moves always have a live target.
    prefix = [("enroll", 1, "A", True), ("grant", 1, "A", True, 3, frozenset({"S1"}),
              frozenset({Mode.STORED})), ("offer", 1, "A", True, 2)]
    for step in prefix + ops:
        kind, uid, asset, fresh = step[0], step[1], step[2], step[3]
        w.now += 1.0
        subject = who(uid, fresh, w.now)
        state = w.state(asset)
        grants = w.grants[asset]

        def ask(action: Action, fresh: bool = fresh, subject: Subject = subject,
                state: AssetState = state, grants: list[GrantView] = grants,
                **kw: object) -> bool:
            d = decide(subject, action, state, grants, w.now, **kw)  # type: ignore[arg-type]
            if d.allow and action in (Action.GRANT, Action.REVOKE, Action.OFFER,
                                      Action.CANCEL, Action.ACCEPT, Action.ENROLL):
                assert fresh, f"sensitive {action} allowed without fresh MFA"
            return d.allow

        if kind == "enroll" and ask(Action.ENROLL):
            w.owner[asset], w.epoch[asset] = uid, 1
        elif kind == "grant" and ask(Action.GRANT):
            g = GrantView(asset, step[4], step[5], step[6], w.now - 1, w.now + 1_000, w.epoch[asset])
            w.grants[asset].append(g)
        elif kind == "revoke" and w.grants[asset] and ask(Action.REVOKE):
            w.grants[asset].pop(0)
        elif kind == "offer" and w.pending[asset] is None and ask(Action.OFFER):
            w.pending[asset] = OfferView(asset, uid, step[4], w.epoch[asset], w.now + 500, "pending")
        elif kind == "cancel" and ask(Action.CANCEL):
            w.pending[asset] = None
        elif kind == "takeover":
            # Kia chain: a non-owner names themselves as buyer, then accepts.
            # transfer_to always comes from the stored offer (w.pending), as in
            # ownership.accept_transfer; the attacker cannot choose it.
            if uid != w.owner[asset] and ask(Action.OFFER):
                raise AssertionError("non-owner was allowed to create a transfer offer")
            pend = w.pending[asset]
            if pend is not None and uid != pend.to_id:
                assert not ask(Action.ACCEPT, offer=pend), "accept by someone not named"
        elif kind == "accept":
            pend = w.pending[asset]
            if ask(Action.ACCEPT, offer=pend):
                assert pend is not None and uid == pend.to_id, "accept by someone not named"
                w.retired += [(asset, g) for g in w.grants[asset]]
                w.owner[asset], w.epoch[asset] = uid, w.epoch[asset] + 1
                w.grants[asset], w.pending[asset] = [], None
        elif kind == "read":
            signal, mode = step[4], step[5]
            action = Action.READ_STORED if mode is Mode.STORED else Action.READ_LIVE
            if ask(action, signal=signal):
                covered = any(
                    g.grantee_id == uid and g.epoch == w.epoch[asset]
                    and signal in g.signals and mode in g.modes
                    for g in w.grants[asset]
                )
                assert uid == w.owner[asset] or covered, "read allowed without owner or grant"

        # Invariants after every step.
        for a in ASSETS:
            assert w.owner[a] is None or w.owner[a] in USERS
            for g in w.grants[a]:
                assert g.epoch == w.epoch[a]
        # No grant retired by a transfer authorizes anything any more.
        for a, g in w.retired:
            if g.grantee_id == w.owner[a]:
                continue  # the new owner reads as owner, not through the old grant
            for sig in g.signals:
                for m in g.modes:
                    act = Action.READ_STORED if m is Mode.STORED else Action.READ_LIVE
                    d = decide(Subject("person", g.grantee_id, None, w.now), act,
                               w.state(a), [g], w.now, signal=sig)
                    assert not d.allow, f"stale grant {g} still authorizes {act} {sig}"
        # A cancelled offer can never be accepted (replay of an old offer).
        for a in ASSETS:
            if w.owner[a] is not None:
                ghost = OfferView(a, w.owner[a], 2, w.epoch[a], w.now + 10, "cancelled")
                d = decide(Subject("person", 2, None, w.now), Action.ACCEPT, w.state(a), [], w.now, offer=ghost)
                assert not d.allow, "cancelled offer accepted"
