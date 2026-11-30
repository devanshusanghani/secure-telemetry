"""Regression test for defect D3: a sealed sample row could be re-bound.

The old envelope authenticated only the constant prefix, so a row copied into
another asset or epoch still opened: tampering through the SQL layer was
undetected.  The fix binds the sample to ``asset_id | epoch | signal | seq |
capture_ts`` through the AES-GCM AAD, so moving a row to a different asset,
epoch or sequence makes decryption fail with ``InvalidTag``.

Each test below seals one sample honestly, then attempts to open it as a
:class:`SampleRow` with one field changed.  ``SampleCipher.open`` must raise
``cryptography.exceptions.InvalidTag`` -- a wrong-field row is never accepted.
"""

from __future__ import annotations

import secrets
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

from secure_telemetry.storage import Sample, SampleCipher, SampleRow, aad_for

_ASSET = "A-ENG-45"
_OTHER_ASSET = "A-BRK-51"


@pytest.fixture
def cipher(tmp_path: Path) -> SampleCipher:
    key_file = tmp_path / "k_row.bin"
    key_file.write_bytes(secrets.token_bytes(32))
    key_file.chmod(0o600)
    return SampleCipher(key_file)


def _sealed_row(cipher: SampleCipher) -> SampleRow:
    sample = Sample(_ASSET, 0, "S1", 7, 1000.0, 1200.0)
    envelope = cipher.seal(sample)
    return SampleRow(
        sample.asset_id, sample.epoch, sample.signal, sample.seq, sample.capture_ts, envelope
    )


def _rebound(row: SampleRow, **changes: object) -> SampleRow:
    """Return a copy of ``row`` with the named fields replaced."""
    fields = {f: getattr(row, f) for f in SampleRow.__dataclass_fields__}
    fields.update(changes)
    return SampleRow(**fields)  # type: ignore[arg-type]


@pytest.mark.regression
def test_reg_d3_row_moved_to_other_asset_fails(cipher: SampleCipher) -> None:
    """A row moved to a different asset must not open (D3)."""
    moved = _rebound(_sealed_row(cipher), asset_id=_OTHER_ASSET)

    with pytest.raises(InvalidTag):
        cipher.open(moved)


@pytest.mark.regression
def test_reg_d3_row_moved_to_other_epoch_fails(cipher: SampleCipher) -> None:
    """A row moved to a different ownership epoch must not open (D3)."""
    row = _sealed_row(cipher)
    moved = _rebound(row, epoch=row.epoch + 1)

    with pytest.raises(InvalidTag):
        cipher.open(moved)


@pytest.mark.regression
def test_reg_d3_row_with_changed_seq_fails(cipher: SampleCipher) -> None:
    """A row whose sequence number was changed must not open (D3)."""
    row = _sealed_row(cipher)
    tampered = _rebound(row, seq=row.seq + 1)

    with pytest.raises(InvalidTag):
        cipher.open(tampered)


# --- Fable review batch 1, items 7 and 9 ----------------------------------


@pytest.mark.regression
def test_reg_d3_row_with_changed_signal_fails(cipher: SampleCipher) -> None:
    row = _sealed_row(cipher)
    with pytest.raises(InvalidTag):
        cipher.open(replace(row, signal="other_signal"))


@pytest.mark.regression
def test_reg_d3_row_with_changed_capture_ts_fails(cipher: SampleCipher) -> None:
    row = _sealed_row(cipher)
    with pytest.raises(InvalidTag):
        cipher.open(replace(row, capture_ts=row.capture_ts + 1.0))


@pytest.mark.regression
@pytest.mark.parametrize("asset_id,signal", [("A|7", "S1"), ("A", "1|S1"), ("", "S1"), ("A", "")])
def test_reg_d3_separator_or_empty_ids_rejected(asset_id, signal) -> None:
    with pytest.raises(ValueError):
        aad_for(asset_id, 1, signal, 5, 1000.0)
