"""tools/demo_env.sh: --local keeps both factors in a file, so it must only ever talk
to the local stack. Pointing it elsewhere with ST_API or ST_CA is refused (review: Sol)."""

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.unit


def _source(args: str, env_extra: dict[str, str], tmp_path: Path) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k not in ("ST_API", "ST_CA")}
    env.update({"ST_LOCAL": str(tmp_path / "st-local"), **env_extra})
    script = f'source tools/demo_env.sh {args}; echo "rc=$?"; echo "api=$API"'
    return subprocess.run(  # noqa: S603 - fixed argv
        ["bash", "-c", script], cwd=ROOT, env=env, capture_output=True, text=True, timeout=30
    )


@pytest.mark.parametrize("var", ["ST_API", "ST_CA"])
def test_local_mode_refuses_a_redirect(var: str, tmp_path: Path) -> None:
    done = _source("--local", {var: "https://daily-server.example/v1"}, tmp_path)
    assert "rc=0" not in done.stdout
    assert var in done.stderr


def test_server_mode_honours_st_api(tmp_path: Path) -> None:
    done = _source("", {"ST_API": "https://127.0.0.1:9443/v1"}, tmp_path)
    assert "rc=0" in done.stdout
    assert "api=https://127.0.0.1:9443/v1" in done.stdout
