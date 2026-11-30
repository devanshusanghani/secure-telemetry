import os
import re
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[2]
WALKTHROUGH = ROOT / "tools" / "demo_walkthrough.sh"
STEPS = ROOT / "tools" / "demo_steps.txt"
DEMO_ENV = ROOT / "tools" / "demo_env.sh"
TRACE_FIXTURE = ROOT / "tests" / "fixtures" / "curl_verbose_sample.txt"


@pytest.fixture
def stub_env(tmp_path):
    path = tmp_path / "demo_env.sh"
    path.write_text(
        """API=https://127.0.0.1:9/v1
CA=/dev/null
SIG=signal=engine_speed
NA=0
login() { printf 'TOKEN-SECRET-%s' "$1"; }
call() { echo "{\\"ok\\":true}  [HTTP ${STUB_CODE:-200}]"; }
me() { call; }
access() { call; }
accept() { call; }
reauth() { echo "{}  [HTTP 204]"; }
offer() { echo 7; }
invite() { printf 'INVITE-SECRET'; }
redeem() { echo "redeem ok"; }
enrollment_code() { printf 'ENROLL-SECRET'; }
gateway_health() { echo "health mitm_dropped=3"; }
curl() { echo "{}  [HTTP ${STUB_CODE:-200}]"; }
openssl() { echo "Protocol  : TLSv1.3"; }
""",
        encoding="utf-8",
    )
    return path


def run_walkthrough(*args, env_overrides=None):
    env = os.environ.copy()
    env.update(env_overrides or {})
    return subprocess.run(
        ["bash", str(WALKTHROUGH), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )


def command_lines():
    return [
        line
        for line in STEPS.read_text(encoding="utf-8").splitlines()
        if line.strip()
        and not line.lstrip().startswith("#")
        and not line.lstrip().startswith("@")
    ]


def test_list_prints_every_step_without_a_stack():
    result = run_walkthrough("--list")

    assert result.returncode == 0
    numbered_lines = [line for line in result.stdout.splitlines() if re.match(r"^\d+\. ", line)]
    assert any(line.startswith("1. [§1") for line in numbered_lines)
    assert any("§6b" in line and "buyer1" in line for line in numbered_lines)
    assert len(numbered_lines) == len(command_lines())


def test_every_step_command_is_valid_bash():
    for command in command_lines():
        result = subprocess.run(
            ["bash", "-n", "-c", command],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, f"invalid bash: {command}\n{result.stderr}"


def test_auto_run_shows_commands_literally_and_hides_tokens(stub_env):
    result = run_walkthrough(
        "--auto",
        env_overrides={"DEMO_ENV_FILE": str(stub_env)},
    )
    output = result.stdout + result.stderr

    assert '$ call $OWNER POST /assets/A-S01/enroll "{\\"code\\":\\"$CODE\\"}"' in output
    assert "$ DEALER=$(login dealer)" in output
    assert "TOKEN-SECRET" not in output
    assert "ENROLL-SECRET" not in output


def test_expected_codes_are_checked(stub_env):
    env = {"DEMO_ENV_FILE": str(stub_env)}
    result = run_walkthrough("--auto", env_overrides=env)

    assert "✔ as expected (HTTP 200)" in result.stdout
    assert "✘ expected HTTP 403, got 200" in result.stdout
    assert re.fullmatch(
        r"walkthrough: \d+ steps, \d+ as expected, \d+ differed, 0 skipped",
        result.stdout.rstrip().splitlines()[-1],
    )
    assert result.returncode == 1


def test_trace_keeps_the_handshake_and_drops_headers():
    fixture = TRACE_FIXTURE.read_text(encoding="utf-8")
    result = subprocess.run(
        ["bash", "-c", "source tools/demo_env.sh >/dev/null 2>&1; _trace"],
        cwd=ROOT,
        input=fixture,
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert result.returncode == 0
    for expected in (
        "TLS 1.3 → Client hello",
        "TLS 1.3 ← Server hello",
        "TLS 1.3 ← Certificate",
        "TLS 1.3 → Finished",
        "encrypted with TLSv1.3 / TLS_AES_256_GCM_SHA384",
        "server certificate: CN=server",
        "certificate verified against our CA",
        "→ GET /v1/me (inside TLS)",
        "← HTTP 401 Unauthorized",
    ):
        assert expected in result.stdout
    for forbidden in (
        "FAKE-TOKEN-FOR-TEST",
        "User-Agent",
        "content-length",
        "bytes data",
        "CAfile",
    ):
        assert forbidden not in result.stdout


def test_call_uses_the_trace_only_when_asked():
    source = DEMO_ENV.read_text(encoding="utf-8")

    assert re.search(r"^_curl\s*\(\)\s*\{", source, re.MULTILINE)
    for function_name in ("call", "post_json"):
        match = re.search(
            rf"^{function_name}\s*\(\)\s*\{{(?P<body>.*?)^\}}",
            source,
            re.MULTILINE | re.DOTALL,
        )
        assert match, f"missing {function_name} function"
        body = match.group("body")
        assert "_curl" in body
        assert "curl -s" not in body


def test_each_step_is_shown_before_the_prompt(stub_env: Path) -> None:
    """Without --auto the presenter sees the step, then chooses (review: Fable). With no
    terminal the prompt reads stdin; "q" stops before anything runs."""
    env = os.environ.copy()
    env["DEMO_ENV_FILE"] = str(stub_env)
    result = subprocess.run(
        ["setsid", "bash", str(WALKTHROUGH)],
        cwd=ROOT, input="q\n", capture_output=True, text=True, timeout=60, env=env,
    )
    out = result.stdout
    assert "Step 1/" in out and "$ echo | openssl s_client" in out
    assert "walkthrough:" in out and ", 0 as expected" in out


def test_crlf_steps_file_still_matches(stub_env: Path, tmp_path: Path) -> None:
    """A steps file with Windows line endings (repo on D:) still compares codes."""
    steps = tmp_path / "steps.txt"
    steps.write_bytes(b"### A\r\n@ say s\r\n@ expect 200\r\ncall x\r\n")
    result = run_walkthrough(
        "--auto",
        env_overrides={"DEMO_ENV_FILE": str(stub_env), "DEMO_STEPS_FILE": str(steps)},
    )
    assert "✔ as expected (HTTP 200)" in result.stdout
    assert result.returncode == 0


def test_from_beyond_the_last_step_is_refused(stub_env: Path) -> None:
    result = run_walkthrough("--auto", "--from", "999",
                             env_overrides={"DEMO_ENV_FILE": str(stub_env)})
    assert result.returncode == 2
