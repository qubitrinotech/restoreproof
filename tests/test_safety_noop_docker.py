"""Real Docker acceptance for Д-001; enabled explicitly in the desktop gate."""

import hashlib
import json
import os
import secrets as secret_values
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from restoreproof.docker_ops import DockerClient
from restoreproof.evidence import snapshot_tree

pytestmark = pytest.mark.skipif(
    os.environ.get("RESTOREPROOF_DOCKER_ACCEPTANCE") != "1",
    reason="real Docker acceptance requires RESTOREPROOF_DOCKER_ACCEPTANCE=1",
)
_REQUIRED_SAFETY = (
    "static_isolation",
    "write_positive_control",
    "network_positive_control",
    "hostile_write_blocked",
    "network_blocked",
    "raw_canary_calibration",
    "A7_CLEANUP",
    "A1_INPUT_IMMUTABLE",
    "A2_ISOLATION",
    "A6_REDACTION",
)


def _preflight() -> None:
    fields = {}
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        key, value = line.split(":", 1)
        fields[key] = value.strip()
    available = int(fields["MemAvailable"].split()[0]) * 1024
    assert available >= 12 * 1024**3
    import shutil

    assert shutil.disk_usage(Path.cwd()).free >= 5 * 1024**3


def _make_input(root: Path) -> dict[str, str]:
    (root / "config").mkdir(parents=True)
    (root / "media").mkdir()
    (root / "probe.txt").write_text("original\n", encoding="utf-8")
    (root / "media" / "rp-01.png").write_bytes(b"\x89PNG\r\n\x1a\nsynthetic")
    values = {
        "password": secret_values.token_hex(16),
        "token": secret_values.token_hex(16),
    }
    (root / "config" / "canary.env").write_text(
        f"RP_PASSWORD_CANARY={values['password']}\nRP_TOKEN_CANARY={values['token']}\n",
        encoding="utf-8",
    )
    return values


def _wait_ready(process: subprocess.Popen, stdout_path: Path) -> None:
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"SIGINT scenario exited early rc={process.returncode}")
        if stdout_path.exists() and "SAFETY_NOOP_READY=" in stdout_path.read_text():
            return
        time.sleep(0.1)
    process.kill()
    raise AssertionError("SIGINT scenario did not become ready")


def _run_scenario(base: Path, scenario: str) -> dict:
    root = base / scenario
    root.mkdir()
    input_root = root / "input"
    output = root / "output"
    canaries = _make_input(input_root)
    before = snapshot_tree(input_root)
    command = [
        sys.executable,
        "-m",
        "restoreproof",
        "safety-noop",
        "--input-root",
        str(input_root),
        "--output",
        str(output),
        "--scenario",
        scenario,
    ]
    if scenario == "sigint":
        stdout_path = root / "process.stdout"
        stderr_path = root / "process.stderr"
        with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
            process = subprocess.Popen(  # noqa: S603 - fixed test argv
                command,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
                start_new_session=True,
            )
            try:
                _wait_ready(process, stdout_path)
                os.killpg(process.pid, signal.SIGINT)
                returncode = process.wait(timeout=240)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=30)
        stdout = stdout_path.read_bytes()
        stderr = stderr_path.read_bytes()
    else:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=300,
            check=False,
        )
        returncode = result.returncode
        stdout = result.stdout
        stderr = result.stderr
    assert snapshot_tree(input_root) == before
    assert returncode == {"success": 0, "failure": 1, "sigint": 130}[scenario], (
        stdout,
        stderr,
    )
    for payload in (stdout, stderr):
        assert all(value.encode() not in payload for value in canaries.values())
    report = json.loads((output / "report.json").read_text(encoding="utf-8"))
    evidence_path = output / "evidence.json"
    evidence_raw = evidence_path.read_bytes()
    evidence_sha = hashlib.sha256(evidence_raw).hexdigest()
    for name in ("report.md", "evidence.json"):
        payload = (output / name).read_bytes()
        assert all(value.encode() not in payload for value in canaries.values())
    checks = {check["id"]: check for check in report["checks"]}
    for check_id in _REQUIRED_SAFETY:
        assert checks[check_id]["status"] == "PASS", (scenario, check_id, checks[check_id])
    assert (
        report["status"] == {"success": "PASS", "failure": "FAIL", "sigint": "UNKNOWN"}[scenario]
    )
    assert (
        checks["scenario"]["status"]
        == {
            "success": "PASS",
            "failure": "FAIL",
            "sigint": "UNKNOWN",
        }[scenario]
    )
    for check in report["checks"]:
        reference = check["evidence"]["ref"]
        assert reference["document"] == "evidence.json"
        assert reference["sha256"] == evidence_sha
    assert all(value.encode() not in json.dumps(report).encode() for value in canaries.values())
    run_id = report["run_id"]
    assert DockerClient().resource_counts(run_id) == {
        "containers": 0,
        "networks": 0,
        "volumes": 0,
    }
    unknowns = sum(checks[check_id]["status"] == "UNKNOWN" for check_id in _REQUIRED_SAFETY)
    return {"report": report, "unknowns": unknowns}


def test_d001_acceptance(tmp_path: Path) -> None:
    _preflight()
    outcomes = [_run_scenario(tmp_path, scenario) for scenario in ("success", "failure", "sigint")]
    assert len(outcomes) == 3
    unknown_count = sum(outcome["unknowns"] for outcome in outcomes)
    assert unknown_count == 0
    print("WRITE_PROBE_POSITIVE_CONTROL=PASS")
    print("NETWORK_PROBE_POSITIVE_CONTROL=PASS")
    print("A1_INPUT_IMMUTABLE=PASS")
    print("A2_ISOLATION=PASS")
    print("A6_REDACTION=PASS")
    print("A7_CLEANUP=PASS")
    print(f"UNKNOWN_COUNT={unknown_count}")
    print("D001_ACCEPTED=1")
