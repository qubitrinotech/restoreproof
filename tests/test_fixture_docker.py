"""Real Immich fixture acceptance for Д-002; never performs a restore."""

import gzip
import hashlib
import json
import os
import secrets as secret_values
import signal
import subprocess
import tarfile
import time
from pathlib import Path

import pytest

from restoreproof.contract import EXPECTED_SUPPORT
from restoreproof.docker_ops import DockerClient

pytestmark = pytest.mark.skipif(
    os.environ.get("RESTOREPROOF_FIXTURE_ACCEPTANCE") != "1",
    reason="real Immich fixture acceptance requires RESTOREPROOF_FIXTURE_ACCEPTANCE=1",
)


class SecretValues(dict):
    def __repr__(self) -> str:
        return "<redacted>"


_REQUIRED_CHECKS = (
    "environment_compatible",
    "resource_observations",
    "official_compose",
    "immich_source",
    "image_pins",
    "compose_isolation",
    "database_available_pins",
    "database_installed_pins",
    "source_semantics",
    "fixture_generation",
    "fixture_cleanup",
)


def _run_command(command: list[str], cwd: Path, timeout: int = 300) -> None:
    result = subprocess.run(
        command,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    assert result.returncode == 0, f"command failed with rc={result.returncode}: {command[0]}"


def _wait_process(process: subprocess.Popen, stdout_path: Path, stderr_path: Path) -> int:
    deadline = time.monotonic() + 1800
    while time.monotonic() < deadline:
        returncode = process.poll()
        if returncode is not None:
            return returncode
        time.sleep(0.2)
    os.killpg(process.pid, signal.SIGINT)
    try:
        returncode = process.wait(timeout=120)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=30)
        raise AssertionError("fixture process ignored SIGINT and was killed") from None
    raise AssertionError(f"fixture process exceeded 30 minutes; rc={returncode}")


def _run_clean_fixture(base: Path, name: str, credentials: dict[str, str]) -> dict:
    root = base / name
    root.mkdir()
    archive = root / "source.tar"
    source_repo = Path(__file__).parents[1]
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=source_repo,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    _run_command(["git", "archive", "--format=tar", f"--output={archive}", "HEAD"], source_repo)
    checkout = root / "checkout"
    checkout.mkdir()
    with tarfile.open(archive) as source:
        source.extractall(checkout, filter="data")
    _run_command(["uv", "sync", "--frozen"], checkout)
    output = root / "output"
    stdout_path = root / "process.stdout"
    stderr_path = root / "process.stderr"
    command = [
        str(checkout / ".venv" / "bin" / "python"),
        "-m",
        "restoreproof",
        "fixture-create",
        "--contract",
        str(checkout / "fixtures" / "synthetic-immich-v1" / "recovery-contract.json"),
        "--output",
        str(output),
    ]
    environment = SecretValues(os.environ)
    environment.update(credentials)
    environment["PYTHONHASHSEED"] = "0"
    with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
        process = subprocess.Popen(
            command,
            cwd=checkout,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
        )
        del environment
        try:
            returncode = _wait_process(process, stdout_path, stderr_path)
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=30)
    raw_process_output = stdout_path.read_bytes() + stderr_path.read_bytes()
    for value in credentials.values():
        assert value.encode() not in raw_process_output
    assert returncode == 0, f"fixture-create failed rc={returncode}; inspect {root}"
    summary = json.loads((output / "fixture.json").read_text(encoding="utf-8"))
    evidence = json.loads((output / "evidence.json").read_text(encoding="utf-8"))
    for payload in (raw_process_output, (output / "evidence.json").read_bytes()):
        for value in credentials.values():
            assert value.encode() not in payload
    assert summary["status"] == "PASS"
    assert summary["unknown_count"] == 0
    assert summary["real_immich_restore_performed"] is False
    assert evidence["real_immich_restore_performed"] is False
    checks = {check["id"]: check for check in evidence["checks"]}
    for check_id in _REQUIRED_CHECKS:
        assert checks[check_id]["status"] == "PASS", f"{check_id} is not PASS in {root}"
    environment_check = checks["environment_compatible"]
    assert environment_check["observed"]["measured"] == {
        "platform": "linux/amd64",
        "docker_client": "29.10.1",
        "docker_server": "29.10.1",
        "compose": "v5.8.1",
        "storage_driver": "overlayfs",
    }
    assert all(environment_check["observed"]["host"].values())
    assert checks["resource_observations"]["observed"]["memory_available_bytes"] > 0
    assert checks["resource_observations"]["observed"]["disk_free_bytes"] > 0
    compose = checks["official_compose"]["observed"]
    assert compose["release_sha256"] == EXPECTED_SUPPORT["compose_sha256"]
    assert compose["tag_sha256"] == EXPECTED_SUPPORT["compose_sha256"]
    assert compose["release_equals_tag"] is True
    source = checks["immich_source"]["observed"]
    assert source["immich_source_commit"] == EXPECTED_SUPPORT["immich_source_commit"]
    for image in checks["image_pins"]["observed"].values():
        assert image["digest_matches"] is True
        assert image["platform_matches"] is True
    assert DockerClient().resource_counts(summary["run_id"]) == {
        "containers": 0,
        "networks": 0,
        "volumes": 0,
    }
    dump = output / summary["dump"]["path"]
    dump_bytes = dump.read_bytes()
    assert hashlib.sha256(dump_bytes).hexdigest() == summary["dump"]["sha256"]
    with gzip.open(dump, "rb") as stream:
        assert b"PostgreSQL database dump" in stream.read(4096)
    contract = json.loads(
        (checkout / "fixtures" / "synthetic-immich-v1" / "recovery-contract.json").read_text()
    )
    expected_assets = {asset["alias"]: asset for asset in contract["expected"]["assets"]}
    assert len(summary["assets"]) == 8
    media_hashes = {}
    for asset in summary["assets"]:
        expected = expected_assets[asset["alias"]]
        assert asset["sha256"] == expected["sha256"]
        assert asset["byte_size"] == expected["byte_size"]
        media = output / "media" / asset["relative_path"]
        assert media.stat().st_uid == os.getuid()
        payload = media.read_bytes()
        assert hashlib.sha256(payload).hexdigest() == expected["sha256"]
        assert len(payload) == expected["byte_size"]
        media_hashes[asset["alias"]] = asset["sha256"]
    return {
        "head": head,
        "summary": summary,
        "media_hashes": media_hashes,
        "root": root,
    }


def test_d002_clean_reproduction(tmp_path: Path) -> None:
    credentials = SecretValues(
        {
            "RESTOREPROOF_FIXTURE_OWNER_PASSWORD": secret_values.token_hex(16),
            "RESTOREPROOF_FIXTURE_VIEWER_PASSWORD": secret_values.token_hex(16),
            "RESTOREPROOF_FIXTURE_DB_PASSWORD": secret_values.token_hex(16),
        }
    )
    first = _run_clean_fixture(tmp_path, "first", credentials)
    second = _run_clean_fixture(tmp_path, "second", credentials)
    assert first["head"] == second["head"]
    assert first["summary"]["contract_sha256"] == second["summary"]["contract_sha256"]
    assert first["summary"]["semantic_sha256"] == second["summary"]["semantic_sha256"]
    assert first["media_hashes"] == second["media_hashes"]
    assert first["summary"]["run_id"] != second["summary"]["run_id"]
    print(f"FIXTURE_SOURCE_HEAD={first['head']}")
    print(f"FIXTURE_SEMANTIC_SHA256={first['summary']['semantic_sha256']}")
    print("FIXTURE_MEDIA_HASHES_MATCH=1")
    print("FIXTURE_REPRODUCTION_OK=1")
    print("UNKNOWN_COUNT=0")
    print("REAL_IMMICH_RESTORE_PERFORMED=0")
    print("D002_ACCEPTED=1")
