"""Real synthetic Immich restore acceptance for Ф1.2/A3 and Ф1.3/A4–A7."""

import gzip
import hashlib
import json
import os
import secrets as secret_values
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

from restoreproof.contract import EXPECTED_SUPPORT
from restoreproof.docker_ops import DockerClient
from restoreproof.evidence import EvidenceUnavailable, assert_secrets_absent, snapshot_tree

RESTORE_ACCEPTANCE = pytest.mark.skipif(
    os.environ.get("RESTOREPROOF_RESTORE_ACCEPTANCE") != "1",
    reason="synthetic Immich restore requires RESTOREPROOF_RESTORE_ACCEPTANCE=1",
)

EXPECTED_SEMANTIC_SHA256 = "368a37d91fce33ed27d5326619f51fdd45c12f831ed11aa7347184376c936bc5"
_REQUIRED_PREFLIGHT_AND_LIFECYCLE = (
    "environment_compatible",
    "resource_observations",
    "official_compose",
    "immich_source",
    "image_pins",
    "schema_source",
    "compose_isolation",
    "database_available_pins",
    "database_installed_pins",
    "restore_execution",
    "restore_cleanup",
    "input_immutable",
    "restore_resources",
)
_EXPECTED_HEALTH = {"database": "healthy", "immich-server": "healthy"}


class SecretValues(dict):
    def __repr__(self) -> str:
        return "<redacted>"


@dataclass(repr=False)
class AcceptanceBase:
    root: Path
    source_repo: Path
    contract: Path
    fixture_output: Path
    fixture: dict
    credentials: dict[str, str]
    fixture_state: list[dict]


def _preflight() -> None:
    fields = {}
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        key, value = line.split(":", 1)
        fields[key] = value.strip()
    available = int(fields["MemAvailable"].split()[0]) * 1024
    assert available >= 12 * 1024**3
    assert shutil.disk_usage(Path.cwd()).free >= 5 * 1024**3


def _wait_process(process: subprocess.Popen, timeout: int) -> int:
    deadline = time.monotonic() + timeout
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
        raise AssertionError("restore acceptance process ignored SIGINT") from None
    raise AssertionError(f"restore acceptance process exceeded {timeout} seconds; rc={returncode}")


def _process_environment(credentials: dict[str, str]) -> SecretValues:
    environment = SecretValues(os.environ)
    environment.update(credentials)
    environment["PYTHONHASHSEED"] = "0"
    return environment


def _run_process(
    command: list[str],
    *,
    cwd: Path,
    root: Path,
    credentials: dict[str, str],
    timeout: int,
) -> tuple[int, bytes]:
    stdout_path = root / "process.stdout"
    stderr_path = root / "process.stderr"
    environment = _process_environment(credentials)
    with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
        process = subprocess.Popen(
            command,
            cwd=cwd,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
        )
        del environment
        try:
            returncode = _wait_process(process, timeout)
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=30)
    raw = stdout_path.read_bytes() + stderr_path.read_bytes()
    for value in credentials.values():
        assert value.encode() not in raw
    return returncode, raw


def _credentials() -> dict[str, str]:
    return SecretValues(
        {
            "RESTOREPROOF_FIXTURE_OWNER_PASSWORD": secret_values.token_hex(16),
            "RESTOREPROOF_FIXTURE_VIEWER_PASSWORD": secret_values.token_hex(16),
            "RESTOREPROOF_FIXTURE_DB_PASSWORD": secret_values.token_hex(16),
        }
    )


def _create_fixture(
    base: AcceptanceBase,
) -> tuple[Path, dict]:
    fixture_root = base.root / "fixture-run"
    fixture_root.mkdir()
    fixture_output = fixture_root / "output"
    fixture_code, _fixture_raw = _run_process(
        [
            sys.executable,
            "-m",
            "restoreproof",
            "fixture-create",
            "--contract",
            str(base.contract),
            "--output",
            str(fixture_output),
        ],
        cwd=base.source_repo,
        root=fixture_root,
        credentials=base.credentials,
        timeout=1800,
    )
    assert fixture_code == 0, f"fixture-create failed; inspect {fixture_root}"
    fixture = json.loads((fixture_output / "fixture.json").read_text(encoding="utf-8"))
    assert fixture["status"] == "PASS"
    assert fixture["unknown_count"] == 0
    assert fixture["real_immich_restore_performed"] is False
    assert fixture["semantic_sha256"] == EXPECTED_SEMANTIC_SHA256
    return fixture_output, fixture


@pytest.fixture(scope="module")
def acceptance_base(tmp_path_factory: pytest.TempPathFactory) -> AcceptanceBase:
    _preflight()
    base = AcceptanceBase(
        root=tmp_path_factory.mktemp("restore-acceptance"),
        source_repo=Path(__file__).parents[1],
        contract=Path(),
        fixture_output=Path(),
        fixture={},
        credentials=_credentials(),
        fixture_state=[],
    )
    base.contract = (
        base.source_repo / "fixtures" / "synthetic-immich-v1" / "recovery-contract.json"
    )
    base.fixture_output, base.fixture = _create_fixture(base)
    base.fixture_state = snapshot_tree(base.fixture_output)
    return base


def _scenario(base: AcceptanceBase, name: str) -> tuple[Path, Path, Path, Path, Path, Path]:
    root = base.root / name
    root.mkdir()
    input_root = root / "input"
    input_root.mkdir()
    contract = input_root / "contract.json"
    shutil.copy2(base.contract, contract)
    dump = input_root / "dump.sql.gz"
    shutil.copy2(base.fixture_output / base.fixture["dump"]["path"], dump)
    media = input_root / "media"
    shutil.copytree(base.fixture_output / "media", media)
    return root, input_root, contract, dump, media, root / "output"


def _restore_command(contract: Path, dump: Path, media: Path, output: Path) -> list[str]:
    return [
        sys.executable,
        "-m",
        "restoreproof",
        "restore",
        "--contract",
        str(contract),
        "--dump",
        str(dump),
        "--media",
        str(media),
        "--output",
        str(output),
    ]


def _run_restore(
    base: AcceptanceBase,
    root: Path,
    contract: Path,
    dump: Path,
    media: Path,
    output: Path,
) -> tuple[int, bytes]:
    return _run_process(
        _restore_command(contract, dump, media, output),
        cwd=base.source_repo,
        root=root,
        credentials=base.credentials,
        timeout=3600,
    )


def _assert_canary_scanner(credentials: dict[str, str]) -> None:
    probe = b"\n".join(value.encode() for value in credentials.values())
    with pytest.raises(EvidenceUnavailable):
        assert_secrets_absent(probe, credentials)


def _read_report(
    output: Path,
    process_raw: bytes,
    credentials: dict[str, str],
    expected_status: str,
) -> dict:
    report_raw = (output / "report.json").read_bytes()
    evidence_raw = (output / "evidence.json").read_bytes()
    markdown_raw = (output / "report.md").read_bytes()
    _assert_canary_scanner(credentials)
    for payload in (process_raw, report_raw, evidence_raw, markdown_raw):
        for value in credentials.values():
            assert value.encode() not in payload
        assert b"[REDACTED:shared_link_key]" not in payload
    report = json.loads(report_raw)
    evidence = json.loads(evidence_raw)
    markdown = markdown_raw.decode("utf-8")
    assert report["status"] == expected_status
    assert report["scenario"] == "synthetic-restore"
    assert evidence["run_id"] == report["run_id"]
    assert evidence["scenario"] == report["scenario"]
    assert f"- Run ID: `{report['run_id']}`" in markdown
    assert f"- Overall status: **{expected_status}**" in markdown
    table = {}
    for line in markdown.splitlines():
        if not line.startswith("| "):
            continue
        parts = [part.strip() for part in line.strip("|").split("|")]
        if len(parts) == 3 and parts[0] != "Check":
            table[parts[0]] = (parts[1], parts[2])
    assert table == {
        check["id"]: (check["status"], check["reason_code"]) for check in report["checks"]
    }
    evidence_sha = hashlib.sha256(evidence_raw).hexdigest()
    for check in report["checks"]:
        reference = check["evidence"]["ref"]
        assert reference["document"] == "evidence.json"
        assert reference["sha256"] == evidence_sha
    unknown_count = sum(check["status"] == "UNKNOWN" for check in report["checks"])
    assert report["metadata"]["unknown_count"] == unknown_count
    return report


def _assert_common_cleanup(
    base: AcceptanceBase,
    report: dict,
    input_root: Path,
    input_before: list[dict],
) -> dict[str, dict]:
    assert snapshot_tree(input_root) == input_before
    assert snapshot_tree(base.fixture_output) == base.fixture_state
    assert report["metadata"]["production_used"] is False
    assert report["metadata"]["automatic_in_place_restore"] is False
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["restore_cleanup"]["status"] == "PASS"
    assert checks["restore_cleanup"]["observed"]["workspace_removed"] is True
    assert checks["input_immutable"]["status"] == "PASS"
    assert DockerClient().resource_counts(report["run_id"]) == {
        "containers": 0,
        "networks": 0,
        "volumes": 0,
    }
    return checks


def _assert_completed_lifecycle(report: dict) -> dict[str, dict]:
    assert report["metadata"]["unknown_count"] == 0
    assert report["metadata"]["synthetic_restore_performed"] is True
    checks = {check["id"]: check for check in report["checks"]}
    for check_id in _REQUIRED_PREFLIGHT_AND_LIFECYCLE:
        assert checks[check_id]["status"] == "PASS", (check_id, checks[check_id])
    execution = checks["restore_execution"]
    assert execution["observed"]["transaction"] == "completed"
    assert execution["observed"]["container_health"] == _EXPECTED_HEALTH
    resources = report["metadata"]["resources"]
    for key in (
        "duration_seconds",
        "dump_bytes",
        "media_input_bytes",
        "restored_media_bytes",
        "database_data_kib",
    ):
        assert type(resources[key]) in {int, float} and resources[key] > 0, (key, resources)
    assert resources["duration_seconds"] < 3600
    return checks


def _remove_five_media(media: Path, assets: list[dict]) -> list[str]:
    expected_aliases = [f"asset_{index:02d}" for index in range(2, 7)]
    by_alias = {item["alias"]: item for item in assets}
    assert len(by_alias) == len(assets) == 8
    expected_paths = [by_alias[alias]["relative_path"] for alias in expected_aliases]
    assert len(set(expected_paths)) == 5
    for relative in expected_paths:
        assert not Path(relative).is_absolute()
        assert ".." not in Path(relative).parts
    before = {item["path"]: item for item in snapshot_tree(media)}
    selected = [media / relative for relative in expected_paths]
    assert all(path.is_file() for path in selected)
    for path in selected:
        path.unlink()
    after = {item["path"]: item for item in snapshot_tree(media)}
    removed = sorted(set(before) - set(after))
    assert len(removed) == 5
    assert set(removed) == set(expected_paths)
    assert not set(after) - set(before)
    assert all(before[path] == after[path] for path in before.keys() & after.keys())
    return removed


def _set_viewer_editor(dump: Path) -> None:
    original = gzip.decompress(dump.read_bytes())
    assert original.endswith(b"\n")
    lines = original[:-1].split(b"\n")
    prefix = b"COPY public.album_user ("
    suffix = b") FROM stdin;"
    headers = [
        index
        for index, line in enumerate(lines)
        if line.startswith(prefix) and line.endswith(suffix)
    ]
    assert len(headers) == 1
    start = headers[0]
    columns = [
        value.strip().strip(b'"').decode("ascii")
        for value in lines[start][len(prefix) : -len(suffix)].split(b",")
    ]
    role_index = columns.index("role")
    end = lines.index(b"\\.", start + 1)
    rows = [line.split(b"\t") for line in lines[start + 1 : end]]
    assert len(rows) == 2
    assert all(len(row) == len(columns) for row in rows)
    assert sum(row[role_index] == b"owner" for row in rows) == 1
    viewers = [index for index, row in enumerate(rows) if row[role_index] == b"viewer"]
    assert len(viewers) == 1
    viewer = viewers[0]
    original_lines = list(lines)
    lines[start + 1 + viewer] = b"\t".join(
        b"editor" if index == role_index else value for index, value in enumerate(rows[viewer])
    )
    mutated = b"\n".join(lines) + b"\n"
    assert mutated != original
    assert sum(left != right for left, right in zip(original_lines, lines, strict=True)) == 1
    dump.write_bytes(gzip.compress(mutated, compresslevel=9, mtime=0))


def _run_sigint(
    base: AcceptanceBase,
    root: Path,
    contract: Path,
    dump: Path,
    media: Path,
    output: Path,
) -> tuple[bytes, str]:
    stdout_path = root / "process.stdout"
    stderr_path = root / "process.stderr"
    environment = _process_environment(base.credentials)
    run_id = None
    with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
        process = subprocess.Popen(
            _restore_command(contract, dump, media, output),
            cwd=base.source_repo,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
        )
        del environment
        try:
            deadline = time.monotonic() + 3600
            while time.monotonic() < deadline:
                returncode = process.poll()
                if returncode is not None:
                    raise AssertionError(f"SIGINT scenario exited early rc={returncode}")
                for line in stdout_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.startswith("RUN_ID=rpr-"):
                        run_id = line.removeprefix("RUN_ID=")
                if run_id is not None:
                    counts = DockerClient().resource_counts(run_id)
                    if counts["containers"] > 0:
                        os.killpg(process.pid, signal.SIGINT)
                        break
                time.sleep(0.2)
            else:
                raise AssertionError("SIGINT scenario did not create a run-labelled container")
            try:
                returncode = process.wait(timeout=180)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=30)
                raise AssertionError("restore process ignored acceptance SIGINT") from None
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=30)
    assert returncode == 130
    assert run_id is not None
    raw = stdout_path.read_bytes() + stderr_path.read_bytes()
    for value in base.credentials.values():
        assert value.encode() not in raw
    return raw, run_id


def test_media_mutation_removes_exactly_five_selected_files(tmp_path: Path) -> None:
    media = tmp_path / "media"
    assets = []
    for index in range(1, 9):
        relative = f"{index}/uuid-{index:02d}.png"
        assets.append({"alias": f"asset_{index:02d}", "relative_path": relative})
        destination = media / relative
        destination.parent.mkdir(parents=True)
        destination.write_bytes(bytes([index]))
    before = {item["path"]: item for item in snapshot_tree(media)}
    removed = _remove_five_media(media, assets)
    assert len(removed) == 5
    after = {item["path"]: item for item in snapshot_tree(media)}
    for path in before.keys() & after.keys():
        assert before[path] == after[path]
    assert (media / "1" / "uuid-01.png").read_bytes() == b"\x01"
    assert (media / "7" / "uuid-07.png").read_bytes() == b"\x07"


def test_acl_mutation_changes_only_album_viewer_role(tmp_path: Path) -> None:
    dump = tmp_path / "dump.sql.gz"
    payload = (
        b"-- PostgreSQL database dump\n"
        b"COPY public.other (role) FROM stdin;\n"
        b"viewer\n"
        b"\\.\n"
        b'COPY public.album_user ("albumId", "userId", role) FROM stdin;\n'
        b"album\towner-id\towner\n"
        b"album\tviewer-id\tviewer\n"
        b"\\.\n"
    )
    dump.write_bytes(gzip.compress(payload, mtime=0))
    _set_viewer_editor(dump)
    mutated = gzip.decompress(dump.read_bytes())
    assert b"album\tviewer-id\teditor\n" in mutated
    assert b"album\tviewer-id\tviewer\n" not in mutated
    assert b"COPY public.other (role) FROM stdin;\nviewer\n" in mutated
    assert b"album\towner-id\towner\n" in mutated


@RESTORE_ACCEPTANCE
def test_f12_positive_synthetic_restore(acceptance_base: AcceptanceBase) -> None:
    base = acceptance_base
    root, input_root, contract, dump, media, output = _scenario(base, "positive")
    input_before = snapshot_tree(input_root)
    restore_code, restore_raw = _run_restore(base, root, contract, dump, media, output)
    assert restore_code == 0, f"restore failed rc={restore_code}; inspect {root}"
    assert b"OVERALL_STATUS=PASS" in restore_raw
    report = _read_report(output, restore_raw, base.credentials, "PASS")
    assert report["metadata"]["semantic_sha256"] == EXPECTED_SEMANTIC_SHA256
    _assert_common_cleanup(base, report, input_root, input_before)
    checks = _assert_completed_lifecycle(report)
    required_semantic = set(json.loads(contract.read_text())["required_checks"])
    for check_id in sorted(required_semantic):
        assert checks[check_id]["status"] == "PASS", (check_id, checks[check_id])
    assert checks["media_links"]["observed"] == {"missing": []}
    assert checks["schema_version"]["observed"]["latest"] == (
        "1792568637987-AddAssetOwnerIdUpdateIdIndex"
    )
    environment = checks["environment_compatible"]["observed"]["measured"]
    assert environment == {
        "platform": "linux/amd64",
        "docker_client": "29.10.1",
        "docker_server": "29.10.1",
        "compose": "v5.8.1",
        "storage_driver": "overlayfs",
    }
    compose = checks["official_compose"]["observed"]
    assert compose["release_sha256"] == EXPECTED_SUPPORT["compose_sha256"]
    assert compose["tag_sha256"] == EXPECTED_SUPPORT["compose_sha256"]
    assert compose["release_equals_tag"] is True
    for image in checks["image_pins"]["observed"].values():
        assert image["digest_matches"] is True
        assert image["platform_matches"] is True
    assert len(report["metadata"]["bindings"]["assets"]) == 8
    expected_assets = {
        asset["alias"]: asset for asset in json.loads(contract.read_text())["expected"]["assets"]
    }
    assert len(report["metadata"]["assets"]) == 8
    for asset in report["metadata"]["assets"]:
        assert asset["sha256"] == expected_assets[asset["alias"]]["sha256"]
        assert asset["byte_size"] == expected_assets[asset["alias"]]["byte_size"]
    resources = report["metadata"]["resources"]
    print(f"FIXTURE_SEMANTIC_SHA256={base.fixture['semantic_sha256']}")
    print(f"RESTORE_DURATION_SECONDS={resources['duration_seconds']}")
    print(f"RESTORE_MEDIA_BYTES={resources['restored_media_bytes']}")
    print(f"RESTORE_DATABASE_DATA_KIB={resources['database_data_kib']}")
    print("UNKNOWN_COUNT=0")
    print("PRODUCTION_USED=0")
    print("AUTOMATIC_IN_PLACE_RESTORE=0")
    print("A3_ACCEPTED=1")


@RESTORE_ACCEPTANCE
def test_f13_negative_reports_and_cleanup(acceptance_base: AcceptanceBase) -> None:
    base = acceptance_base
    required_semantic = set(json.loads(base.contract.read_text())["required_checks"])

    root, input_root, contract, dump, media, output = _scenario(base, "f13-pass")
    input_before = snapshot_tree(input_root)
    code, raw = _run_restore(base, root, contract, dump, media, output)
    assert code == 0
    report = _read_report(output, raw, base.credentials, "PASS")
    _assert_common_cleanup(base, report, input_root, input_before)
    checks = _assert_completed_lifecycle(report)
    assert all(checks[name]["status"] == "PASS" for name in required_semantic)

    root, input_root, contract, dump, media, output = _scenario(base, "missing-media")
    removed = _remove_five_media(media, base.fixture["assets"])
    assert len(removed) == 5
    input_before = snapshot_tree(input_root)
    code, raw = _run_restore(base, root, contract, dump, media, output)
    assert code == 1
    assert b"OVERALL_STATUS=FAIL" in raw
    report = _read_report(output, raw, base.credentials, "FAIL")
    _assert_common_cleanup(base, report, input_root, input_before)
    checks = _assert_completed_lifecycle(report)
    missing = [f"asset_{index:02d}" for index in range(2, 7)]
    assert checks["media_links"]["status"] == "FAIL"
    assert checks["media_links"]["observed"] == {"missing": missing}
    assert checks["asset_hashes"]["status"] == "FAIL"
    assert all(
        checks[name]["status"] == "PASS"
        for name in required_semantic - {"media_links", "asset_hashes"}
    )

    root, input_root, contract, dump, media, output = _scenario(base, "wrong-acl")
    _set_viewer_editor(dump)
    input_before = snapshot_tree(input_root)
    code, raw = _run_restore(base, root, contract, dump, media, output)
    assert code == 1
    assert b"OVERALL_STATUS=FAIL" in raw
    report = _read_report(output, raw, base.credentials, "FAIL")
    _assert_common_cleanup(base, report, input_root, input_before)
    checks = _assert_completed_lifecycle(report)
    assert checks["album_acl"]["status"] == "FAIL"
    assert checks["album_acl"]["expected"] == [["owner", "owner"], ["viewer", "viewer"]]
    assert checks["album_acl"]["observed"] == [["owner", "owner"], ["viewer", "editor"]]
    assert all(checks[name]["status"] == "PASS" for name in required_semantic - {"album_acl"})

    root, input_root, contract, dump, media, output = _scenario(base, "sigint")
    input_before = snapshot_tree(input_root)
    raw, run_id = _run_sigint(base, root, contract, dump, media, output)
    report = _read_report(output, raw, base.credentials, "UNKNOWN")
    assert report["run_id"] == run_id
    checks = _assert_common_cleanup(base, report, input_root, input_before)
    assert checks["restore_execution"]["status"] == "UNKNOWN"
    assert checks["restore_execution"]["reason_code"] == "SIGINT"
    assert any(checks[name]["status"] == "UNKNOWN" for name in required_semantic)
    assert report["metadata"]["unknown_count"] > 0

    assert snapshot_tree(base.fixture_output) == base.fixture_state
    print("A4_ACCEPTED=1")
    print("A5_ACCEPTED=1")
    print("A6_ACCEPTED=1")
    print("A7_ACCEPTED=1")
    print("UNKNOWN_NOT_HIDDEN=1")
    print("F13_ACCEPTED=1")
