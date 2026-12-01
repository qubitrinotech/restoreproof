"""Independent clean-archive MVP acceptance for Ф1.4/A8."""

import io
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

MVP_ACCEPTANCE = pytest.mark.skipif(
    os.environ.get("RESTOREPROOF_MVP_ACCEPTANCE") != "1",
    reason="independent MVP acceptance requires RESTOREPROOF_MVP_ACCEPTANCE=1",
)

EXPECTED_SEMANTIC_SHA256 = "368a37d91fce33ed27d5326619f51fdd45c12f831ed11aa7347184376c936bc5"
EXPECTED_MARKERS = (
    f"FIXTURE_SEMANTIC_SHA256={EXPECTED_SEMANTIC_SHA256}",
    "RESTORE_DURATION_SECONDS=",
    "RESTORE_MEDIA_BYTES=",
    "RESTORE_DATABASE_DATA_KIB=",
    "UNKNOWN_COUNT=0",
    "PRODUCTION_USED=0",
    "AUTOMATIC_IN_PLACE_RESTORE=0",
    "A3_ACCEPTED=1",
    "A4_ACCEPTED=1",
    "A5_ACCEPTED=1",
    "A6_ACCEPTED=1",
    "A7_ACCEPTED=1",
    "UNKNOWN_NOT_HIDDEN=1",
    "F13_ACCEPTED=1",
)

_PROVENANCE_PROBE = """\
import importlib
import sys
from pathlib import Path

root = Path.cwd().resolve()
Path(sys.executable).absolute().relative_to(root)
for module_name in ("restoreproof", "pytest"):
    module = importlib.import_module(module_name)
    assert module.__file__ is not None
    Path(module.__file__).resolve().relative_to(root)
print("INDEPENDENT_ENTRYPOINT_OK=1")
print("INDEPENDENT_IMPORTS_OK=1")
"""


def _run(
    command: list[str],
    *,
    cwd: Path,
    environment: dict[str, str] | None = None,
    timeout: int = 300,
) -> bytes:
    result = subprocess.run(
        command,
        cwd=cwd,
        env=environment,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    assert result.returncode == 0, f"{command[0]} failed with rc={result.returncode}; cwd={cwd}"
    return result.stdout + result.stderr


def _git(source_repo: Path, *arguments: str) -> str:
    return _run(["git", *arguments], cwd=source_repo).decode("utf-8").strip()


def _extract_source(archive: Path, checkout: Path) -> None:
    checkout.mkdir()
    with tarfile.open(archive) as source:
        source.extractall(checkout, filter="data")


def _child_environment(
    source_repo: Path,
    checkout: Path,
    environ: dict[str, str] | None = None,
) -> dict[str, str]:
    environment = dict(os.environ if environ is None else environ)
    for name in list(environment):
        if name.startswith(("PYTEST_", "RESTOREPROOF_", "UV_")):
            del environment[name]
    for name in (
        "GIT_DIR",
        "GIT_WORK_TREE",
        "OLDPWD",
        "PYTHONHOME",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "VIRTUAL_ENV",
        "VIRTUAL_ENV_PROMPT",
        "__PYVENV_LAUNCHER__",
    ):
        environment.pop(name, None)

    source = source_repo.resolve()
    path_entries = []
    for entry in environment.get("PATH", "").split(os.pathsep):
        if not entry:
            continue
        try:
            Path(entry).resolve().relative_to(source)
        except ValueError:
            path_entries.append(entry)
    environment["PATH"] = os.pathsep.join(path_entries)
    assert environment["PATH"], "child PATH is empty after removing the source tree"
    environment["PWD"] = str(checkout)
    environment["PYTHONHASHSEED"] = "0"
    for name, value in environment.items():
        assert str(source) not in value, f"child environment references source tree: {name}"
    return environment


def _assert_acceptance_output(raw: bytes) -> None:
    text = raw.decode("utf-8")
    assert re.search(r"\b4 passed(?:, [^=\n]+)? in [0-9.]+s\b", text), "expected 4 passed"
    for marker in EXPECTED_MARKERS:
        assert marker in text, f"missing acceptance marker: {marker}"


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
        raise AssertionError("independent acceptance ignored SIGINT") from None
    raise AssertionError(f"independent acceptance exceeded {timeout} seconds; rc={returncode}")


def _run_acceptance(
    checkout: Path,
    root: Path,
    environment: dict[str, str],
) -> tuple[int, bytes]:
    python = checkout / ".venv" / "bin" / "python"
    assert python.is_file()
    stdout_path = root / "acceptance.stdout"
    stderr_path = root / "acceptance.stderr"
    command = [
        str(python),
        "-I",
        "-m",
        "pytest",
        "-s",
        "-o",
        "addopts=",
        "tests/test_restore_docker.py",
    ]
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
        try:
            returncode = _wait_process(process, timeout=7200)
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=30)
    return returncode, stdout_path.read_bytes() + stderr_path.read_bytes()


def _preflight(path: Path) -> None:
    fields = {}
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        key, value = line.split(":", 1)
        fields[key] = value.strip()
    available = int(fields["MemAvailable"].split()[0]) * 1024
    assert available >= 12 * 1024**3
    assert shutil.disk_usage(path).free >= 5 * 1024**3


def _emit(raw: bytes) -> None:
    sys.stdout.buffer.write(raw)
    if not raw.endswith(b"\n"):
        sys.stdout.buffer.write(b"\n")
    sys.stdout.buffer.flush()


def _valid_output() -> bytes:
    lines = [*EXPECTED_MARKERS, "4 passed in 1.23s"]
    return "\n".join(lines).encode()


def test_output_parser_accepts_complete_proof_with_progress_dots() -> None:
    raw = _valid_output().replace(b"A4_ACCEPTED=1", b"....A4_ACCEPTED=1")
    _assert_acceptance_output(raw)


@pytest.mark.parametrize("marker", EXPECTED_MARKERS)
def test_output_parser_requires_every_marker(marker: str) -> None:
    raw = _valid_output().replace(marker.encode(), b"", 1)
    with pytest.raises(AssertionError):
        _assert_acceptance_output(raw)


def test_output_parser_rejects_wrong_test_count() -> None:
    with pytest.raises(AssertionError):
        _assert_acceptance_output(_valid_output().replace(b"4 passed", b"3 passed"))


def test_child_environment_removes_source_and_outer_overrides(tmp_path: Path) -> None:
    source = tmp_path / "source"
    checkout = tmp_path / "checkout"
    environment = _child_environment(
        source,
        checkout,
        {
            "HOME": str(tmp_path),
            "PATH": f"{source}/.venv/bin:/usr/bin:/bin",
            "PWD": str(source),
            "PYTHONPATH": str(source),
            "PYTEST_ADDOPTS": "--maxfail=1",
            "RESTOREPROOF_MVP_ACCEPTANCE": "1",
            "UV_PROJECT": str(source),
            "VIRTUAL_ENV": str(source / ".venv"),
        },
    )
    assert environment["PATH"] == "/usr/bin:/bin"
    assert environment["PWD"] == str(checkout)
    assert "PYTHONPATH" not in environment
    assert not any(name.startswith(("PYTEST_", "RESTOREPROOF_", "UV_")) for name in environment)
    assert all(str(source.resolve()) not in value for value in environment.values())


def test_source_extraction_accepts_files_and_rejects_traversal(tmp_path: Path) -> None:
    archive = tmp_path / "source.tar"
    with tarfile.open(archive, "w") as source:
        payload = b"ok\n"
        member = tarfile.TarInfo("src/restoreproof/probe.txt")
        member.size = len(payload)
        source.addfile(member, io.BytesIO(payload))
    checkout = tmp_path / "checkout"
    _extract_source(archive, checkout)
    assert (checkout / "src" / "restoreproof" / "probe.txt").read_bytes() == b"ok\n"

    hostile = tmp_path / "hostile.tar"
    with tarfile.open(hostile, "w") as source:
        payload = b"no\n"
        member = tarfile.TarInfo("../escape")
        member.size = len(payload)
        source.addfile(member, io.BytesIO(payload))
    with pytest.raises(tarfile.OutsideDestinationError):
        _extract_source(hostile, tmp_path / "hostile-checkout")
    assert not (tmp_path / "escape").exists()


@MVP_ACCEPTANCE
def test_f14_independent_mvp(tmp_path: Path) -> None:
    _preflight(tmp_path)
    source_repo = Path(__file__).parents[1].resolve()
    source_head = _git(source_repo, "rev-parse", "HEAD")
    assert _git(source_repo, "status", "--short") == ""

    archive = tmp_path / "source.tar"
    checkout = tmp_path / "checkout"
    _run(
        ["git", "archive", "--format=tar", f"--output={archive}", "HEAD"],
        cwd=source_repo,
    )
    _extract_source(archive, checkout)
    environment = _child_environment(source_repo, checkout)

    uv = shutil.which("uv", path=environment["PATH"])
    assert uv is not None
    _run([uv, "sync", "--frozen"], cwd=checkout, environment=environment, timeout=1800)
    print("INDEPENDENT_UV_SYNC_OK=1", flush=True)

    python = checkout / ".venv" / "bin" / "python"
    assert python.is_file()
    provenance = _run(
        [str(python), "-I", "-c", _PROVENANCE_PROBE],
        cwd=checkout,
        environment=environment,
    )
    assert b"INDEPENDENT_ENTRYPOINT_OK=1" in provenance
    assert b"INDEPENDENT_IMPORTS_OK=1" in provenance
    _emit(provenance)

    environment["RESTOREPROOF_RESTORE_ACCEPTANCE"] = "1"
    returncode, raw = _run_acceptance(checkout, tmp_path, environment)
    assert returncode == 0, f"independent proof failed rc={returncode}; inspect {tmp_path}"
    _assert_acceptance_output(raw)
    _emit(raw)

    assert _git(source_repo, "rev-parse", "HEAD") == source_head
    assert _git(source_repo, "status", "--short") == ""
    print(f"INDEPENDENT_SOURCE_HEAD={source_head}")
    print("SOURCE_TREE_UNCHANGED=1")
    print("A8_ACCEPTED=1")
