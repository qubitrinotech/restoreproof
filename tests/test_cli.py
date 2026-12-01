import subprocess
import sys

import pytest

from restoreproof import __version__
from restoreproof.cli import main
from restoreproof.fixture import FixtureOutcome
from restoreproof.restore import RestoreOutcome


def test_no_args_prints_help_without_pass(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    captured = capsys.readouterr()
    normalized_help = " ".join(captured.out.split())
    assert "Verify semantic recovery in a disposable stack." in normalized_help
    assert "safety-noop" in normalized_help
    assert "restore" in normalized_help
    assert "PASS" not in captured.out
    assert captured.err == ""


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as error:
        main(["--version"])
    assert error.value.code == 0
    assert capsys.readouterr().out == f"restoreproof {__version__}\n"


def test_restore_requires_all_input_paths(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as error:
        main(["restore"])
    assert error.value.code == 2
    captured = capsys.readouterr()
    assert "the following arguments are required" in captured.err
    assert "PASS" not in captured.err


def test_fixture_create_uses_dedicated_generator(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls = []

    class FakeGenerator:
        run_id = "rpf-test"

        def __init__(self, contract, output) -> None:
            calls.append((contract, output))

        def run(self) -> FixtureOutcome:
            return FixtureOutcome(self.run_id, 0, "PASS")

    monkeypatch.setattr("restoreproof.cli.FixtureGenerator", FakeGenerator)
    assert main(["fixture-create", "--contract", "contract.json", "--output", "out"]) == 0
    assert len(calls) == 1
    captured = capsys.readouterr()
    assert "RUN_ID=rpf-test" in captured.out
    assert "OVERALL_STATUS=PASS" in captured.out
    assert captured.err == ""


def test_restore_uses_dedicated_run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls = []

    class FakeRestore:
        run_id = "rpr-test"

        def __init__(self, contract, dump, media, output) -> None:
            calls.append((contract, dump, media, output))

        def run(self) -> RestoreOutcome:
            return RestoreOutcome(self.run_id, 0, "PASS")

    monkeypatch.setattr("restoreproof.cli.RestoreRun", FakeRestore)
    assert (
        main(
            [
                "restore",
                "--contract",
                "contract.json",
                "--dump",
                "dump.sql.gz",
                "--media",
                "media",
                "--output",
                "out",
            ]
        )
        == 0
    )
    assert len(calls) == 1
    captured = capsys.readouterr()
    assert "RUN_ID=rpr-test" in captured.out
    assert "OVERALL_STATUS=PASS" in captured.out
    assert captured.err == ""


def test_module_entrypoint() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "restoreproof", "--version"],
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout == f"restoreproof {__version__}\n"
    assert result.stderr == ""
