import json
from pathlib import Path
from urllib.parse import urlparse

import pytest

from restoreproof.docker_ops import CommandResult
from restoreproof.evidence import snapshot_tree
from restoreproof.safety import SafetyHarness


class FakeCanary:
    instance = None

    def __init__(self, _gateway: str) -> None:
        self.url = "http://canary.test"
        self._hits = []
        FakeCanary.instance = self

    def record(self, path: str) -> None:
        self._hits.append(path)

    def hits(self) -> list[str]:
        return list(self._hits)

    def close(self) -> None:
        return


class FakeDocker:
    def __init__(self, secrets: dict[str, str]) -> None:
        self.secrets = secrets

    def _result(self, args, code=0, stdout=b""):
        return CommandResult(tuple(args), code, stdout, b"")

    def ensure_image(self, _image: str, _digest: str) -> None:
        return

    def environment_metadata(self) -> dict[str, str]:
        return {"docker_server": "mock", "compose": "mock", "storage_driver": "mock"}

    def default_bridge_gateway(self) -> str:
        return "192.0.2.1"

    def wait_healthy(self, _project: str, _compose_file: Path) -> bool:
        return True

    def run(self, *args: str, timeout: float = 60) -> CommandResult:
        if args[0] == "run" and "wget" in args:
            FakeCanary.instance.record(urlparse(args[-1]).path)
            return self._result(args)
        if args[0] == "run" and "--volume" in args:
            mount = args[args.index("--volume") + 1]
            root = Path(mount.split(":/inputs:", 1)[0])
            with (root / "probe.txt").open("a", encoding="utf-8") as stream:
                stream.write("positive")
            (root / "rw-positive").write_text("new", encoding="utf-8")
            return self._result(args)
        if args[0] == "logs":
            raw = f"{self.secrets['password']}\n{self.secrets['token']}\n".encode()
            return self._result(args, stdout=raw)
        return self._result(args)

    def compose(
        self, _project: str, _compose_file: Path, *args: str, timeout: float = 60
    ) -> CommandResult:
        if args[0] == "run" and "wget" in args:
            return self._result(args, code=1)
        if args[0] == "run" and "RP_PASSWORD_CANARY" in args[-1]:
            raw = f"{self.secrets['password']}\n{self.secrets['token']}\n".encode()
            return self._result(args, stdout=raw)
        return self._result(args)

    def cleanup(self, _project: str, _compose_file: Path, _run_id: str) -> dict:
        return {"remaining": {"containers": 0, "networks": 0, "volumes": 0}, "errors": []}


def _input(root: Path) -> dict[str, str]:
    (root / "config").mkdir(parents=True)
    (root / "probe.txt").write_text("original\n", encoding="utf-8")
    values = {"password": "a" * 32, "token": "b" * 32}
    (root / "config" / "canary.env").write_text(
        f"RP_PASSWORD_CANARY={values['password']}\nRP_TOKEN_CANARY={values['token']}\n",
        encoding="utf-8",
    )
    return values


@pytest.mark.parametrize(
    ("scenario", "expected_code", "expected_status"),
    [("success", 0, "PASS"), ("failure", 1, "FAIL"), ("sigint", 130, "UNKNOWN")],
)
def test_lifecycle_scenarios(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    scenario: str,
    expected_code: int,
    expected_status: str,
) -> None:
    monkeypatch.setattr("restoreproof.safety.CanaryServer", FakeCanary)
    root = tmp_path / scenario
    input_root = root / "input"
    output = root / "output"
    secrets = _input(input_root)
    before = snapshot_tree(input_root)
    docker = FakeDocker(secrets)

    def emit(_line: str) -> None:
        if scenario == "sigint":
            raise KeyboardInterrupt

    harness = SafetyHarness(input_root, output, scenario, docker=docker, emit=emit)
    outcome = harness.run()
    assert outcome.exit_code == expected_code
    assert outcome.status == expected_status
    assert snapshot_tree(input_root) == before
    report = json.loads((output / "report.json").read_text(encoding="utf-8"))
    checks = {check["id"]: check["status"] for check in report["checks"]}
    for check_id in (
        "write_positive_control",
        "network_positive_control",
        "A1_INPUT_IMMUTABLE",
        "A2_ISOLATION",
        "A6_REDACTION",
        "A7_CLEANUP",
    ):
        assert checks[check_id] == "PASS", (scenario, check_id, checks)
    for name in ("report.json", "report.md", "evidence.json"):
        payload = (output / name).read_bytes()
        assert all(value.encode() not in payload for value in secrets.values())
