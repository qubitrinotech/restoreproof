import subprocess
from pathlib import Path

from restoreproof.docker_ops import CommandResult, DockerClient
from restoreproof.safety import build_compose_document, compose_violations, load_canaries


def test_docker_uses_argv_and_devnull(monkeypatch) -> None:
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args, 0, b"ok", b"")

    monkeypatch.setattr("restoreproof.docker_ops.subprocess.run", fake_run)
    result = DockerClient().run("version")
    assert result.returncode == 0
    args, kwargs = calls[0]
    assert args == ["docker", "version"]
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert "shell" not in kwargs


def test_stdin_payload_is_not_placed_in_argv(monkeypatch) -> None:
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args, 0, b"ok", b"")

    monkeypatch.setattr("restoreproof.docker_ops.subprocess.run", fake_run)
    result = DockerClient().run_stdin(b"secret-payload", "compose", "exec")
    assert result.returncode == 0
    args, kwargs = calls[0]
    assert kwargs["input"] == b"secret-payload"
    assert "stdin" not in kwargs
    assert all("secret-payload" not in str(item) for item in args)


def test_fixture_environment_measures_all_normative_values(monkeypatch) -> None:
    def fake_require_ok(self, *args, timeout=60):
        if args[0] == "version":
            payload = (
                b'{"Client":{"Version":"29.10.1"},'
                b'"Server":{"Version":"29.10.1","Os":"linux","Arch":"amd64"}}'
            )
        elif args[:2] == ("compose", "version"):
            payload = b"5.8.1\n"
        else:
            payload = b"overlayfs\n"
        return CommandResult(("docker", *args), 0, payload, b"")

    monkeypatch.setattr(DockerClient, "require_ok", fake_require_ok)
    assert DockerClient().fixture_environment() == {
        "platform": "linux/amd64",
        "docker_client": "29.10.1",
        "docker_server": "29.10.1",
        "compose": "v5.8.1",
        "storage_driver": "overlayfs",
    }


def test_compose_static_guards(tmp_path: Path) -> None:
    document = build_compose_document("rpn-test", tmp_path / "input", tmp_path / "secret")
    assert compose_violations(document) == []
    document["networks"]["restore"]["internal"] = False
    document["services"]["app"]["ports"] = ["8080:80"]
    assert len(compose_violations(document)) >= 2


def test_canary_input_is_required(tmp_path: Path) -> None:
    root = tmp_path / "input"
    (root / "config").mkdir(parents=True)
    (root / "probe.txt").write_text("original", encoding="utf-8")
    (root / "config" / "canary.env").write_text(
        f"RP_PASSWORD_CANARY={'a' * 32}\nRP_TOKEN_CANARY={'b' * 32}\n",
        encoding="utf-8",
    )
    secrets = load_canaries(root)
    assert secrets == {"password": "a" * 32, "token": "b" * 32}
