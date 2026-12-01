"""Narrow Docker CLI operations with run-scoped cleanup."""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

RUN_LABEL = "restoreproof.run_id"


class DockerFailure(RuntimeError):
    """A Docker operation failed without exposing child output."""


@dataclass(frozen=True)
class CommandResult:
    args: tuple[str, ...]
    returncode: int
    stdout: bytes
    stderr: bytes


class DockerClient:
    """Docker CLI wrapper; child output is captured and never implicitly printed."""

    def __init__(self, executable: str = "docker") -> None:
        self.executable = executable

    def run(self, *args: str, timeout: float = 60) -> CommandResult:
        try:
            completed = subprocess.run(
                [self.executable, *args],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise DockerFailure(f"docker {args[0]} timed out") from exc
        except OSError as exc:
            raise DockerFailure(f"docker {args[0]} unavailable: {exc}") from exc
        return CommandResult(
            args=(self.executable, *args),
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
        )

    def run_stdin(self, payload: bytes, *args: str, timeout: float = 60) -> CommandResult:
        """Run Docker with a bounded stdin payload, never placing it in argv."""
        try:
            completed = subprocess.run(
                [self.executable, *args],
                input=payload,
                capture_output=True,
                check=False,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise DockerFailure(f"docker {args[0]} timed out") from exc
        except OSError as exc:
            raise DockerFailure(f"docker {args[0]} unavailable: {exc}") from exc
        return CommandResult(
            args=(self.executable, *args),
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
        )

    def require_ok(self, *args: str, timeout: float = 60) -> CommandResult:
        result = self.run(*args, timeout=timeout)
        if result.returncode != 0:
            raise DockerFailure(f"docker {args[0]} failed rc={result.returncode}")
        return result

    def compose(
        self, project: str, compose_file: Path, *args: str, timeout: float = 60
    ) -> CommandResult:
        return self.run(
            "compose",
            "--project-name",
            project,
            "--file",
            str(compose_file),
            *args,
            timeout=timeout,
        )

    def compose_stdin(
        self,
        project: str,
        compose_file: Path,
        payload: bytes,
        *args: str,
        timeout: float = 60,
    ) -> CommandResult:
        return self.run_stdin(
            payload,
            "compose",
            "--project-name",
            project,
            "--file",
            str(compose_file),
            *args,
            timeout=timeout,
        )

    def ensure_image(self, image: str, digest: str) -> None:
        inspect = self.run("image", "inspect", image)
        if inspect.returncode != 0:
            self.require_ok("pull", image, timeout=180)
        result = self.require_ok("image", "inspect", image, "--format", "{{json .RepoDigests}}")
        repo_digests = json.loads(result.stdout)
        expected = f"@{digest}"
        if not any(item.endswith(expected) for item in repo_digests):
            raise DockerFailure("loaded image digest does not match the approved pin")

    def default_bridge_gateway(self) -> str:
        result = self.require_ok(
            "network",
            "inspect",
            "bridge",
            "--format",
            "{{(index .IPAM.Config 0).Gateway}}",
        )
        gateway = result.stdout.decode().strip()
        if not gateway:
            raise DockerFailure("default bridge gateway is unavailable")
        return gateway

    def resource_ids(self, resource: str, run_id: str) -> list[str]:
        commands = {
            "containers": ("ps", "--all", "--quiet", "--filter", f"label={RUN_LABEL}={run_id}"),
            "networks": (
                "network",
                "ls",
                "--quiet",
                "--filter",
                f"label={RUN_LABEL}={run_id}",
            ),
            "volumes": (
                "volume",
                "ls",
                "--quiet",
                "--filter",
                f"label={RUN_LABEL}={run_id}",
            ),
        }
        result = self.require_ok(*commands[resource])
        return [item for item in result.stdout.decode().splitlines() if item]

    def resource_counts(self, run_id: str) -> dict[str, int]:
        return {
            resource: len(self.resource_ids(resource, run_id))
            for resource in ("containers", "networks", "volumes")
        }

    def wait_healthy(self, project: str, compose_file: Path, deadline: float = 30) -> bool:
        until = time.monotonic() + deadline
        while time.monotonic() < until:
            container = self.compose(project, compose_file, "ps", "--quiet", "app")
            container_id = container.stdout.decode().strip()
            if container_id:
                state = self.require_ok(
                    "inspect",
                    container_id,
                    "--format",
                    "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}",
                )
                value = state.stdout.decode().strip().split()
                if value[:1] in (["exited"], ["dead"]):
                    return False
                if len(value) == 2 and value[1] == "healthy":
                    return True
            time.sleep(0.2)
        return False

    def cleanup(
        self,
        project: str,
        compose_file: Path,
        run_id: str,
        *,
        compose_prefix: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        """Remove only resources belonging to this run and report remaining counts."""
        errors: list[str] = []
        try:
            down = self.compose(
                project,
                compose_file,
                *compose_prefix,
                "down",
                "--volumes",
                "--remove-orphans",
                "--timeout",
                "5",
                timeout=90,
            )
            if down.returncode != 0:
                errors.append(f"compose_down_rc={down.returncode}")
        except DockerFailure as exc:
            errors.append(str(exc))
        removal = {
            "containers": ("container", "rm", "--force"),
            "networks": ("network", "rm"),
            "volumes": ("volume", "rm"),
        }
        for resource, command in removal.items():
            try:
                identifiers = self.resource_ids(resource, run_id)
                if identifiers:
                    result = self.run(*command, *identifiers, timeout=60)
                    if result.returncode != 0:
                        errors.append(f"{resource}_remove_rc={result.returncode}")
            except DockerFailure as exc:
                errors.append(str(exc))
        try:
            remaining = self.resource_counts(run_id)
        except DockerFailure as exc:
            remaining = {"containers": -1, "networks": -1, "volumes": -1}
            errors.append(str(exc))
        return {"remaining": remaining, "errors": errors}

    def environment_metadata(self) -> dict[str, str]:
        server = self.require_ok("version", "--format", "{{.Server.Version}}")
        compose = self.require_ok("compose", "version", "--short")
        driver = self.require_ok("info", "--format", "{{.Driver}}")
        return {
            "docker_server": server.stdout.decode().strip(),
            "compose": compose.stdout.decode().strip(),
            "storage_driver": driver.stdout.decode().strip(),
        }

    def fixture_environment(self) -> dict[str, str]:
        """Measure every normative ADR-0004 Docker value."""
        version = self.require_ok("version", "--format", "{{json .}}")
        document = json.loads(version.stdout)
        client = document["Client"]
        server = document["Server"]
        compose_result = self.require_ok("compose", "version", "--short")
        compose = compose_result.stdout.decode().strip()
        if not compose.startswith("v"):
            compose = f"v{compose}"
        driver = self.require_ok("info", "--format", "{{.Driver}}")
        return {
            "platform": f"{server['Os']}/{server['Arch']}",
            "docker_client": client["Version"],
            "docker_server": server["Version"],
            "compose": compose,
            "storage_driver": driver.stdout.decode().strip(),
        }
