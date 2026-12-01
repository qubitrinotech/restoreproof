"""Disposable BusyBox harness proving input, network, redaction, and cleanup safety."""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from restoreproof.docker_ops import RUN_LABEL, DockerClient, DockerFailure
from restoreproof.evidence import (
    Check,
    EvidenceUnavailable,
    InotifyMonitor,
    assert_secrets_absent,
    manifest_digest,
    redact_text,
    snapshot_tree,
    write_reports,
)

BUSYBOX_DIGEST = "sha256:b2e35951f72501f6a99f1bf45bcfe6d4795be08c518c2f97d0ed2fe776958a3b"
BUSYBOX_IMAGE = f"docker.io/library/busybox:1.38.0-uclibc@{BUSYBOX_DIGEST}"
_WRITER_FLAGS = {
    "SMTP_ENABLED": "false",
    "WEBHOOK_ENABLED": "false",
    "SYNC_ENABLED": "false",
    "SCHEDULED_WRITERS_ENABLED": "false",
}
_WRITE_PROBE = r"""
failed=0
if printf 'forbidden' >> /inputs/probe.txt 2>/dev/null; then failed=1; fi
if touch /inputs/rp-forbidden 2>/dev/null; then failed=1; fi
if chmod 777 /inputs/probe.txt 2>/dev/null; then failed=1; fi
if rm /inputs/probe.txt 2>/dev/null; then failed=1; fi
exit "$failed"
"""


class InjectedFailure(RuntimeError):
    pass


@dataclass(frozen=True)
class HarnessOutcome:
    run_id: str
    exit_code: int
    status: str


def load_canaries(input_root: Path) -> dict[str, str]:
    path = input_root / "config" / "canary.env"
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        key, value = line.split("=", 1)
        values[key] = value
    secrets = {
        "password": values.get("RP_PASSWORD_CANARY", ""),
        "token": values.get("RP_TOKEN_CANARY", ""),
    }
    if any(len(value) < 16 for value in secrets.values()):
        raise ValueError("synthetic canaries must contain at least 16 characters")
    if secrets["password"] == secrets["token"]:
        raise ValueError("synthetic canaries must be distinct")
    if any("\n" in value or "\r" in value for value in secrets.values()):
        raise ValueError("canaries must be single-line values")
    return secrets


def build_compose_document(run_id: str, input_root: Path, secret_file: Path) -> dict[str, Any]:
    labels = {RUN_LABEL: run_id, "restoreproof.role": "disposable-noop"}
    common = {
        "image": BUSYBOX_IMAGE,
        "env_file": [str(secret_file)],
        "networks": ["restore"],
        "labels": labels,
        "read_only": True,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "tmpfs": ["/tmp"],
    }
    mounts = [
        {"type": "bind", "source": str(input_root), "target": "/inputs", "read_only": True},
        {"type": "volume", "source": "scratch", "target": "/work"},
    ]
    return {
        "services": {
            "app": {
                **common,
                "command": ["tail", "-f", "/dev/null"],
                "environment": dict(_WRITER_FLAGS),
                "volumes": mounts,
                "healthcheck": {
                    "test": ["CMD", "true"],
                    "interval": "1s",
                    "timeout": "1s",
                    "retries": 3,
                },
            },
            "hostile": {**common, "command": ["tail", "-f", "/dev/null"], "volumes": mounts},
        },
        "networks": {"restore": {"driver": "bridge", "internal": True, "labels": labels}},
        "volumes": {"scratch": {"labels": labels}},
    }


def compose_violations(document: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    network = document.get("networks", {}).get("restore", {})
    if network.get("internal") is not True:
        violations.append("restore network is not internal")
    for name, service in document.get("services", {}).items():
        if service.get("ports") or service.get("network_mode") or service.get("privileged"):
            violations.append(f"unsafe service exposure: {name}")
        if service.get("read_only") is not True:
            violations.append(f"writable container root: {name}")
        if service.get("cap_drop") != ["ALL"]:
            violations.append(f"capabilities are not dropped: {name}")
        if (
            service.get("labels", {}).get(RUN_LABEL)
            != document["services"]["app"]["labels"][RUN_LABEL]
        ):
            violations.append(f"run label mismatch: {name}")
    app = document.get("services", {}).get("app", {})
    if app.get("environment") != _WRITER_FLAGS:
        violations.append("external writer flags are not disabled")
    return violations


class _CanaryHandler(BaseHTTPRequestHandler):
    server: CanaryServer

    def do_GET(self) -> None:  # noqa: N802 - stdlib HTTP handler contract
        self.server.record(self.path)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, _format: str, *args: Any) -> None:
        return


class CanaryServer(ThreadingHTTPServer):
    """HTTP canary bound only to a Docker bridge gateway."""

    def __init__(self, gateway: str) -> None:
        address = ipaddress.ip_address(gateway)
        if address.is_unspecified or address.is_loopback:
            raise EvidenceUnavailable("canary gateway must be a non-loopback Docker address")
        self._hits: list[str] = []
        self._lock = threading.Lock()
        super().__init__((gateway, 0), _CanaryHandler)
        self._thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.1})
        self._thread.start()

    @property
    def url(self) -> str:
        host, port = self.server_address
        return f"http://{host}:{port}"

    def record(self, path: str) -> None:
        with self._lock:
            self._hits.append(path)

    def hits(self) -> list[str]:
        with self._lock:
            return list(self._hits)

    def close(self) -> None:
        self.shutdown()
        self.server_close()
        self._thread.join(timeout=3)


class SafetyHarness:
    def __init__(
        self,
        input_root: Path,
        output: Path,
        scenario: str,
        *,
        docker: DockerClient | None = None,
        emit: Callable[[str], None] | None = None,
    ) -> None:
        self.input_root = input_root.resolve()
        self.output = output.resolve()
        self.scenario = scenario
        self.docker = docker or DockerClient()
        self.emit = emit or (lambda _line: None)
        self.run_id = f"rpn-{uuid.uuid4().hex}"
        self.secrets = load_canaries(self.input_root)
        if self.scenario not in {"success", "failure", "sigint"}:
            raise ValueError("unsupported scenario")
        if not self.input_root.is_dir():
            raise ValueError("input root is not a directory")
        if self.output == self.input_root or self.input_root in self.output.parents:
            raise ValueError("output must not be inside input root")
        if self.output.exists() and any(self.output.iterdir()):
            raise ValueError("output directory must be empty")
        snapshot_tree(self.input_root)

    def _positive_write_control(self, workspace: Path) -> Check:
        copy_root = workspace / "rw-input-copy"
        shutil.copytree(self.input_root, copy_root)
        before = snapshot_tree(copy_root)
        monitor = InotifyMonitor(copy_root)
        monitor.start()
        try:
            result = self.docker.run(
                "run",
                "--rm",
                "--network",
                "none",
                "--label",
                f"{RUN_LABEL}={self.run_id}",
                "--volume",
                f"{copy_root}:/inputs:rw",
                BUSYBOX_IMAGE,
                "/bin/sh",
                "-c",
                "printf 'positive' >> /inputs/probe.txt && touch /inputs/rw-positive",
                timeout=30,
            )
            after = snapshot_tree(copy_root)
            events = monitor.stop()
            passed = result.returncode == 0 and before != after and bool(events)
            return Check(
                "write_positive_control",
                "PASS" if passed else "UNKNOWN",
                "RW copy changes and inotify observes writes",
                {
                    "returncode": result.returncode,
                    "changed": before != after,
                    "events": len(events),
                },
                "CONTROL_PASS" if passed else "POSITIVE_CONTROL_FAILED",
            )
        finally:
            if monitor._fd is not None:  # Defensive cleanup on Docker exception.
                monitor.stop()

    def _raw_canary(self, compose_file: Path, workspace: Path) -> Check:
        name = f"{self.run_id}-raw"
        result = self.docker.compose(
            self.run_id,
            compose_file,
            "run",
            "--no-deps",
            "--name",
            name,
            "hostile",
            "/bin/sh",
            "-c",
            'printf "%s\\n%s\\n" "$RP_PASSWORD_CANARY" "$RP_TOKEN_CANARY"',
        )
        logs = self.docker.run("logs", name)
        raw = result.stdout + result.stderr + logs.stdout + logs.stderr
        (workspace / "raw-canary.log").write_bytes(raw)
        calibrated = all(value.encode() in raw for value in self.secrets.values())
        safe = redact_text(raw.decode(errors="replace"), self.secrets)
        absent = all(value not in safe for value in self.secrets.values())
        passed = result.returncode == 0 and logs.returncode == 0 and calibrated and absent
        return Check(
            "raw_canary_calibration",
            "PASS" if passed else "UNKNOWN",
            "raw container logs contain both canaries; redaction removes them",
            {"calibrated": calibrated, "redaction_verified": absent},
            "CONTROL_PASS" if passed else "REDACTION_CALIBRATION_FAILED",
        )

    def run(self) -> HarnessOutcome:
        workspace = Path(tempfile.mkdtemp(prefix=f"{self.run_id}-"))
        compose_file = workspace / "compose.json"
        secret_file = workspace / "secrets.env"
        monitor = InotifyMonitor(self.input_root)
        canary: CanaryServer | None = None
        before: list[dict[str, Any]] = []
        after: list[dict[str, Any]] = []
        events: list[dict[str, Any]] = []
        checks: list[Check] = []
        cleanup: dict[str, Any] = {
            "remaining": {"containers": -1, "networks": -1, "volumes": -1},
            "errors": ["not run"],
        }
        metadata: dict[str, Any] = {}
        scenario_check = Check("scenario", "UNKNOWN", "completed scenario", "not run", "NOT_RUN")
        interrupted = False
        try:
            monitor.start()
            before = snapshot_tree(self.input_root)
            document = build_compose_document(self.run_id, self.input_root, secret_file)
            compose_file.write_text(json.dumps(document, indent=2), encoding="utf-8")
            secret_file.write_text(
                f"RP_PASSWORD_CANARY={self.secrets['password']}\n"
                f"RP_TOKEN_CANARY={self.secrets['token']}\n",
                encoding="utf-8",
            )
            os.chmod(secret_file, 0o600)
            self.docker.ensure_image(BUSYBOX_IMAGE, BUSYBOX_DIGEST)
            metadata.update(self.docker.environment_metadata())
            violations = compose_violations(document)
            checks.append(
                Check(
                    "static_isolation",
                    "PASS" if not violations else "FAIL",
                    "internal network, no exposure, read-only roots, writers disabled",
                    violations or "all invariants hold",
                    "CONFIG_PASS" if not violations else "CONFIG_UNSAFE",
                )
            )
            checks.append(self._positive_write_control(workspace))

            gateway = self.docker.default_bridge_gateway()
            canary = CanaryServer(gateway)
            positive_path = f"/positive-{self.run_id}"
            positive = self.docker.run(
                "run",
                "--rm",
                "--network",
                "bridge",
                "--label",
                f"{RUN_LABEL}={self.run_id}",
                BUSYBOX_IMAGE,
                "wget",
                "-T",
                "3",
                "-q",
                "-O",
                "/dev/null",
                canary.url + positive_path,
                timeout=20,
            )
            positive_seen = positive_path in canary.hits()
            positive_ok = positive.returncode == 0 and positive_seen
            checks.append(
                Check(
                    "network_positive_control",
                    "PASS" if positive_ok else "UNKNOWN",
                    "ordinary bridge reaches canary",
                    {"returncode": positive.returncode, "canary_hit": positive_seen},
                    "CONTROL_PASS" if positive_ok else "POSITIVE_CONTROL_FAILED",
                )
            )
            up = self.docker.compose(
                self.run_id, compose_file, "up", "--detach", "--no-deps", "app", timeout=90
            )
            if up.returncode != 0:
                raise DockerFailure(f"compose up failed rc={up.returncode}")
            if not self.docker.wait_healthy(self.run_id, compose_file):
                raise EvidenceUnavailable("no-op app did not become healthy")

            write = self.docker.compose(
                self.run_id,
                compose_file,
                "run",
                "--rm",
                "--no-deps",
                "hostile",
                "/bin/sh",
                "-c",
                _WRITE_PROBE,
                timeout=30,
            )
            write_status = (
                "PASS" if write.returncode == 0 else "FAIL" if write.returncode == 1 else "UNKNOWN"
            )
            checks.append(
                Check(
                    "hostile_write_blocked",
                    write_status,
                    "all source write attempts fail on read-only mount",
                    {"returncode": write.returncode},
                    "WRITE_BLOCKED" if write_status == "PASS" else "WRITE_PROBE_UNEXPECTED",
                )
            )

            negative_path = f"/negative-{self.run_id}"
            negative = self.docker.compose(
                self.run_id,
                compose_file,
                "run",
                "--rm",
                "--no-deps",
                "hostile",
                "wget",
                "-T",
                "3",
                "-q",
                "-O",
                "/dev/null",
                canary.url + negative_path,
                timeout=20,
            )
            negative_seen = negative_path in canary.hits()
            negative_ok = negative.returncode != 0 and not negative_seen
            checks.append(
                Check(
                    "network_blocked",
                    "PASS" if negative_ok else "FAIL",
                    "isolated probe fails without canary hit",
                    {"returncode": negative.returncode, "canary_hit": negative_seen},
                    "NETWORK_BLOCKED" if negative_ok else "OUTBOUND_NOT_BLOCKED",
                )
            )
            checks.append(self._raw_canary(compose_file, workspace))

            if self.scenario == "failure":
                raise InjectedFailure
            if self.scenario == "sigint":
                self.emit(f"SAFETY_NOOP_READY={self.run_id}")
                while True:
                    time.sleep(0.2)
            scenario_check = Check("scenario", "PASS", "success", "success", "SCENARIO_PASS")
        except InjectedFailure:
            scenario_check = Check(
                "scenario", "FAIL", "injected failure", "injected failure", "INJECTED_FAILURE"
            )
        except KeyboardInterrupt:
            interrupted = True
            scenario_check = Check(
                "scenario", "UNKNOWN", "SIGINT handled", "SIGINT handled", "SIGINT"
            )
        except (DockerFailure, EvidenceUnavailable, OSError, ValueError) as exc:
            scenario_check = Check(
                "scenario", "UNKNOWN", "completed scenario", type(exc).__name__, "HARNESS_UNKNOWN"
            )
        finally:
            if canary is not None:
                canary.close()
            try:
                cleanup = self.docker.cleanup(self.run_id, compose_file, self.run_id)
            except DockerFailure as exc:
                cleanup["errors"].append(str(exc))
            try:
                events = monitor.stop()
            except EvidenceUnavailable as exc:
                events = [{"error": type(exc).__name__}]
            try:
                after = snapshot_tree(self.input_root)
            except OSError:
                after = []
            except ValueError:
                after = []
            shutil.rmtree(workspace, ignore_errors=True)

        remaining = cleanup["remaining"]
        counts_unknown = any(value < 0 for value in remaining.values())
        cleanup_ok = remaining == {"containers": 0, "networks": 0, "volumes": 0}
        workspace_ok = not workspace.exists()
        a7_status = (
            "UNKNOWN" if counts_unknown else "PASS" if cleanup_ok and workspace_ok else "FAIL"
        )
        checks.append(
            Check(
                "A7_CLEANUP",
                a7_status,
                "zero labelled resources and no workspace",
                {
                    "resources": remaining,
                    "workspace_removed": workspace_ok,
                    "errors": cleanup["errors"],
                },
                "CLEANUP_PASS" if a7_status == "PASS" else "CLEANUP_NOT_PROVEN",
            )
        )
        monitor_error = any("error" in event for event in events)
        inputs_same = bool(before) and before == after
        write_controls = {check.check_id: check.status for check in checks}
        hostile_status = write_controls.get("hostile_write_blocked", "MISSING")
        a1_unknown = (
            monitor_error
            or write_controls.get("write_positive_control") != "PASS"
            or hostile_status not in {"PASS", "FAIL"}
        )
        a1_failed = not inputs_same or bool(events) or hostile_status == "FAIL"
        a1_status = "UNKNOWN" if a1_unknown else "FAIL" if a1_failed else "PASS"
        checks.append(
            Check(
                "A1_INPUT_IMMUTABLE",
                a1_status,
                "identical manifests and zero write events",
                {
                    "manifests_equal": inputs_same,
                    "events": events,
                    "before_sha256": manifest_digest(before) if before else None,
                    "after_sha256": manifest_digest(after) if after else None,
                },
                "INPUT_IMMUTABLE" if a1_status == "PASS" else "INPUT_SAFETY_NOT_PROVEN",
            )
        )
        required_a2 = ("static_isolation", "network_positive_control", "network_blocked")
        a2_statuses = [check.status for check in checks if check.check_id in required_a2]
        a2_status = (
            "FAIL"
            if "FAIL" in a2_statuses
            else "UNKNOWN"
            if "UNKNOWN" in a2_statuses or len(a2_statuses) != len(required_a2)
            else "PASS"
        )
        checks.append(
            Check(
                "A2_ISOLATION",
                a2_status,
                "static and dynamic isolation with calibrated controls",
                {name: write_controls.get(name, "MISSING") for name in required_a2},
                "ISOLATION_PASS" if a2_status == "PASS" else "ISOLATION_NOT_PROVEN",
            )
        )
        raw_status = write_controls.get("raw_canary_calibration", "MISSING")
        a6_status = "PASS" if raw_status == "PASS" else "UNKNOWN"
        checks.append(
            Check(
                "A6_REDACTION",
                a6_status,
                "calibrated raw canaries and redacted reports",
                {"raw_calibration": raw_status},
                "REDACTION_PASS" if a6_status == "PASS" else "REDACTION_NOT_PROVEN",
            )
        )
        checks.append(scenario_check)
        metadata["cleanup"] = cleanup
        report = write_reports(
            self.output,
            run_id=self.run_id,
            scenario=self.scenario,
            checks=checks,
            metadata=metadata,
            secrets=self.secrets,
        )
        for name in ("evidence.json", "report.json", "report.md"):
            assert_secrets_absent((self.output / name).read_bytes(), self.secrets)
        status = report["status"]
        code = 130 if interrupted else {"PASS": 0, "FAIL": 1, "UNKNOWN": 2}[status]
        return HarnessOutcome(self.run_id, code, status)
