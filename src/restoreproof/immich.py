"""Shared Immich v3.4.2 API and storage-layout observations."""

from __future__ import annotations

import base64
import json
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from restoreproof.contract import EXPECTED_SUPPORT
from restoreproof.docker_ops import CommandResult

UUID_PATTERN = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)
NODE_CLIENT = r"""
const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
try {
  const request = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  const headers = {};
  if (request.token) headers.authorization = `Bearer ${request.token}`;
  let body;
  if (Object.hasOwn(request, 'json')) {
    headers['content-type'] = 'application/json';
    body = JSON.stringify(request.json);
  }
  if (request.multipart) {
    const form = new FormData();
    for (const [key, value] of Object.entries(request.multipart.fields)) {
      form.append(key, value);
    }
    const bytes = Buffer.from(request.multipart.file_base64, 'base64');
    form.append('assetData', new Blob([bytes], {type: 'image/png'}), request.multipart.file_name);
    body = form;
  }
  const response = await fetch(`http://127.0.0.1:2283/api${request.path}`, {
    method: request.method,
    headers,
    body,
  });
  const responseBody = Buffer.from(await response.arrayBuffer());
  const wire = {status: response.status, body: responseBody.toString('base64')};
  process.stdout.write(JSON.stringify(wire));
} catch {
  process.stderr.write('IMMICH_API_REQUEST_FAILED\n');
  process.exitCode = 1;
}
"""


class ImmichFailure(RuntimeError):
    """An observed Immich property differs from the accepted expectation."""


class ImmichUnknown(RuntimeError):
    """A mandatory Immich observation could not be obtained."""


@dataclass(frozen=True)
class ApiResponse:
    status: int
    body: bytes

    def json(self) -> Any:
        try:
            return json.loads(self.body)
        except json.JSONDecodeError as exc:
            raise ImmichUnknown("Immich API returned malformed JSON") from exc


class ImmichApi:
    """API client executed inside the isolated server container via stdin."""

    def __init__(self, request_executor: Callable[[bytes], CommandResult]) -> None:
        self.request_executor = request_executor

    def request(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        json_body: Any = None,
        multipart: dict[str, Any] | None = None,
        expected_status: tuple[int, ...] = (200,),
    ) -> ApiResponse:
        envelope: dict[str, Any] = {"method": method, "path": path}
        if token is not None:
            envelope["token"] = token
        if json_body is not None:
            envelope["json"] = json_body
        if multipart is not None:
            envelope["multipart"] = multipart
        result = self.request_executor(json.dumps(envelope).encode())
        if result.returncode != 0:
            raise ImmichUnknown("Immich API request could not be executed")
        try:
            wire = json.loads(result.stdout)
            status = wire["status"]
            body = base64.b64decode(wire["body"], validate=True)
        except (json.JSONDecodeError, KeyError, ValueError) as exc:
            raise ImmichUnknown("Immich API bridge returned an invalid response") from exc
        if type(status) is not int or status not in expected_status:
            raise ImmichUnknown(f"Immich API returned HTTP {status} for {path}")
        return ApiResponse(status, body)


def uuid_value(value: Any) -> str:
    if type(value) is not str or UUID_PATTERN.fullmatch(value) is None:
        raise ImmichUnknown("Immich response did not contain a valid UUID")
    return value


def make_asset_binding(asset_id: str, original_path: str, owner_id: str) -> dict[str, str]:
    """Bind an Immich original path to the accepted nested upload layout."""
    if type(original_path) is not str:
        raise ImmichFailure("asset original path is unavailable")
    try:
        relative = PurePosixPath(original_path).relative_to("/data")
    except ValueError as exc:
        raise ImmichFailure("asset path is outside /data") from exc
    parts = relative.parts
    if len(parts) != 5 or parts[0] != "upload" or parts[1] != owner_id:
        raise ImmichFailure("asset path does not match immich_nested_upload_v1")
    upload_uuid = parts[4].removesuffix(".png")
    if UUID_PATTERN.fullmatch(upload_uuid) is None or str(uuid.UUID(upload_uuid)) != upload_uuid:
        raise ImmichFailure("asset upload UUID is invalid")
    expected = PurePosixPath("upload", owner_id, upload_uuid[:2], upload_uuid[2:4], parts[4])
    if relative != expected or not parts[4].endswith(".png"):
        raise ImmichFailure("asset path does not match immich_nested_upload_v1")
    return {"asset_id": asset_id, "upload_uuid": upload_uuid, "relative_path": relative.as_posix()}


def compose_override(run_id: str, role: str) -> str:
    """Render the accepted isolated override without changing official Compose."""
    if re.fullmatch(r"rp[fr]-[0-9a-f]{32}", run_id) is None:
        raise ValueError("invalid Immich run ID")
    if role not in {"synthetic-fixture", "synthetic-restore"}:
        raise ValueError("unsupported Immich run role")

    def q(value: str) -> str:
        return json.dumps(value)

    labels = f'{{"restoreproof.run_id": {q(run_id)}, "restoreproof.role": {q(role)}}}'
    return f"""services:
  immich-server:
    image: {q(EXPECTED_SUPPORT["immich_server_image"])}
    container_name: {q(run_id + "-server")}
    ports: !reset []
    networks: [restore]
    labels: {labels}
    restart: "no"
    environment:
      IMMICH_WORKERS_INCLUDE: "api"
      IMMICH_MACHINE_LEARNING_ENABLED: "false"
      DB_HOSTNAME: "database"
      REDIS_HOSTNAME: "redis"
  immich-machine-learning:
    image: {q(EXPECTED_SUPPORT["immich_machine_learning_image"])}
    container_name: {q(run_id + "-machine-learning")}
    networks: [restore]
    labels: {labels}
    restart: "no"
  redis:
    image: {q(EXPECTED_SUPPORT["valkey_image"])}
    container_name: {q(run_id + "-redis")}
    networks: [restore]
    labels: {labels}
    restart: "no"
  database:
    image: {q(EXPECTED_SUPPORT["postgres_image"])}
    container_name: {q(run_id + "-database")}
    networks: [restore]
    labels: {labels}
    restart: "no"
    volumes: !override ["db-data:/var/lib/postgresql/data"]
networks:
  restore:
    driver: bridge
    internal: true
    labels: {labels}
volumes:
  model-cache:
    labels: {labels}
  db-data:
    labels: {labels}
"""


def resolved_compose_violations(document: dict[str, Any], run_id: str) -> list[str]:
    """Validate the resolved Compose observations needed by both fixture and restore."""
    violations: list[str] = []
    expected_images = {
        "immich-server": EXPECTED_SUPPORT["immich_server_image"],
        "immich-machine-learning": EXPECTED_SUPPORT["immich_machine_learning_image"],
        "redis": EXPECTED_SUPPORT["valkey_image"],
        "database": EXPECTED_SUPPORT["postgres_image"],
    }
    services = document.get("services", {})
    for name, image in expected_images.items():
        service = services.get(name, {})
        if service.get("image") != image:
            violations.append(f"{name}.image")
        if service.get("ports"):
            violations.append(f"{name}.ports")
        if service.get("labels", {}).get("restoreproof.run_id") != run_id:
            violations.append(f"{name}.label")
        if set(service.get("networks", {})) != {"restore"}:
            violations.append(f"{name}.networks")
    restore = document.get("networks", {}).get("restore", {})
    if restore.get("internal") is not True:
        violations.append("restore.internal")
    database_volumes = services.get("database", {}).get("volumes", [])
    if not any(
        volume.get("type") == "volume" and volume.get("target") == "/var/lib/postgresql/data"
        for volume in database_volumes
    ):
        violations.append("database.named_volume")
    database_volume = document.get("volumes", {}).get("db-data", {})
    if database_volume.get("labels", {}).get("restoreproof.run_id") != run_id:
        violations.append("database.volume_label")
    return violations
