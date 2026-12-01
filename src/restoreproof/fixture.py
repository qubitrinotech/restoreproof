"""Deterministic Synthetic Fixture v1 generation without performing a restore."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import re
import shutil
import struct
import tempfile
import time
import uuid
import zlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from restoreproof.contract import (
    EXPECTED_INPUT,
    EXPECTED_SUPPORT,
    MAX_CONTRACT_BYTES,
    REQUIRED_CHECKS,
    ContractError,
    input_compatibility,
    parse_contract,
)
from restoreproof.docker_ops import CommandResult, DockerClient, DockerFailure
from restoreproof.evidence import (
    Check,
    EvidenceUnavailable,
    Status,
    aggregate_status,
    assert_secrets_absent,
    redact_value,
)
from restoreproof.fixture_preflight import FixturePreflight
from restoreproof.immich import (
    NODE_CLIENT as _NODE_CLIENT,
)
from restoreproof.immich import (
    ImmichApi,
    ImmichFailure,
    ImmichUnknown,
    make_asset_binding,
)
from restoreproof.immich import (
    compose_override as _shared_compose_override,
)

OWNER_CREDENTIAL_ENV = "RESTOREPROOF_FIXTURE_OWNER_PASSWORD"
VIEWER_CREDENTIAL_ENV = "RESTOREPROOF_FIXTURE_VIEWER_PASSWORD"
DB_CREDENTIAL_ENV = "RESTOREPROOF_FIXTURE_DB_PASSWORD"
DUMP_RELATIVE_PATH = "dump/immich-v3.4.2.sql.gz"
_ENV_NAME = re.compile(r"[A-Z][A-Z0-9_]*")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")

FixtureFailure = ImmichFailure
FixtureUnknown = ImmichUnknown


@dataclass(frozen=True)
class FixtureOutcome:
    run_id: str
    exit_code: int
    status: Status


def _png_chunk(kind: bytes, payload: bytes) -> bytes:
    checksum = zlib.crc32(kind + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", checksum)


def generate_png(index: int) -> bytes:
    """Generate one unique RGBA PNG using only fixed integer inputs."""
    if type(index) is not int or not 1 <= index <= 8:
        raise ValueError("fixture PNG index must be between 1 and 8")
    width = 16
    height = 16
    scanlines = bytearray()
    for y in range(height):
        scanlines.append(0)
        for x in range(width):
            scanlines.extend(
                (
                    (index * 31 + x * 11) % 256,
                    (index * 47 + y * 13) % 256,
                    (index * 59 + x * 3 + y * 5) % 256,
                    255,
                )
            )
    header = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return b"".join(
        (
            b"\x89PNG\r\n\x1a\n",
            _png_chunk(b"IHDR", header),
            _png_chunk(b"IDAT", zlib.compress(bytes(scanlines), level=9)),
            _png_chunk(b"IEND", b""),
        )
    )


def fixture_timestamps(index: int) -> tuple[str, str]:
    created = datetime(2024, 1, index, 12, 0, tzinfo=UTC)
    modified = created + timedelta(minutes=5)
    return tuple(
        value.isoformat(timespec="milliseconds").replace("+00:00", "Z")
        for value in (created, modified)
    )


def build_expected_document() -> dict[str, Any]:
    assets = []
    for index in range(1, 9):
        payload = generate_png(index)
        assets.append(
            {
                "alias": f"asset_{index:02d}",
                "owner": "owner",
                "original_file_name": f"rp-{index:02d}.png",
                "media_type": "image/png",
                "byte_size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "path_layout": "immich_nested_upload_v1",
            }
        )
    return {
        "contract_version": 1,
        "adapter": "immich",
        "support": dict(EXPECTED_SUPPORT),
        "input": dict(EXPECTED_INPUT),
        "expected": {
            "users": [
                {
                    "alias": "owner",
                    "email": "owner@restoreproof.invalid",
                    "admin": True,
                    "credential_ref": f"env:{OWNER_CREDENTIAL_ENV}",
                },
                {
                    "alias": "viewer",
                    "email": "viewer@restoreproof.invalid",
                    "admin": False,
                    "credential_ref": f"env:{VIEWER_CREDENTIAL_ENV}",
                },
            ],
            "assets": assets,
            "albums": [
                {
                    "alias": "album",
                    "name": "RestoreProof Synthetic",
                    "owner": "owner",
                    "assets": ["asset_01", "asset_02", "asset_03"],
                    "acl": [{"user": "viewer", "role": "viewer"}],
                }
            ],
            "shared_links": [
                {
                    "alias": "album_link",
                    "album": "album",
                    "allow_download": True,
                    "allow_upload": False,
                    "password_protected": False,
                    "expiry": "never",
                }
            ],
            "counts": {"users": 2, "assets": 8, "albums": 1, "shared_links": 1},
            "asset_open": "asset_01",
        },
        "required_checks": list(REQUIRED_CHECKS),
    }


def expected_contract_bytes() -> bytes:
    return (
        json.dumps(build_expected_document(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode()


def resolve_credentials(
    document: dict[str, Any], environ: Mapping[str, str]
) -> tuple[dict[str, str], dict[str, str]]:
    """Resolve env refs without retaining values in contract or evidence."""
    credentials: dict[str, str] = {}
    secrets: dict[str, str] = {}
    for user in document["expected"]["users"]:
        alias = user["alias"]
        reference = user["credential_ref"]
        if not reference.startswith("env:") or _ENV_NAME.fullmatch(reference[4:]) is None:
            raise ValueError("fixture credential_ref must name an environment variable")
        value = environ.get(reference[4:], "")
        if len(value) < 16 or "\n" in value or "\r" in value:
            raise ValueError(
                "fixture credentials must be single-line values of at least 16 characters"
            )
        credentials[reference] = value
        secrets[f"{alias}_password"] = value
    database = environ.get(DB_CREDENTIAL_ENV, "")
    if len(database) < 16 or "\n" in database or "\r" in database:
        raise ValueError("fixture database credential must contain at least 16 characters")
    secrets["database_password"] = database
    if len(set(secrets.values())) != len(secrets):
        raise ValueError("fixture credentials must be distinct")
    return credentials, secrets


class FixtureGenerator:
    def __init__(
        self,
        contract_path: Path,
        output: Path,
        *,
        environ: Mapping[str, str] | None = None,
        docker: DockerClient | None = None,
        preflight: FixturePreflight | None = None,
        emit: Callable[[str], None] | None = None,
    ) -> None:
        self.contract_path = contract_path.resolve()
        self.output = output.resolve()
        self.docker = docker or DockerClient()
        self.emit = emit or (lambda _line: None)
        self.run_id = f"rpf-{uuid.uuid4().hex}"
        if self.contract_path.stat().st_size > MAX_CONTRACT_BYTES:
            raise ContractError("CONTRACT_TOO_LARGE")
        raw = self.contract_path.read_bytes()
        try:
            unresolved = json.loads(raw)
            credentials, self.secrets = resolve_credentials(unresolved, environ or os.environ)
        except json.JSONDecodeError as exc:
            raise ValueError("fixture contract is not valid JSON") from exc
        except KeyError as exc:
            raise ValueError("fixture contract has no expected users") from exc
        self.contract = parse_contract(raw, credentials)
        compatibility = input_compatibility(self.contract)
        if compatibility.status != "PASS":
            raise FixtureFailure("fixture contract is outside the accepted support matrix")
        if self.output.exists() and any(self.output.iterdir()):
            raise ValueError("fixture output directory must be empty")
        self.preflight = preflight or FixturePreflight(docker=self.docker)
        self.base_compose = Path()
        self.override_compose = Path()
        self.env_file = Path()
        self.bindings: dict[str, Any] = {}
        self.asset_evidence: list[dict[str, Any]] = []
        self.dump_evidence: dict[str, Any] = {}

    @property
    def media_root(self) -> Path:
        return self.output / "media"

    def _compose(self, *args: str, timeout: float = 60) -> CommandResult:
        return self.docker.compose(
            self.run_id,
            self.base_compose,
            "--file",
            str(self.override_compose),
            "--env-file",
            str(self.env_file),
            *args,
            timeout=timeout,
        )

    def _compose_stdin(self, payload: bytes, *args: str, timeout: float = 60) -> CommandResult:
        return self.docker.compose_stdin(
            self.run_id,
            self.base_compose,
            payload,
            "--file",
            str(self.override_compose),
            "--env-file",
            str(self.env_file),
            *args,
            timeout=timeout,
        )

    def run(self) -> FixtureOutcome:
        checks: list[Check] = []
        metadata: dict[str, Any] = {
            "contract_sha256": self.contract.contract_sha256,
            "semantic_sha256": self.contract.semantic_sha256,
        }
        workspace: Path | None = None
        interrupted = False
        try:
            preflight = self.preflight.run(self.output)
            checks.extend(preflight.checks)
            metadata.update(preflight.metadata)
            if preflight.status == "FAIL":
                raise FixtureFailure("fixture preflight mismatch")
            if preflight.status != "PASS":
                raise FixtureUnknown("fixture preflight is incomplete")
            workspace = Path(tempfile.mkdtemp(prefix=f"{self.run_id}-"))
            self._prepare(workspace, preflight.compose_bytes)
            self._validate_compose()
            checks.append(
                Check(
                    "compose_isolation",
                    "PASS",
                    "pinned images, no published ports, internal network and run labels",
                    self._compose_validation,
                    "COMPOSE_ISOLATION_PASS",
                )
            )
            self._ensure_images()
            up = self._compose("up", "--detach", "database", "redis", timeout=180)
            if up.returncode != 0:
                raise FixtureUnknown("fixture database stack could not be started")
            if not self._wait_service("database", 180):
                raise FixtureUnknown("fixture database did not become healthy")
            available_pins = self._database_pins(installed=False)
            checks.append(available_pins)
            if available_pins.status != "PASS":
                raise FixtureFailure("available PostgreSQL extension pins do not match")
            up = self._compose("up", "--detach", "immich-server", timeout=180)
            if up.returncode != 0:
                raise FixtureUnknown("Immich server could not be started")
            if not self._wait_service("immich-server", 240):
                raise FixtureUnknown("Immich server did not become healthy")
            installed_pins = self._database_pins(installed=True)
            checks.append(installed_pins)
            if installed_pins.status != "PASS":
                raise FixtureFailure("installed PostgreSQL extension pins do not match")
            self._create_fixture()
            observed = self._observe_fixture()
            checks.append(observed)
            if observed.status != "PASS":
                raise FixtureFailure("source fixture semantic observation mismatch")
            self._chown_media()
            stopped = self._compose("stop", "immich-server", timeout=90)
            if stopped.returncode != 0:
                raise FixtureUnknown("Immich server could not be stopped before dump")
            self._write_dump()
            checks.append(
                Check(
                    "fixture_generation",
                    "PASS",
                    "source fixture, bindings and native dump created without restore",
                    "fixture created; real_immich_restore_performed=false",
                    "FIXTURE_CREATED",
                )
            )
        except FixtureFailure as exc:
            checks.append(
                Check(
                    "fixture_generation", "FAIL", "accepted fixture", str(exc), "FIXTURE_MISMATCH"
                )
            )
        except FixtureUnknown as exc:
            checks.append(
                Check(
                    "fixture_generation",
                    "UNKNOWN",
                    "accepted fixture",
                    str(exc),
                    "FIXTURE_UNKNOWN",
                )
            )
        except KeyboardInterrupt:
            interrupted = True
            checks.append(
                Check("fixture_generation", "UNKNOWN", "completed fixture", "SIGINT", "SIGINT")
            )
        except (DockerFailure, EvidenceUnavailable, OSError, ValueError) as exc:
            checks.append(
                Check(
                    "fixture_generation",
                    "UNKNOWN",
                    "accepted fixture",
                    type(exc).__name__,
                    "FIXTURE_OBSERVATION_UNAVAILABLE",
                )
            )
        finally:
            if workspace is not None:
                cleanup: dict[str, Any]
                try:
                    cleanup = self.docker.cleanup(
                        self.run_id,
                        self.base_compose,
                        self.run_id,
                        compose_prefix=self._compose_prefix(),
                    )
                except DockerFailure as exc:
                    cleanup = {
                        "remaining": {"containers": -1, "networks": -1, "volumes": -1},
                        "errors": [type(exc).__name__],
                    }
                shutil.rmtree(workspace, ignore_errors=True)
                remaining = cleanup["remaining"]
                counts_unknown = any(value < 0 for value in remaining.values())
                resources_zero = remaining == {"containers": 0, "networks": 0, "volumes": 0}
                workspace_removed = not workspace.exists()
                cleanup_status: Status = (
                    "UNKNOWN"
                    if counts_unknown
                    else "PASS"
                    if resources_zero and workspace_removed and not cleanup["errors"]
                    else "FAIL"
                )
                checks.append(
                    Check(
                        "fixture_cleanup",
                        cleanup_status,
                        "zero run-labelled resources and no fixture workspace",
                        {
                            "resources": remaining,
                            "workspace_removed": workspace_removed,
                            "errors": cleanup["errors"],
                        },
                        "CLEANUP_PASS" if cleanup_status == "PASS" else "CLEANUP_NOT_PROVEN",
                    )
                )
        status = aggregate_status(checks)
        code = 130 if interrupted else {"PASS": 0, "FAIL": 1, "UNKNOWN": 2}[status]
        self._write_outputs(status, checks, metadata)
        return FixtureOutcome(self.run_id, code, status)

    def _compose_prefix(self) -> tuple[str, ...]:
        return (
            "--file",
            str(self.override_compose),
            "--env-file",
            str(self.env_file),
        )

    def _prepare(self, workspace: Path, compose_bytes: bytes | None) -> None:
        if compose_bytes is None:
            raise FixtureUnknown("official Compose bytes are unavailable")
        self.output.mkdir(parents=True, exist_ok=True)
        self.media_root.mkdir()
        (self.output / "dump").mkdir()
        self.base_compose = workspace / "docker-compose.yml"
        self.override_compose = workspace / "fixture.override.yml"
        self.env_file = workspace / ".env"
        self.base_compose.write_bytes(compose_bytes)
        self.override_compose.write_text(
            _compose_override(self.run_id), encoding="utf-8", newline="\n"
        )
        env_values = {
            "IMMICH_VERSION": EXPECTED_SUPPORT["immich_version"],
            "UPLOAD_LOCATION": str(self.media_root),
            "DB_DATA_LOCATION": str(workspace / "db-data"),
            "DB_USERNAME": "immich",
            "DB_DATABASE_NAME": "immich",
            "DB_PASSWORD": self.secrets["database_password"],
        }
        self.env_file.write_text(
            "".join(f"{key}={value}\n" for key, value in env_values.items()),
            encoding="utf-8",
            newline="\n",
        )
        os.chmod(self.env_file, 0o600)

    def _validate_compose(self) -> None:
        result = self._compose("config", "--format", "json", timeout=60)
        if result.returncode != 0:
            raise FixtureUnknown("resolved Compose config could not be measured")
        try:
            document = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise FixtureUnknown("resolved Compose config is invalid") from exc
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
            if service.get("labels", {}).get("restoreproof.run_id") != self.run_id:
                violations.append(f"{name}.label")
            networks = service.get("networks", {})
            if set(networks) != {"restore"}:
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
        if database_volume.get("labels", {}).get("restoreproof.run_id") != self.run_id:
            violations.append("database.volume_label")
        if violations:
            raise FixtureFailure(f"resolved Compose violations: {','.join(violations)}")
        self._compose_validation = {
            "images": True,
            "no_published_ports": True,
            "internal_network": True,
            "run_labels": True,
            "named_database_volume": True,
        }

    def _ensure_images(self) -> None:
        for key in ("immich_server_image", "postgres_image", "valkey_image"):
            image = EXPECTED_SUPPORT[key]
            self.docker.ensure_image(image, image.rsplit("@", 1)[1])

    def _wait_service(self, service: str, seconds: float) -> bool:
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            container = self._compose("ps", "--quiet", service)
            container_id = container.stdout.decode().strip()
            if container.returncode == 0 and container_id:
                state = self.docker.run(
                    "inspect",
                    container_id,
                    "--format",
                    "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}",
                )
                if state.returncode != 0:
                    raise FixtureUnknown("container state could not be measured")
                values = state.stdout.decode().strip().split()
                if values[:1] in (["exited"], ["dead"]):
                    return False
                if len(values) == 2 and values[0] == "running" and values[1] == "healthy":
                    return True
            time.sleep(0.2)
        return False

    def _sql_json(self, sql: str) -> Any:
        result = self._compose(
            "exec",
            "-T",
            "database",
            "psql",
            "--username=immich",
            "--dbname=immich",
            "--no-psqlrc",
            "--set",
            "ON_ERROR_STOP=on",
            "--tuples-only",
            "--no-align",
            "--command",
            sql,
            timeout=60,
        )
        if result.returncode != 0:
            raise FixtureUnknown("fixture SQL observation failed")
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise FixtureUnknown("fixture SQL observation was not JSON") from exc

    def _database_pins(self, *, installed: bool) -> Check:
        relation = "pg_extension" if installed else "pg_available_extensions"
        version_column = "extversion" if installed else "default_version"
        name_column = "extname" if installed else "name"
        sql = f"""
            SELECT json_build_object(
              'postgres_version', current_setting('server_version'),
              'vectorchord_version',
                (SELECT {version_column} FROM {relation} WHERE {name_column} = 'vchord'),
              'pgvector_version',
                (SELECT {version_column} FROM {relation} WHERE {name_column} = 'vector')
            )
        """
        observed = self._sql_json(sql)
        if type(observed) is not dict:
            raise FixtureUnknown("database pin observation has an invalid type")
        expected = {
            "postgres_version": EXPECTED_SUPPORT["postgres_version"],
            "vectorchord_version": EXPECTED_SUPPORT["vectorchord_version"],
            "pgvector_version": EXPECTED_SUPPORT["pgvector_version"],
        }
        numeric_postgres = _postgres_numeric_version(observed.get("postgres_version"))
        observed["postgres_version_numeric"] = numeric_postgres
        mismatches = [
            key
            for key, value in expected.items()
            if (
                key != "postgres_version"
                and observed.get(key) != value
                or key == "postgres_version"
                and numeric_postgres is not None
                and numeric_postgres != value
            )
        ]
        unavailable = [] if numeric_postgres is not None else ["postgres_version"]
        status: Status = "FAIL" if mismatches else "UNKNOWN" if unavailable else "PASS"
        reason = (
            "DATABASE_PIN_MISMATCH"
            if mismatches
            else "DATABASE_PIN_UNAVAILABLE"
            if unavailable
            else "DATABASE_PINS_PASS"
        )
        return Check(
            "database_installed_pins" if installed else "database_available_pins",
            status,
            expected,
            observed,
            reason,
            {
                "mismatched_fields": mismatches,
                "unavailable": unavailable,
                "installed": installed,
            },
        )

    def _api_request(self, payload: bytes) -> CommandResult:
        return self._compose_stdin(
            payload,
            "exec",
            "-T",
            "immich-server",
            "node",
            "--input-type=module",
            "-e",
            _NODE_CLIENT,
            timeout=90,
        )

    def _create_fixture(self) -> None:
        self.api = ImmichApi(self._api_request)
        users = {user["alias"]: user for user in self.contract.document["expected"]["users"]}
        owner = users["owner"]
        viewer = users["viewer"]
        owner_document = self.api.request(
            "POST",
            "/auth/admin-sign-up",
            json_body={
                "email": owner["email"],
                "password": self.secrets["owner_password"],
                "name": "RestoreProof Owner",
            },
            expected_status=(201,),
        ).json()
        owner_id = _uuid_value(owner_document.get("id"))
        if (
            owner_document.get("email") != owner["email"]
            or owner_document.get("isAdmin") is not True
        ):
            raise FixtureFailure("owner/admin observation mismatch after sign-up")
        self.bindings = {
            "users": {"owner": owner_id},
            "assets": {},
            "albums": {},
            "shared_links": {},
        }
        self.owner_token = self._login(owner)
        viewer_document = self.api.request(
            "POST",
            "/admin/users",
            token=self.owner_token,
            json_body={
                "email": viewer["email"],
                "password": self.secrets["viewer_password"],
                "name": "RestoreProof Viewer",
                "isAdmin": False,
                "shouldChangePassword": False,
                "notify": False,
            },
            expected_status=(201,),
        ).json()
        viewer_id = _uuid_value(viewer_document.get("id"))
        if (
            viewer_document.get("email") != viewer["email"]
            or viewer_document.get("isAdmin") is not False
        ):
            raise FixtureFailure("viewer observation mismatch after creation")
        self.bindings["users"]["viewer"] = viewer_id
        self.viewer_token = self._login(viewer)
        for index in range(1, 9):
            alias = f"asset_{index:02d}"
            created, modified = fixture_timestamps(index)
            response = self.api.request(
                "POST",
                "/assets",
                token=self.owner_token,
                multipart={
                    "fields": {
                        "filename": f"rp-{index:02d}.png",
                        "fileCreatedAt": created,
                        "fileModifiedAt": modified,
                    },
                    "file_name": f"rp-{index:02d}.png",
                    "file_base64": base64.b64encode(generate_png(index)).decode(),
                },
                expected_status=(201,),
            ).json()
            if response.get("status") != "created":
                raise FixtureUnknown(f"upload did not create {alias}")
            self.bindings["assets"][alias] = {"asset_id": _uuid_value(response.get("id"))}
        asset_ids = [
            self.bindings["assets"][f"asset_{index:02d}"]["asset_id"] for index in range(1, 4)
        ]
        album = self.api.request(
            "POST",
            "/albums",
            token=self.owner_token,
            json_body={
                "albumName": "RestoreProof Synthetic",
                "description": "Deterministic local fixture; no production data",
                "assetIds": asset_ids,
                "albumUsers": [{"userId": viewer_id, "role": "viewer"}],
            },
            expected_status=(201,),
        ).json()
        album_id = _uuid_value(album.get("id"))
        self.bindings["albums"]["album"] = album_id
        shared_link = self.api.request(
            "POST",
            "/shared-links",
            token=self.owner_token,
            json_body={
                "type": "ALBUM",
                "albumId": album_id,
                "description": "RestoreProof synthetic album link",
                "expiresAt": None,
                "allowDownload": True,
                "allowUpload": False,
            },
            expected_status=(201,),
        ).json()
        self.bindings["shared_links"]["album_link"] = _uuid_value(shared_link.get("id"))
        key = shared_link.get("key")
        if type(key) is str and key:
            self.secrets["shared_link_key"] = key

    def _login(self, user: dict[str, Any]) -> str:
        alias = user["alias"]
        response = self.api.request(
            "POST",
            "/auth/login",
            json_body={"email": user["email"], "password": self.secrets[f"{alias}_password"]},
            expected_status=(201,),
        ).json()
        token = response.get("accessToken")
        if type(token) is not str or not token:
            raise FixtureUnknown("Immich login did not return an access token")
        self.secrets[f"{alias}_access_token"] = token
        expected_id = self.bindings.get("users", {}).get(alias)
        actual_id = response.get("userId")
        if expected_id is not None and actual_id != expected_id:
            raise FixtureFailure(f"login user mismatch for {alias}")
        if response.get("userEmail") != user["email"]:
            raise FixtureFailure(f"login email mismatch for {alias}")
        return token

    def _observe_fixture(self) -> Check:
        expected = self.contract.document["expected"]
        mismatches: list[str] = []
        users = self.api.request("GET", "/admin/users", token=self.owner_token).json()
        if type(users) is not list or len(users) != 2:
            mismatches.append("users.count")
            users = users if type(users) is list else []
        observed_users = {item.get("email"): item for item in users if type(item) is dict}
        for user in expected["users"]:
            observed = observed_users.get(user["email"], {})
            alias = user["alias"]
            if observed.get("id") != self.bindings["users"][alias]:
                mismatches.append(f"users.{alias}.id")
            if observed.get("isAdmin") is not user["admin"]:
                mismatches.append(f"users.{alias}.admin")
        for index, asset in enumerate(expected["assets"], start=1):
            alias = asset["alias"]
            asset_id = self.bindings["assets"][alias]["asset_id"]
            observed = self.api.request(
                "GET", f"/assets/{asset_id}", token=self.owner_token
            ).json()
            scalar_expectations = {
                "id": asset_id,
                "ownerId": self.bindings["users"][asset["owner"]],
                "originalFileName": asset["original_file_name"],
                "originalMimeType": asset["media_type"],
                "type": "IMAGE",
            }
            for key, value in scalar_expectations.items():
                if observed.get(key) != value:
                    mismatches.append(f"assets.{alias}.{key}")
            created, modified = fixture_timestamps(index)
            if not _same_timestamp(observed.get("fileCreatedAt"), created):
                mismatches.append(f"assets.{alias}.fileCreatedAt")
            if not _same_timestamp(observed.get("fileModifiedAt"), modified):
                mismatches.append(f"assets.{alias}.fileModifiedAt")
            try:
                binding = make_asset_binding(
                    asset_id, observed.get("originalPath"), self.bindings["users"]["owner"]
                )
                self.bindings["assets"][alias].update(binding)
                media_path = self.media_root / binding["relative_path"]
                payload = media_path.read_bytes()
                actual_hash = hashlib.sha256(payload).hexdigest()
                if len(payload) != asset["byte_size"]:
                    mismatches.append(f"assets.{alias}.byte_size")
                if actual_hash != asset["sha256"]:
                    mismatches.append(f"assets.{alias}.sha256")
                self.asset_evidence.append(
                    {
                        "alias": alias,
                        "relative_path": binding["relative_path"],
                        "byte_size": len(payload),
                        "sha256": actual_hash,
                    }
                )
            except FixtureFailure, OSError:
                mismatches.append(f"assets.{alias}.originalPath")
        open_alias = expected["asset_open"]
        open_id = self.bindings["assets"][open_alias]["asset_id"]
        opened = self.api.request(
            "GET", f"/assets/{open_id}/original", token=self.owner_token
        ).body
        if hashlib.sha256(opened).hexdigest() != generate_expected_hash(open_alias):
            mismatches.append("asset_open.sha256")
        albums = self.api.request("GET", "/albums", token=self.owner_token).json()
        if type(albums) is not list or len(albums) != 1:
            mismatches.append("albums.count")
        album_id = self.bindings["albums"]["album"]
        album = self.api.request("GET", f"/albums/{album_id}", token=self.owner_token).json()
        expected_album = expected["albums"][0]
        if album.get("albumName") != expected_album["name"]:
            mismatches.append("albums.name")
        if album.get("assetCount") != len(expected_album["assets"]):
            mismatches.append("albums.assetCount")
        links = self.api.request("GET", "/shared-links", token=self.owner_token).json()
        if type(links) is not list or len(links) != 1:
            mismatches.append("shared_links.count")
            links = links if type(links) is list else []
        if links:
            link = links[0]
            expected_link = expected["shared_links"][0]
            link_expectations = {
                "id": self.bindings["shared_links"]["album_link"],
                "type": "ALBUM",
                "allowDownload": expected_link["allow_download"],
                "allowUpload": expected_link["allow_upload"],
                "password": None,
                "expiresAt": None,
            }
            for key, value in link_expectations.items():
                if link.get(key) != value:
                    mismatches.append(f"shared_links.{key}")
            if link.get("album", {}).get("id") != album_id:
                mismatches.append("shared_links.album")
        observation = self._sql_observation(album_id)
        expected_asset_ids = sorted(
            self.bindings["assets"][alias]["asset_id"] for alias in expected_album["assets"]
        )
        if sorted(observation.get("album_assets", [])) != expected_asset_ids:
            mismatches.append("albums.membership")
        expected_acl = sorted(
            (
                (self.bindings["users"]["owner"], "owner"),
                (self.bindings["users"]["viewer"], "viewer"),
            )
        )
        observed_acl = sorted(
            (item.get("user_id") or "", item.get("role") or "")
            for item in observation.get("album_acl", [])
        )
        if observed_acl != expected_acl:
            mismatches.append("albums.acl")
        for key, expected_count in (
            ("user_count", 2),
            ("asset_count", 8),
            ("album_count", 1),
            ("shared_link_count", 1),
        ):
            if observation.get(key) != expected_count:
                mismatches.append(f"counts.{key}")
        status: Status = "FAIL" if mismatches else "PASS"
        return Check(
            "source_semantics",
            status,
            "exact ADR-0001/0002/0005 source fixture and bindings",
            {
                "counts": {
                    "users": len(users),
                    "assets": len(self.asset_evidence),
                    "albums": len(albums) if type(albums) is list else None,
                    "shared_links": len(links),
                },
                "asset_open_sha256": hashlib.sha256(opened).hexdigest(),
            },
            "SOURCE_SEMANTICS_PASS" if not mismatches else "SOURCE_SEMANTICS_MISMATCH",
            {"mismatched_fields": mismatches},
        )

    def _sql_observation(self, album_id: str) -> dict[str, Any]:
        if _UUID.fullmatch(album_id) is None:
            raise FixtureUnknown("album binding is not a UUID")
        sql = f"""
            SELECT json_build_object(
              'user_count', (SELECT count(*) FROM "user" WHERE "deletedAt" IS NULL),
              'asset_count', (SELECT count(*) FROM asset WHERE "deletedAt" IS NULL),
              'album_count', (SELECT count(*) FROM album WHERE "deletedAt" IS NULL),
              'shared_link_count', (SELECT count(*) FROM shared_link),
              'album_assets', (
                SELECT COALESCE(json_agg("assetId"::text ORDER BY "assetId"), '[]'::json)
                FROM album_asset WHERE "albumId" = '{album_id}'::uuid
              ),
              'album_acl', (
                SELECT COALESCE(
                  json_agg(json_build_object('user_id', "userId", 'role', role) ORDER BY "userId"),
                  '[]'::json
                )
                FROM album_user WHERE "albumId" = '{album_id}'::uuid
              )
            )
        """
        observed = self._sql_json(sql)
        if type(observed) is not dict:
            raise FixtureUnknown("fixture SQL observation has an invalid type")
        for key in ("user_count", "asset_count", "album_count", "shared_link_count"):
            if type(observed.get(key)) is not int:
                raise FixtureUnknown(f"fixture SQL count is unavailable: {key}")
        for key in ("album_assets", "album_acl"):
            if type(observed.get(key)) is not list:
                raise FixtureUnknown(f"fixture SQL collection is unavailable: {key}")
        return observed

    def _chown_media(self) -> None:
        result = self._compose(
            "exec",
            "-T",
            "immich-server",
            "chown",
            "-R",
            f"{os.getuid()}:{os.getgid()}",
            "/data",
            timeout=60,
        )
        if result.returncode != 0:
            raise FixtureUnknown("fixture media ownership could not be corrected")

    def _write_dump(self) -> None:
        result = self._compose(
            "exec",
            "-T",
            "database",
            "pg_dump",
            "--clean",
            "--if-exists",
            "--dbname=immich",
            "--username=immich",
            timeout=120,
        )
        if result.returncode != 0 or not result.stdout:
            raise FixtureUnknown("native Immich database dump could not be created")
        payload = gzip.compress(result.stdout, compresslevel=9, mtime=0)
        destination = self.output / DUMP_RELATIVE_PATH
        destination.write_bytes(payload)
        self.dump_evidence = {
            "path": DUMP_RELATIVE_PATH,
            "byte_size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }

    def _write_outputs(
        self, status: Status, checks: list[Check], metadata: dict[str, Any]
    ) -> None:
        self.output.mkdir(parents=True, exist_ok=True)
        unknown_count = sum(check.status == "UNKNOWN" for check in checks)
        summary = {
            "schema_version": 1,
            "run_id": self.run_id,
            "status": status,
            "contract_sha256": self.contract.contract_sha256,
            "semantic_sha256": self.contract.semantic_sha256,
            "media_root": "media",
            "assets": self.asset_evidence,
            "bindings": self.bindings,
            "dump": self.dump_evidence,
            "unknown_count": unknown_count,
            "real_immich_restore_performed": False,
        }
        evidence = {
            "schema_version": 1,
            "run_id": self.run_id,
            "status": status,
            "checks": [check.as_dict() for check in checks],
            "metadata": metadata,
            "real_immich_restore_performed": False,
        }
        _write_json_new(self.output / "fixture.json", summary, self.secrets)
        _write_json_new(self.output / "evidence.json", evidence, self.secrets)


def _write_json_new(path: Path, document: dict[str, Any], secrets: dict[str, str]) -> None:
    safe = redact_value(document, secrets)
    payload = (json.dumps(safe, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()
    assert_secrets_absent(payload, secrets)
    if path.exists():
        raise FileExistsError(path)
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_bytes(payload)
    os.replace(temporary, path)


def _postgres_numeric_version(value: Any) -> str | None:
    if type(value) is not str:
        return None
    match = re.match(r"^(\d+\.\d+(?:\.\d+)?)(?:\s|$)", value)
    return match.group(1) if match is not None else None


def _uuid_value(value: Any) -> str:
    if type(value) is not str or _UUID.fullmatch(value) is None:
        raise FixtureUnknown("Immich response did not contain a valid UUID")
    return value


def _same_timestamp(observed: Any, expected: str) -> bool:
    if type(observed) is not str:
        return False
    try:
        actual_value = datetime.fromisoformat(observed.replace("Z", "+00:00"))
        expected_value = datetime.fromisoformat(expected.replace("Z", "+00:00"))
    except ValueError:
        return False
    return actual_value == expected_value


def generate_expected_hash(alias: str) -> str:
    match = re.fullmatch(r"asset_0([1-8])", alias)
    if match is None:
        raise ValueError("unknown synthetic asset alias")
    return hashlib.sha256(generate_png(int(match.group(1)))).hexdigest()


def _compose_override(run_id: str) -> str:
    """Keep the official Compose immutable; reset its host port and isolate the stack."""
    if re.fullmatch(r"rpf-[0-9a-f]{32}", run_id) is None:
        raise ValueError("invalid fixture run ID")
    return _shared_compose_override(run_id, "synthetic-fixture")
