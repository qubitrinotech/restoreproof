"""Positive Synthetic Fixture v1 restore with semantic and resource evidence."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from restoreproof.contract import (
    EXPECTED_SUPPORT,
    MAX_CONTRACT_BYTES,
    REQUIRED_CHECKS,
    ContractError,
    aggregate_recovery_status,
    input_compatibility,
    parse_contract,
    recovery_exit_code,
)
from restoreproof.docker_ops import CommandResult, DockerClient, DockerFailure
from restoreproof.evidence import (
    Check,
    EvidenceUnavailable,
    InotifyMonitor,
    Status,
    snapshot_tree,
    write_reports,
)
from restoreproof.fixture import resolve_credentials
from restoreproof.fixture_preflight import (
    ExternalObservationUnavailable,
    FixturePreflight,
    HttpClient,
)
from restoreproof.immich import (
    NODE_CLIENT,
    ImmichApi,
    ImmichFailure,
    ImmichUnknown,
    compose_override,
    make_asset_binding,
    resolved_compose_violations,
    uuid_value,
)

EXPECTED_LATEST_MIGRATION = "1792568637987-AddAssetOwnerIdUpdateIdIndex"
MIGRATION_ORDER_URL = (
    "https://raw.githubusercontent.com/immich-app/immich/"
    f"{EXPECTED_SUPPORT['immich_source_commit']}/server/src/schema/migrations/ORDER"
)
_SEARCH_PATH_SOURCE = b"SELECT pg_catalog.set_config('search_path', '', false);"
_SEARCH_PATH_TARGET = b"SELECT pg_catalog.set_config('search_path', 'public, pg_catalog', true);"
_MIGRATION_NAME = re.compile(r"[0-9]+-[A-Za-z0-9_.-]+")


class RestoreInputError(ValueError):
    """A safe, non-secret restore input failure."""


class RestoreFailure(RuntimeError):
    """An observed restore property differs from the accepted expectation."""


class RestoreUnknown(RuntimeError):
    """A mandatory restore observation could not be obtained."""


@dataclass(frozen=True)
class RestoreOutcome:
    run_id: str
    exit_code: int
    status: Status


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _file_observation(path: Path) -> dict[str, Any]:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise RestoreInputError("input is not a regular file")
    return {
        "size": info.st_size,
        "mode": format(stat.S_IMODE(info.st_mode), "04o"),
        "sha256": _sha256(path),
    }


def _manifest_bytes(manifest: list[dict[str, Any]]) -> int:
    return sum(item["size"] for item in manifest if item["type"] == "file")


def _postgres_numeric_version(value: Any) -> str | None:
    if type(value) is not str:
        return None
    match = re.match(r"^(\d+\.\d+(?:\.\d+)?)(?:\s|$)", value)
    return match.group(1) if match is not None else None


def _mismatch_check(
    check_id: str,
    expected: Any,
    observed: Any,
    mismatches: list[str],
) -> Check:
    return Check(
        check_id,
        "FAIL" if mismatches else "PASS",
        expected,
        observed,
        "SEMANTIC_MISMATCH" if mismatches else "SEMANTIC_PASS",
        {"mismatched_fields": mismatches},
    )


class RestoreRun:
    def __init__(
        self,
        contract_path: Path,
        dump_path: Path,
        media_root: Path,
        output: Path,
        *,
        environ: Mapping[str, str] | None = None,
        docker: DockerClient | None = None,
        preflight: FixturePreflight | None = None,
        http: HttpClient | None = None,
    ) -> None:
        self.contract_path = contract_path.resolve()
        self.dump_path = dump_path.resolve()
        self.media_root = media_root.resolve()
        self.output = output.resolve()
        self.docker = docker or DockerClient()
        self.http = http or HttpClient()
        self.run_id = f"rpr-{uuid.uuid4().hex}"
        if any(
            path.is_symlink()
            for path in (contract_path, dump_path, media_root, self.contract_path, self.dump_path)
        ):
            raise RestoreInputError("symlink input is unsupported")
        if not self.media_root.is_dir():
            raise RestoreInputError("restore media root is not a directory")
        if self.output == self.media_root or self.media_root in self.output.parents:
            raise RestoreInputError("restore output must be outside media input")
        if self.output.exists() and any(self.output.iterdir()):
            raise RestoreInputError("restore output directory must be empty")
        snapshot_tree(self.media_root)
        _file_observation(self.dump_path)
        if self.contract_path.stat().st_size > MAX_CONTRACT_BYTES:
            raise ContractError("CONTRACT_TOO_LARGE")
        raw = self.contract_path.read_bytes()
        try:
            unresolved = json.loads(raw)
            credentials, self.secrets = resolve_credentials(
                unresolved, os.environ if environ is None else environ
            )
        except json.JSONDecodeError as exc:
            raise RestoreInputError("restore contract is not valid JSON") from exc
        except KeyError as exc:
            raise RestoreInputError("restore contract has no expected users") from exc
        self.contract = parse_contract(raw, credentials)
        if input_compatibility(self.contract).status != "PASS":
            raise RestoreInputError("restore contract is outside the accepted support matrix")
        self.preflight = preflight or FixturePreflight(docker=self.docker)
        self.base_compose = Path()
        self.override_compose = Path()
        self.env_file = Path()
        self.restored_media_root = Path()
        self.expected_migrations: list[str] = []
        self.dump_sql = b""
        self.dump_bytes = self.dump_path.stat().st_size
        self.bindings: dict[str, Any] = {
            "users": {},
            "assets": {},
            "albums": {},
            "shared_links": {},
        }
        self.login_observations: dict[str, Any] = {}
        self.container_health: dict[str, str] = {}
        self.synthetic_restore_performed = False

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

    def _compose_prefix(self) -> tuple[str, ...]:
        return (
            "--file",
            str(self.override_compose),
            "--env-file",
            str(self.env_file),
        )

    def _input_snapshot(self) -> dict[str, Any]:
        return {
            "contract": _file_observation(self.contract_path),
            "dump": _file_observation(self.dump_path),
            "media": snapshot_tree(self.media_root),
        }

    def _monitor_roots(self) -> list[Path]:
        return sorted(
            {self.contract_path.parent, self.dump_path.parent, self.media_root},
            key=lambda path: path.as_posix(),
        )

    def _filter_events(self, root: Path, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        observed = []
        for event in events:
            if "error" in event:
                observed.append({"root": root.as_posix(), **event})
                continue
            absolute = root / event["path"]
            if (
                absolute in {self.contract_path, self.dump_path, self.media_root}
                or self.media_root in absolute.parents
            ):
                observed.append({"root": root.as_posix(), **event})
        return observed

    def _schema_order_check(self) -> Check:
        expected = {"latest": EXPECTED_LATEST_MIGRATION, "source": MIGRATION_ORDER_URL}
        try:
            response = self.http.get(MIGRATION_ORDER_URL, limit=1024 * 1024)
            if response.status != 200:
                raise ExternalObservationUnavailable("migration order unavailable")
            raw = response.body
            lines = raw.decode("utf-8").splitlines()
            if not lines or any(_MIGRATION_NAME.fullmatch(line) is None for line in lines):
                raise RestoreFailure("official migration ORDER is invalid")
        except (ExternalObservationUnavailable, UnicodeDecodeError) as exc:
            return Check(
                "schema_source",
                "UNKNOWN",
                expected,
                {"error": type(exc).__name__},
                "SCHEMA_SOURCE_UNAVAILABLE",
            )
        mismatches = [] if lines[-1] == EXPECTED_LATEST_MIGRATION else ["latest"]
        if not mismatches:
            self.expected_migrations = lines
        observed = {
            "latest": lines[-1],
            "count": len(lines),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
        return Check(
            "schema_source",
            "FAIL" if mismatches else "PASS",
            expected,
            observed,
            "SCHEMA_SOURCE_MISMATCH" if mismatches else "SCHEMA_SOURCE_PASS",
            {"mismatched_fields": mismatches},
        )

    def _load_dump(self) -> bytes:
        try:
            payload = gzip.decompress(self.dump_path.read_bytes())
        except (OSError, EOFError) as exc:
            raise RestoreFailure("restore dump is not valid gzip") from exc
        if b"PostgreSQL database dump" not in payload[:4096]:
            raise RestoreFailure("restore dump is not a native PostgreSQL dump")
        if payload.count(_SEARCH_PATH_SOURCE) != 1:
            raise RestoreFailure("restore dump search_path marker count is not one")
        return payload.replace(_SEARCH_PATH_SOURCE, _SEARCH_PATH_TARGET)

    def _prepare(self, workspace: Path, compose_bytes: bytes | None) -> None:
        if compose_bytes is None:
            raise RestoreUnknown("official Compose bytes are unavailable")
        self.restored_media_root = workspace / "media"
        shutil.copytree(self.media_root, self.restored_media_root)
        self.base_compose = workspace / "docker-compose.yml"
        self.override_compose = workspace / "restore.override.yml"
        self.env_file = workspace / ".env"
        self.base_compose.write_bytes(compose_bytes)
        self.override_compose.write_text(
            compose_override(self.run_id, "synthetic-restore"), encoding="utf-8", newline="\n"
        )
        env_values = {
            "IMMICH_VERSION": EXPECTED_SUPPORT["immich_version"],
            "UPLOAD_LOCATION": str(self.restored_media_root),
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
            raise RestoreUnknown("resolved Compose config could not be measured")
        try:
            document = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise RestoreUnknown("resolved Compose config is invalid") from exc
        violations = resolved_compose_violations(document, self.run_id)
        if violations:
            raise RestoreFailure(f"resolved Compose violations: {','.join(violations)}")
        self.compose_validation = {
            "images": True,
            "no_published_ports": True,
            "internal_network": True,
            "run_labels": True,
            "named_database_volume": True,
            "external_writers_disabled": True,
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
                    raise RestoreUnknown("container state could not be measured")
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
            raise RestoreUnknown("restore SQL observation failed")
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise RestoreUnknown("restore SQL observation was not JSON") from exc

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
            raise RestoreUnknown("database pin observation has an invalid type")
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
        return Check(
            "database_installed_pins" if installed else "database_available_pins",
            status,
            expected,
            observed,
            (
                "DATABASE_PIN_MISMATCH"
                if mismatches
                else "DATABASE_PIN_UNAVAILABLE"
                if unavailable
                else "DATABASE_PINS_PASS"
            ),
            {"mismatched_fields": mismatches, "unavailable": unavailable},
        )

    def _restore_database(self) -> None:
        result = self._compose_stdin(
            self.dump_sql,
            "exec",
            "-T",
            "database",
            "psql",
            "--username=immich",
            "--dbname=immich",
            "--no-psqlrc",
            "--single-transaction",
            "--set",
            "ON_ERROR_STOP=on",
            timeout=180,
        )
        if result.returncode != 0:
            raise RestoreFailure("native database restore transaction failed")
        self.synthetic_restore_performed = True

    def _api_request(self, payload: bytes) -> CommandResult:
        return self._compose_stdin(
            payload,
            "exec",
            "-T",
            "immich-server",
            "node",
            "--input-type=module",
            "-e",
            NODE_CLIENT,
            timeout=90,
        )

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
            raise RestoreUnknown("Immich login did not return an access token")
        self.secrets[f"{alias}_access_token"] = token
        user_id = uuid_value(response.get("userId"))
        if response.get("userEmail") != user["email"]:
            raise RestoreFailure(f"login email mismatch for {alias}")
        self.bindings["users"][alias] = user_id
        self.login_observations[alias] = {"user_id": user_id, "email_match": True}
        return token

    def _measure_resources(self) -> dict[str, Any]:
        restored_bytes = _manifest_bytes(snapshot_tree(self.restored_media_root))
        result = self._compose(
            "exec", "-T", "database", "du", "-sk", "/var/lib/postgresql/data", timeout=60
        )
        if result.returncode != 0:
            raise RestoreUnknown("database disk footprint could not be measured")
        try:
            database_kib = int(result.stdout.decode().split()[0])
        except (IndexError, UnicodeDecodeError, ValueError) as exc:
            raise RestoreUnknown("database disk footprint was not an integer") from exc
        return {
            "restored_media_bytes": restored_bytes,
            "database_data_kib": database_kib,
        }

    def _sql_album(self, album_id: str) -> dict[str, Any]:
        album_id = uuid_value(album_id)
        sql = f"""
            SELECT json_build_object(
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
            raise RestoreUnknown("album SQL observation has an invalid type")
        if (
            type(observed.get("album_assets")) is not list
            or type(observed.get("album_acl")) is not list
        ):
            raise RestoreUnknown("album SQL collections are unavailable")
        return observed

    def _observe_semantics(self) -> list[Check]:
        expected = self.contract.document["expected"]
        self.api = ImmichApi(self._api_request)
        tokens = {user["alias"]: self._login(user) for user in expected["users"]}
        owner_token = tokens["owner"]

        users = self.api.request("GET", "/admin/users", token=owner_token).json()
        if type(users) is not list:
            raise RestoreUnknown("users observation is not a list")
        observed_users = {item.get("email"): item for item in users if type(item) is dict}
        user_mismatches = []
        if len(users) != expected["counts"]["users"]:
            user_mismatches.append("users.count")
        login_mismatches = []
        for user in expected["users"]:
            alias = user["alias"]
            observed = observed_users.get(user["email"], {})
            if observed.get("id") != self.bindings["users"][alias]:
                user_mismatches.append(f"users.{alias}.id")
                login_mismatches.append(f"login.{alias}.id")
            if observed.get("isAdmin") is not user["admin"]:
                user_mismatches.append(f"users.{alias}.admin")

        migrations = self._sql_json(
            "SELECT COALESCE(json_agg(name ORDER BY \"timestamp\", name), '[]'::json) "
            "FROM kysely_migrations"
        )
        if type(migrations) is not list or any(type(item) is not str for item in migrations):
            raise RestoreUnknown("schema migration observation is invalid")
        schema_mismatches = [] if migrations == self.expected_migrations else ["migrations"]
        migration_payload = json.dumps(migrations, separators=(",", ":")).encode()

        rows = self._sql_json(
            """
            SELECT COALESCE(json_agg(json_build_object(
              'id', id::text,
              'owner_id', "ownerId"::text,
              'original_file_name', "originalFileName",
              'original_path', "originalPath"
            ) ORDER BY "originalFileName"), '[]'::json)
            FROM asset WHERE "deletedAt" IS NULL
            """
        )
        if type(rows) is not list:
            raise RestoreUnknown("asset DB observation is not a list")
        asset_mismatches = []
        if len(rows) != expected["counts"]["assets"]:
            asset_mismatches.append("assets.count")
        rows_by_name: dict[str, dict[str, Any]] = {}
        for row in rows:
            if type(row) is not dict or type(row.get("original_file_name")) is not str:
                raise RestoreUnknown("asset DB row is invalid")
            name = row["original_file_name"]
            if name in rows_by_name:
                asset_mismatches.append(f"assets.{name}.duplicate")
            rows_by_name[name] = row

        for asset in expected["assets"]:
            alias = asset["alias"]
            row = rows_by_name.get(asset["original_file_name"])
            if row is None:
                asset_mismatches.append(f"assets.{alias}.missing")
                continue
            asset_id = uuid_value(row.get("id"))
            owner_id = self.bindings["users"][asset["owner"]]
            if row.get("owner_id") != owner_id:
                asset_mismatches.append(f"assets.{alias}.owner")
            binding = make_asset_binding(asset_id, row.get("original_path"), owner_id)
            self.bindings["assets"][alias] = binding
            observed = self.api.request("GET", f"/assets/{asset_id}", token=owner_token).json()
            scalar_expectations = {
                "id": asset_id,
                "ownerId": owner_id,
                "originalFileName": asset["original_file_name"],
                "originalMimeType": asset["media_type"],
                "originalPath": row.get("original_path"),
                "type": "IMAGE",
            }
            for key, value in scalar_expectations.items():
                if observed.get(key) != value:
                    asset_mismatches.append(f"assets.{alias}.{key}")
        if len(self.bindings["assets"]) != len(expected["assets"]):
            raise RestoreFailure("restored asset bindings are incomplete")

        missing = []
        hash_mismatches = []
        asset_evidence = []
        for asset in expected["assets"]:
            alias = asset["alias"]
            relative_path = self.bindings["assets"][alias]["relative_path"]
            path = self.restored_media_root / relative_path
            if not path.is_file():
                missing.append(alias)
                hash_mismatches.append(f"asset_hashes.{alias}.missing")
                continue
            payload = path.read_bytes()
            actual_hash = hashlib.sha256(payload).hexdigest()
            if len(payload) != asset["byte_size"]:
                hash_mismatches.append(f"asset_hashes.{alias}.byte_size")
            if actual_hash != asset["sha256"]:
                hash_mismatches.append(f"asset_hashes.{alias}.sha256")
            asset_evidence.append(
                {
                    "alias": alias,
                    "relative_path": relative_path,
                    "byte_size": len(payload),
                    "sha256": actual_hash,
                }
            )
        self.asset_evidence = asset_evidence

        open_alias = expected["asset_open"]
        open_asset = next(asset for asset in expected["assets"] if asset["alias"] == open_alias)
        open_id = self.bindings["assets"][open_alias]["asset_id"]
        opened = self.api.request("GET", f"/assets/{open_id}/original", token=owner_token).body
        opened_hash = hashlib.sha256(opened).hexdigest()
        open_mismatches = []
        if len(opened) != open_asset["byte_size"]:
            open_mismatches.append("asset_open.byte_size")
        if opened_hash != open_asset["sha256"]:
            open_mismatches.append("asset_open.sha256")

        albums = self.api.request("GET", "/albums", token=owner_token).json()
        if type(albums) is not list:
            raise RestoreUnknown("albums observation is not a list")
        membership_mismatches = []
        if len(albums) != expected["counts"]["albums"]:
            membership_mismatches.append("albums.count")
        if len(albums) != 1:
            raise RestoreFailure("restored album binding is not unique")
        album_id = uuid_value(albums[0].get("id"))
        self.bindings["albums"]["album"] = album_id
        album = self.api.request("GET", f"/albums/{album_id}", token=owner_token).json()
        expected_album = expected["albums"][0]
        if album.get("albumName") != expected_album["name"]:
            membership_mismatches.append("albums.name")
        if album.get("assetCount") != len(expected_album["assets"]):
            membership_mismatches.append("albums.assetCount")
        album_observation = self._sql_album(album_id)
        id_to_alias = {
            binding["asset_id"]: alias for alias, binding in self.bindings["assets"].items()
        }
        observed_membership = sorted(
            id_to_alias.get(asset_id, f"unknown:{asset_id}")
            for asset_id in album_observation["album_assets"]
        )
        if observed_membership != sorted(expected_album["assets"]):
            membership_mismatches.append("albums.membership")

        user_id_to_alias = {value: key for key, value in self.bindings["users"].items()}
        expected_acl = sorted(
            [("owner", "owner")]
            + [(entry["user"], entry["role"]) for entry in expected_album["acl"]]
        )
        observed_acl = sorted(
            (
                user_id_to_alias.get(item.get("user_id"), "unknown"),
                item.get("role") or "unknown",
            )
            for item in album_observation["album_acl"]
        )
        acl_mismatches = [] if observed_acl == expected_acl else ["albums.acl"]

        links = self.api.request("GET", "/shared-links", token=owner_token).json()
        if type(links) is not list:
            raise RestoreUnknown("shared links observation is not a list")
        link_mismatches = []
        if len(links) != expected["counts"]["shared_links"]:
            link_mismatches.append("shared_links.count")
        if len(links) == 1:
            link = links[0]
            expected_link = expected["shared_links"][0]
            link_id = uuid_value(link.get("id"))
            self.bindings["shared_links"]["album_link"] = link_id
            key = link.get("key")
            if type(key) is str and key:
                self.secrets["shared_link_key"] = key
            link_expectations = {
                "type": "ALBUM",
                "allowDownload": expected_link["allow_download"],
                "allowUpload": expected_link["allow_upload"],
                "password": None,
                "expiresAt": None,
            }
            for key, value in link_expectations.items():
                if link.get(key) != value:
                    link_mismatches.append(f"shared_links.{key}")
            if link.get("album", {}).get("id") != album_id:
                link_mismatches.append("shared_links.album")

        checks = [
            _mismatch_check(
                "schema_version",
                {
                    "count": len(self.expected_migrations),
                    "latest": EXPECTED_LATEST_MIGRATION,
                },
                {
                    "count": len(migrations),
                    "latest": migrations[-1] if migrations else None,
                    "sha256": hashlib.sha256(migration_payload).hexdigest(),
                },
                schema_mismatches,
            ),
            _mismatch_check(
                "users",
                {
                    "count": expected["counts"]["users"],
                    "admin": {user["alias"]: user["admin"] for user in expected["users"]},
                },
                {
                    "count": len(users),
                    "admin": {
                        user["alias"]: observed_users.get(user["email"], {}).get("isAdmin")
                        for user in expected["users"]
                    },
                },
                user_mismatches,
            ),
            _mismatch_check(
                "login",
                sorted(self.bindings["users"]),
                self.login_observations,
                login_mismatches,
            ),
            _mismatch_check(
                "assets",
                expected["counts"]["assets"],
                {"count": len(rows), "aliases": sorted(self.bindings["assets"])},
                asset_mismatches,
            ),
            _mismatch_check("media_links", {"missing": []}, {"missing": missing}, missing),
            _mismatch_check(
                "asset_open",
                {"alias": open_alias, **{key: open_asset[key] for key in ("byte_size", "sha256")}},
                {"alias": open_alias, "byte_size": len(opened), "sha256": opened_hash},
                open_mismatches,
            ),
            _mismatch_check(
                "album_membership",
                sorted(expected_album["assets"]),
                observed_membership,
                membership_mismatches,
            ),
            _mismatch_check("album_acl", expected_acl, observed_acl, acl_mismatches),
            _mismatch_check(
                "shared_link_acl",
                {
                    "count": expected["counts"]["shared_links"],
                    "allow_download": expected["shared_links"][0]["allow_download"],
                    "allow_upload": expected["shared_links"][0]["allow_upload"],
                    "password_protected": False,
                    "expiry": "never",
                },
                {
                    "count": len(links),
                    "allow_download": links[0].get("allowDownload") if len(links) == 1 else None,
                    "allow_upload": links[0].get("allowUpload") if len(links) == 1 else None,
                    "password_protected": links[0].get("password") is not None
                    if len(links) == 1
                    else None,
                    "expiry": "never"
                    if len(links) == 1 and links[0].get("expiresAt") is None
                    else "other",
                },
                link_mismatches,
            ),
            _mismatch_check(
                "asset_hashes",
                {asset["alias"]: asset["sha256"] for asset in expected["assets"]},
                asset_evidence,
                hash_mismatches,
            ),
        ]
        return checks

    def run(self) -> RestoreOutcome:
        started = time.monotonic()
        checks: list[Check] = []
        metadata: dict[str, Any] = {
            "contract_sha256": self.contract.contract_sha256,
            "semantic_sha256": self.contract.semantic_sha256,
            "production_used": False,
            "automatic_in_place_restore": False,
        }
        workspace: Path | None = None
        monitors: list[InotifyMonitor] = []
        before: dict[str, Any] | None = None
        after: dict[str, Any] | None = None
        input_events: list[dict[str, Any]] = []
        monitor_unknown = False
        interrupted = False
        cleanup: dict[str, Any] = {
            "remaining": {"containers": 0, "networks": 0, "volumes": 0},
            "errors": [],
        }
        resources: dict[str, Any] = {
            "duration_seconds": None,
            "dump_bytes": self.dump_bytes,
            "media_input_bytes": None,
            "restored_media_bytes": None,
            "database_data_kib": None,
        }
        try:
            before = self._input_snapshot()
            resources["media_input_bytes"] = _manifest_bytes(before["media"])
            for root in self._monitor_roots():
                monitor = InotifyMonitor(root)
                monitor.start()
                monitors.append(monitor)
            preflight = self.preflight.run(self.output)
            checks.extend(preflight.checks)
            metadata["host"] = preflight.metadata.get("host", {})
            metadata["preflight_resources"] = preflight.metadata.get("resources", {})
            if preflight.status == "FAIL":
                raise RestoreFailure("restore preflight mismatch")
            if preflight.status != "PASS":
                raise RestoreUnknown("restore preflight is incomplete")
            schema_source = self._schema_order_check()
            checks.append(schema_source)
            if schema_source.status == "FAIL":
                raise RestoreFailure("official migration ORDER mismatch")
            if schema_source.status != "PASS":
                raise RestoreUnknown("official migration ORDER is unavailable")
            self.dump_sql = self._load_dump()
            workspace = Path(tempfile.mkdtemp(prefix=f"{self.run_id}-"))
            self._prepare(workspace, preflight.compose_bytes)
            self._validate_compose()
            checks.append(
                Check(
                    "compose_isolation",
                    "PASS",
                    "pinned images, no published ports, internal network and run labels",
                    self.compose_validation,
                    "COMPOSE_ISOLATION_PASS",
                )
            )
            self._ensure_images()
            created = self._compose("create", "--no-build", timeout=180)
            if created.returncode != 0:
                raise RestoreUnknown("fresh restore containers could not be created")
            up = self._compose("up", "--detach", "database", timeout=180)
            if up.returncode != 0 or not self._wait_service("database", 180):
                raise RestoreUnknown("fresh restore database did not become healthy")
            self.container_health["database"] = "healthy"
            available_pins = self._database_pins(installed=False)
            checks.append(available_pins)
            if available_pins.status == "FAIL":
                raise RestoreFailure("available PostgreSQL extension pins do not match")
            if available_pins.status != "PASS":
                raise RestoreUnknown("available PostgreSQL extension pins are unavailable")
            self._restore_database()
            up = self._compose("up", "--detach", "redis", "immich-server", timeout=180)
            if up.returncode != 0 or not self._wait_service("immich-server", 240):
                raise RestoreUnknown("restored Immich server did not become healthy")
            self.container_health["immich-server"] = "healthy"
            installed_pins = self._database_pins(installed=True)
            checks.append(installed_pins)
            if installed_pins.status == "FAIL":
                raise RestoreFailure("installed PostgreSQL extension pins do not match")
            if installed_pins.status != "PASS":
                raise RestoreUnknown("installed PostgreSQL extension pins are unavailable")
            checks.extend(self._observe_semantics())
            resources.update(self._measure_resources())
            checks.append(
                Check(
                    "restore_execution",
                    "PASS",
                    {
                        "transaction": "completed",
                        "container_health": {
                            "database": "healthy",
                            "immich-server": "healthy",
                        },
                        "production_used": False,
                    },
                    {
                        "transaction": "completed",
                        "container_health": dict(self.container_health),
                        "production_used": False,
                    },
                    "SYNTHETIC_RESTORE_PERFORMED",
                )
            )
        except (RestoreFailure, ImmichFailure) as exc:
            checks.append(
                Check(
                    "restore_execution",
                    "FAIL",
                    "accepted synthetic restore",
                    str(exc),
                    "RESTORE_MISMATCH",
                )
            )
        except KeyboardInterrupt:
            interrupted = True
            checks.append(
                Check("restore_execution", "UNKNOWN", "completed restore", "SIGINT", "SIGINT")
            )
        except (RestoreUnknown, ImmichUnknown) as exc:
            checks.append(
                Check(
                    "restore_execution",
                    "UNKNOWN",
                    "accepted synthetic restore",
                    str(exc),
                    "RESTORE_UNKNOWN",
                )
            )
        except (DockerFailure, EvidenceUnavailable, OSError, ValueError) as exc:
            checks.append(
                Check(
                    "restore_execution",
                    "UNKNOWN",
                    "accepted synthetic restore",
                    type(exc).__name__,
                    "RESTORE_OBSERVATION_UNAVAILABLE",
                )
            )
        finally:
            if workspace is not None:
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
            for monitor in monitors:
                root = monitor.root
                try:
                    input_events.extend(self._filter_events(root, monitor.stop()))
                except EvidenceUnavailable as exc:
                    monitor_unknown = True
                    input_events.append({"root": root.as_posix(), "error": type(exc).__name__})
            try:
                after = self._input_snapshot()
            except OSError, ValueError:
                after = None

        remaining = cleanup["remaining"]
        counts_unknown = any(value < 0 for value in remaining.values())
        workspace_removed = workspace is None or not workspace.exists()
        cleanup_ok = (
            remaining == {"containers": 0, "networks": 0, "volumes": 0}
            and workspace_removed
            and not cleanup["errors"]
        )
        cleanup_status: Status = "UNKNOWN" if counts_unknown else "PASS" if cleanup_ok else "FAIL"
        checks.append(
            Check(
                "restore_cleanup",
                cleanup_status,
                "zero run-labelled resources and no restore workspace",
                {
                    "resources": remaining,
                    "workspace_removed": workspace_removed,
                    "errors": cleanup["errors"],
                },
                "CLEANUP_PASS" if cleanup_status == "PASS" else "CLEANUP_NOT_PROVEN",
            )
        )
        if before is None or after is None or monitor_unknown:
            input_status: Status = "UNKNOWN"
        elif before != after or input_events:
            input_status = "FAIL"
        else:
            input_status = "PASS"
        checks.append(
            Check(
                "input_immutable",
                input_status,
                "identical input manifests and zero write events",
                {
                    "manifests_equal": before is not None and before == after,
                    "events": input_events,
                },
                "INPUT_IMMUTABLE" if input_status == "PASS" else "INPUT_SAFETY_NOT_PROVEN",
            )
        )
        resources["duration_seconds"] = round(time.monotonic() - started, 3)
        unavailable = [key for key, value in resources.items() if value is None]
        invalid = [
            key
            for key, value in resources.items()
            if value is not None and (type(value) not in {int, float} or value <= 0)
        ]
        if resources["duration_seconds"] is not None and resources["duration_seconds"] >= 3600:
            invalid.append("duration_seconds")
        resource_status: Status = "UNKNOWN" if unavailable else "FAIL" if invalid else "PASS"
        checks.append(
            Check(
                "restore_resources",
                resource_status,
                "all resource fields positive and duration_seconds < 3600",
                resources,
                (
                    "RESOURCES_MEASURED"
                    if resource_status == "PASS"
                    else "RESOURCES_UNAVAILABLE"
                    if resource_status == "UNKNOWN"
                    else "RESOURCE_LIMIT_OR_VALUE_FAIL"
                ),
                {"unavailable": unavailable, "invalid": sorted(set(invalid))},
            )
        )
        present = {check.check_id for check in checks}
        checks.extend(
            Check(
                check_id,
                "UNKNOWN",
                "required observation",
                None,
                "REQUIRED_CHECK_NOT_OBSERVED",
            )
            for check_id in REQUIRED_CHECKS
            if check_id not in present
        )
        metadata.update(
            {
                "bindings": self.bindings,
                "assets": getattr(self, "asset_evidence", []),
                "resources": resources,
                "unknown_count": sum(check.status == "UNKNOWN" for check in checks),
                "synthetic_restore_performed": self.synthetic_restore_performed,
            }
        )
        status = aggregate_recovery_status(checks)
        report = write_reports(
            self.output,
            run_id=self.run_id,
            scenario="synthetic-restore",
            checks=checks,
            metadata=metadata,
            secrets=self.secrets,
            overall_status=status,
            title="RestoreProof recovery report",
        )
        code = 130 if interrupted else recovery_exit_code(report["status"])
        return RestoreOutcome(self.run_id, code, report["status"])
