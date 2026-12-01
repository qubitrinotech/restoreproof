"""Strict Recovery Contract v1 loading and validation without Docker."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from restoreproof.evidence import Check, Status, aggregate_status

MAX_CONTRACT_BYTES = 1024 * 1024
PATH_LAYOUT = "immich_nested_upload_v1"
REQUIRED_CHECKS = (
    "schema_version",
    "users",
    "login",
    "assets",
    "media_links",
    "asset_open",
    "album_membership",
    "album_acl",
    "shared_link_acl",
    "asset_hashes",
)
EXPECTED_SUPPORT = {
    "platform": "linux/amd64",
    "immich_version": "v3.4.2",
    "immich_server_image": (
        "ghcr.io/immich-app/immich-server:v3.4.2@sha256:"
        "fc880c1bf665b4aab1e74c15e56ab871225989cd546536e6b77e771869af06bd"
    ),
    "immich_machine_learning_image": (
        "ghcr.io/immich-app/immich-machine-learning:v3.4.2@sha256:"
        "739405742a79bd7447227c553bb62ed5491aa36acf00bc667af7f9c93b6fae91"
    ),
    "postgres_version": "17.12",
    "vectorchord_version": "1.1.1",
    "pgvector_version": "0.8.7",
    "postgres_image": (
        "ghcr.io/immich-app/postgres:17-vectorchord1.1.1-pgvector0.8.7@sha256:"
        "2b8f457726dcb8d5bf079fd1b71d3d11f9633614816ba924c08a6c4c238392cf"
    ),
    "valkey_version": "9",
    "valkey_image": (
        "docker.io/valkey/valkey:9@sha256:"
        "418652cfb58ef879d4978c33553735d7147016032d5aefaa14c828e611eb9dfd"
    ),
    "immich_source_tag": "v3.4.2",
    "immich_source_commit": "b6b4b80df113656bfa4872cab31c7319e89438a9",
    "compose_url": "https://github.com/immich-app/immich/releases/download/v3.4.2/docker-compose.yml",
    "compose_size": 2903,
    "compose_sha256": "1455e3f474687cb96ecb2eab23a0a7268ac5515b094022c66f3902ceb7f0a564",
    "compose_tag_url": (
        "https://raw.githubusercontent.com/immich-app/immich/v3.4.2/docker/docker-compose.yml"
    ),
}
EXPECTED_INPUT = {
    "dump_format": "immich_sql_gz",
    "auth": "local_password",
    "storage_template": False,
    "external_libraries": False,
}

_TOP_FIELDS = {"contract_version", "adapter", "support", "input", "expected", "required_checks"}
_SUPPORT_FIELDS = set(EXPECTED_SUPPORT)
_INPUT_FIELDS = set(EXPECTED_INPUT)
_EXPECTED_FIELDS = {"users", "assets", "albums", "shared_links", "counts", "asset_open"}
_COUNT_FIELDS = {"users", "assets", "albums", "shared_links"}
_USER_FIELDS = {"alias", "email", "admin", "credential_ref"}
_ASSET_FIELDS = {
    "alias",
    "owner",
    "original_file_name",
    "media_type",
    "byte_size",
    "sha256",
    "path_layout",
}
_ALBUM_FIELDS = {"alias", "name", "owner", "assets", "acl"}
_ACL_FIELDS = {"user", "role"}
_SHARED_LINK_FIELDS = {
    "alias",
    "album",
    "allow_download",
    "allow_upload",
    "password_protected",
    "expiry",
}
_VERSION_FIELDS = (
    "immich_version",
    "postgres_version",
    "vectorchord_version",
    "pgvector_version",
    "valkey_version",
    "immich_source_tag",
)
_IMAGE_FIELDS = (
    "immich_server_image",
    "immich_machine_learning_image",
    "postgres_image",
    "valkey_image",
)
_SHA256 = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_IMAGE = re.compile(r"[^\s]+@sha256:[0-9a-f]{64}")
_EXIT_CODES = {"PASS": 0, "FAIL": 1, "UNKNOWN": 2}


class ContractError(ValueError):
    """A safe, non-secret validation failure."""

    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


@dataclass(frozen=True)
class LoadedContract:
    """A validated contract and its source and semantic digests."""

    document: dict[str, Any]
    contract_sha256: str
    semantic_sha256: str


def _object(value: Any, fields: set[str]) -> dict[str, Any]:
    if type(value) is not dict:
        raise ContractError("INVALID_OBJECT_TYPE")
    keys = set(value)
    if not keys <= fields:
        raise ContractError("UNKNOWN_FIELD")
    if keys != fields:
        raise ContractError("MISSING_FIELD")
    return value


def _array(value: Any) -> list[Any]:
    if type(value) is not list:
        raise ContractError("INVALID_ARRAY_TYPE")
    return value


def _string(value: Any, reason_code: str = "INVALID_STRING_TYPE") -> str:
    if type(value) is not str or not value.strip():
        raise ContractError(reason_code)
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ContractError("INVALID_UNICODE") from None
    return value


def _boolean(value: Any) -> bool:
    if type(value) is not bool:
        raise ContractError("INVALID_BOOLEAN_TYPE")
    return value


def _integer(value: Any, reason_code: str = "INVALID_INTEGER_TYPE") -> int:
    if type(value) is not int or value < 0:
        raise ContractError(reason_code)
    return value


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ContractError("DUPLICATE_KEY")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise ContractError("NON_FINITE_NUMBER")


def _decode(raw: bytes) -> dict[str, Any]:
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ContractError("BOM_FORBIDDEN")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ContractError("INVALID_UTF8") from None
    try:
        document = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except ContractError:
        raise
    except json.JSONDecodeError, ValueError:
        raise ContractError("MALFORMED_JSON") from None
    return _object(document, _TOP_FIELDS)


def _validate_support(value: Any) -> None:
    support = _object(value, _SUPPORT_FIELDS)
    for key in _VERSION_FIELDS:
        _string(support[key], "INVALID_VERSION_TYPE")
    for key in ("platform", "compose_url", "compose_tag_url"):
        _string(support[key])
    for key in _IMAGE_FIELDS:
        image = _string(support[key], "INVALID_IMAGE_DIGEST")
        if _IMAGE.fullmatch(image) is None:
            raise ContractError("INVALID_IMAGE_DIGEST")
    if _SHA256.fullmatch(_string(support["compose_sha256"])) is None:
        raise ContractError("INVALID_SHA256")
    commit = _string(support["immich_source_commit"], "INVALID_VERSION_TYPE")
    if _COMMIT.fullmatch(commit) is None:
        raise ContractError("INVALID_VERSION_TYPE")
    if _integer(support["compose_size"], "INVALID_SIZE") == 0:
        raise ContractError("INVALID_SIZE")


def _validate_input(value: Any) -> None:
    input_document = _object(value, _INPUT_FIELDS)
    _string(input_document["dump_format"])
    _string(input_document["auth"])
    _boolean(input_document["storage_template"])
    _boolean(input_document["external_libraries"])


def _aliases(items: list[Any]) -> set[str]:
    aliases = [item["alias"] for item in items]
    if len(set(aliases)) != len(aliases):
        raise ContractError("DUPLICATE_ALIAS")
    return set(aliases)


def _validate_users(value: Any, credentials: Mapping[str, str]) -> list[Any]:
    users = _array(value)
    for item in users:
        user = _object(item, _USER_FIELDS)
        for key in ("alias", "email", "credential_ref"):
            _string(user[key])
        _boolean(user["admin"])
        secret = credentials.get(user["credential_ref"])
        if type(secret) is not str or not secret:
            raise ContractError("CREDENTIAL_UNAVAILABLE")
    return users


def _validate_assets(value: Any) -> list[Any]:
    assets = _array(value)
    for item in assets:
        asset = _object(item, _ASSET_FIELDS)
        for key in (
            "alias",
            "owner",
            "original_file_name",
            "media_type",
        ):
            _string(asset[key])
        file_name = asset["original_file_name"]
        if (
            file_name in {".", ".."}
            or any(character in file_name for character in "/\\*?[]")
            or any(ord(character) < 32 for character in file_name)
        ):
            raise ContractError("UNSAFE_PATH")
        _integer(asset["byte_size"], "INVALID_SIZE")
        if _SHA256.fullmatch(_string(asset["sha256"])) is None:
            raise ContractError("INVALID_SHA256")
        if asset["path_layout"] != PATH_LAYOUT:
            raise ContractError("UNSUPPORTED_PATH_LAYOUT")
    return assets


def _validate_albums(value: Any) -> list[Any]:
    albums = _array(value)
    for item in albums:
        album = _object(item, _ALBUM_FIELDS)
        for key in ("alias", "name", "owner"):
            _string(album[key])
        refs = _array(album["assets"])
        for ref in refs:
            _string(ref)
        if len(set(refs)) != len(refs):
            raise ContractError("DUPLICATE_SEMANTIC_REF")
        acl_entries = _array(album["acl"])
        acl_users = []
        for entry in acl_entries:
            acl = _object(entry, _ACL_FIELDS)
            _string(acl["user"])
            role = _string(acl["role"])
            if role not in {"viewer", "editor"}:
                raise ContractError("INVALID_ACL_ROLE")
            acl_users.append(acl["user"])
        if len(set(acl_users)) != len(acl_users):
            raise ContractError("DUPLICATE_SEMANTIC_REF")
    return albums


def _validate_shared_links(value: Any) -> list[Any]:
    shared_links = _array(value)
    for item in shared_links:
        shared_link = _object(item, _SHARED_LINK_FIELDS)
        for key in ("alias", "album", "expiry"):
            _string(shared_link[key])
        for key in ("allow_download", "allow_upload", "password_protected"):
            _boolean(shared_link[key])
    return shared_links


def _validate_expected(value: Any, credentials: Mapping[str, str]) -> None:
    expected = _object(value, _EXPECTED_FIELDS)
    users = _validate_users(expected["users"], credentials)
    assets = _validate_assets(expected["assets"])
    albums = _validate_albums(expected["albums"])
    shared_links = _validate_shared_links(expected["shared_links"])
    user_aliases = _aliases(users)
    asset_aliases = _aliases(assets)
    album_aliases = _aliases(albums)
    _aliases(shared_links)

    for asset in assets:
        if asset["owner"] not in user_aliases:
            raise ContractError("DANGLING_REF")
    for album in albums:
        if album["owner"] not in user_aliases:
            raise ContractError("DANGLING_REF")
        if any(ref not in asset_aliases for ref in album["assets"]):
            raise ContractError("DANGLING_REF")
        if any(acl["user"] not in user_aliases for acl in album["acl"]):
            raise ContractError("DANGLING_REF")
    if any(shared_link["album"] not in album_aliases for shared_link in shared_links):
        raise ContractError("DANGLING_REF")
    if _string(expected["asset_open"]) not in asset_aliases:
        raise ContractError("DANGLING_REF")

    counts = _object(expected["counts"], _COUNT_FIELDS)
    collections = {
        "users": users,
        "assets": assets,
        "albums": albums,
        "shared_links": shared_links,
    }
    for key, collection in collections.items():
        if _integer(counts[key], "INVALID_COUNT") != len(collection):
            raise ContractError("COUNT_MISMATCH")


def _validate_required_checks(value: Any) -> None:
    checks = _array(value)
    if any(type(check) is not str for check in checks):
        raise ContractError("INVALID_REQUIRED_CHECK")
    if len(set(checks)) != len(checks):
        raise ContractError("DUPLICATE_REQUIRED_CHECK")
    if any(check not in REQUIRED_CHECKS for check in checks):
        raise ContractError("UNKNOWN_REQUIRED_CHECK")
    if set(checks) != set(REQUIRED_CHECKS):
        raise ContractError("MISSING_REQUIRED_CHECK")


def validate_document(document: Any, credentials: Mapping[str, str]) -> None:
    """Validate an already decoded document without retaining credential values."""
    top = _object(document, _TOP_FIELDS)
    if type(top["contract_version"]) is not int or top["contract_version"] != 1:
        raise ContractError("INVALID_CONTRACT_VERSION")
    if top["adapter"] != "immich":
        raise ContractError("INVALID_ADAPTER")
    _validate_support(top["support"])
    _validate_input(top["input"])
    _validate_expected(top["expected"], credentials)
    _validate_required_checks(top["required_checks"])


def _canonical_expected(expected: dict[str, Any]) -> dict[str, Any]:
    canonical = dict(expected)
    for key in ("users", "assets", "shared_links"):
        canonical[key] = sorted(expected[key], key=lambda item: item["alias"])
    albums = []
    for item in sorted(expected["albums"], key=lambda album: album["alias"]):
        album = dict(item)
        album["assets"] = sorted(item["assets"])
        album["acl"] = sorted(item["acl"], key=lambda acl: acl["user"])
        albums.append(album)
    canonical["albums"] = albums
    return canonical


def parse_contract(raw: bytes, credentials: Mapping[str, str]) -> LoadedContract:
    """Parse exact source bytes and compute both required digests."""
    if len(raw) > MAX_CONTRACT_BYTES:
        raise ContractError("CONTRACT_TOO_LARGE")
    document = _decode(raw)
    validate_document(document, credentials)
    canonical = _canonical_expected(document["expected"])
    payload = json.dumps(
        canonical,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return LoadedContract(
        document=document,
        contract_sha256=hashlib.sha256(raw).hexdigest(),
        semantic_sha256=hashlib.sha256(payload).hexdigest(),
    )


def load_contract(path: Path, credentials: Mapping[str, str]) -> LoadedContract:
    """Load at most 1 MiB and reject unreadable or racing oversized inputs safely."""
    try:
        if path.stat().st_size > MAX_CONTRACT_BYTES:
            raise ContractError("CONTRACT_TOO_LARGE")
        raw = path.read_bytes()
    except ContractError:
        raise
    except OSError:
        raise ContractError("CONTRACT_UNREADABLE") from None
    return parse_contract(raw, credentials)


def input_compatibility(contract: LoadedContract) -> Check:
    """Return FAIL, never UNKNOWN, for a valid contract outside the accepted matrix."""
    document = contract.document
    mismatches = [
        f"support.{key}"
        for key, expected in EXPECTED_SUPPORT.items()
        if document["support"][key] != expected
    ]
    mismatches.extend(
        f"input.{key}"
        for key, expected in EXPECTED_INPUT.items()
        if document["input"][key] != expected
    )
    status: Status = "FAIL" if mismatches else "PASS"
    return Check(
        check_id="input_compatible",
        status=status,
        expected={"support": dict(EXPECTED_SUPPORT), "input": dict(EXPECTED_INPUT)},
        observed={"support": document["support"], "input": document["input"]},
        reason_code="INPUT_INCOMPATIBLE" if mismatches else "INPUT_COMPATIBLE",
        evidence={"mismatched_fields": mismatches},
    )


def aggregate_recovery_status(checks: Sequence[Check]) -> Status:
    """Require every mandatory observation while preserving FAIL over UNKNOWN."""
    materialized = list(checks)
    status = aggregate_status(materialized)
    if status == "FAIL":
        return "FAIL"
    required_ids = [check.check_id for check in materialized if check.check_id in REQUIRED_CHECKS]
    if len(required_ids) != len(REQUIRED_CHECKS) or set(required_ids) != set(REQUIRED_CHECKS):
        return "UNKNOWN"
    return status


def recovery_exit_code(status: Status) -> int:
    """Map PASS/FAIL/UNKNOWN to the Recovery Contract process result."""
    return _EXIT_CODES[status]
