import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from restoreproof.contract import (
    EXPECTED_SUPPORT,
    MAX_CONTRACT_BYTES,
    REQUIRED_CHECKS,
    ContractError,
    aggregate_recovery_status,
    input_compatibility,
    load_contract,
    parse_contract,
    recovery_exit_code,
)
from restoreproof.evidence import Check, assert_secrets_absent, redact_value

CREDENTIALS = {"owner_ref": "o" * 32, "viewer_ref": "v" * 32}


def _support() -> dict[str, Any]:
    return {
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
        "compose_url": (
            "https://github.com/immich-app/immich/releases/download/v3.4.2/docker-compose.yml"
        ),
        "compose_size": 2903,
        "compose_sha256": ("1455e3f474687cb96ecb2eab23a0a7268ac5515b094022c66f3902ceb7f0a564"),
        "compose_tag_url": (
            "https://raw.githubusercontent.com/immich-app/immich/v3.4.2/docker/docker-compose.yml"
        ),
    }


def _valid_document() -> dict[str, Any]:
    users = [
        {
            "alias": "owner",
            "email": "owner@example.invalid",
            "admin": True,
            "credential_ref": "owner_ref",
        },
        {
            "alias": "viewer",
            "email": "viewer@example.invalid",
            "admin": False,
            "credential_ref": "viewer_ref",
        },
    ]
    assets = [
        {
            "alias": f"asset_{index:02d}",
            "owner": "owner",
            "original_file_name": f"rp-{index:02d}.png",
            "media_type": "image/png",
            "byte_size": 100 + index,
            "sha256": hashlib.sha256(f"rp-{index:02d}".encode()).hexdigest(),
            "path_layout": "immich_nested_upload_v1",
        }
        for index in range(1, 9)
    ]
    return {
        "contract_version": 1,
        "adapter": "immich",
        "support": _support(),
        "input": {
            "dump_format": "immich_sql_gz",
            "auth": "local_password",
            "storage_template": False,
            "external_libraries": False,
        },
        "expected": {
            "users": users,
            "assets": assets,
            "albums": [
                {
                    "alias": "album",
                    "name": "Synthetic proof",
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


def _raw(document: dict[str, Any]) -> bytes:
    return json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _load(document: dict[str, Any]):
    return parse_contract(_raw(document), CREDENTIALS)


def _node(document: dict[str, Any], path: tuple[Any, ...]) -> Any:
    node = document
    for part in path:
        node = node[part]
    return node


def _assert_invalid(document: dict[str, Any], reason_code: str) -> None:
    with pytest.raises(ContractError) as caught:
        _load(document)
    assert caught.value.reason_code == reason_code
    assert str(caught.value) == reason_code


def test_required_checks_match_adr0002() -> None:
    assert REQUIRED_CHECKS == (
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


def test_valid_contract_has_source_and_semantic_digests(tmp_path: Path) -> None:
    document = _valid_document()
    raw = _raw(document)
    loaded = parse_contract(raw, CREDENTIALS)
    assert loaded.document == document
    assert loaded.contract_sha256 == hashlib.sha256(raw).hexdigest()
    assert len(loaded.semantic_sha256) == 64
    path = tmp_path / "contract.json"
    path.write_bytes(raw)
    assert load_contract(path, CREDENTIALS) == loaded


def test_semantic_digest_canonicalizes_aliases_and_semantic_refs() -> None:
    document = _valid_document()
    reordered = copy.deepcopy(document)
    for key in ("users", "assets", "albums", "shared_links"):
        reordered["expected"][key].reverse()
    reordered["expected"]["albums"][0]["assets"].reverse()
    reordered["required_checks"].reverse()
    first = _load(document)
    second = _load(reordered)
    assert first.semantic_sha256 == second.semantic_sha256
    assert first.contract_sha256 != second.contract_sha256
    reordered["expected"]["albums"][0]["name"] = "Changed"
    assert _load(reordered).semantic_sha256 != first.semantic_sha256


@pytest.mark.parametrize(
    ("raw", "reason_code"),
    [
        (b"{", "MALFORMED_JSON"),
        (b"\xef\xbb\xbf{}", "BOM_FORBIDDEN"),
        (b"\xff", "INVALID_UTF8"),
        (b'{"value":NaN}', "NON_FINITE_NUMBER"),
        (b'{"value":Infinity}', "NON_FINITE_NUMBER"),
        (b'{"value":1,"value":2}', "DUPLICATE_KEY"),
        (b'{"outer":{"value":1,"value":2}}', "DUPLICATE_KEY"),
    ],
)
def test_strict_json_bad_inputs(raw: bytes, reason_code: str) -> None:
    with pytest.raises(ContractError) as caught:
        parse_contract(raw, CREDENTIALS)
    assert caught.value.reason_code == reason_code


def test_contract_larger_than_one_mib_is_rejected_before_decoding(tmp_path: Path) -> None:
    assert MAX_CONTRACT_BYTES == 1024 * 1024
    raw = b" " * (MAX_CONTRACT_BYTES + 1)
    with pytest.raises(ContractError, match="CONTRACT_TOO_LARGE"):
        parse_contract(raw, CREDENTIALS)
    path = tmp_path / "large.json"
    path.write_bytes(raw)
    with pytest.raises(ContractError, match="CONTRACT_TOO_LARGE"):
        load_contract(path, CREDENTIALS)


@pytest.mark.parametrize(
    "path",
    [
        (),
        ("support",),
        ("input",),
        ("expected",),
        ("expected", "counts"),
        ("expected", "users", 0),
        ("expected", "assets", 0),
        ("expected", "albums", 0),
        ("expected", "albums", 0, "acl", 0),
        ("expected", "shared_links", 0),
    ],
)
def test_unknown_fields_are_rejected_at_every_level(path: tuple[Any, ...]) -> None:
    document = _valid_document()
    _node(document, path)["unexpected"] = "value"
    _assert_invalid(document, "UNKNOWN_FIELD")


@pytest.mark.parametrize("field", ["device_id", "device_asset_id"])
def test_removed_immich_device_fields_are_rejected(field: str) -> None:
    document = _valid_document()
    document["expected"]["assets"][0][field] = "unsupported-by-immich-v3.4.2"
    _assert_invalid(document, "UNKNOWN_FIELD")


@pytest.mark.parametrize("version", [True, 0, 2, "1"])
def test_unknown_contract_versions_are_not_partially_interpreted(version: Any) -> None:
    document = _valid_document()
    document["contract_version"] = version
    _assert_invalid(document, "INVALID_CONTRACT_VERSION")


def test_unknown_adapter_is_rejected() -> None:
    document = _valid_document()
    document["adapter"] = "nextcloud"
    _assert_invalid(document, "INVALID_ADAPTER")


@pytest.mark.parametrize("collection", ["users", "assets", "albums", "shared_links"])
def test_duplicate_aliases_are_rejected(collection: str) -> None:
    document = _valid_document()
    items = document["expected"][collection]
    items.append(copy.deepcopy(items[0]))
    _assert_invalid(document, "DUPLICATE_ALIAS")


@pytest.mark.parametrize(
    "path",
    [
        ("expected", "assets", 0, "owner"),
        ("expected", "albums", 0, "owner"),
        ("expected", "albums", 0, "assets", 0),
        ("expected", "albums", 0, "acl", 0, "user"),
        ("expected", "shared_links", 0, "album"),
        ("expected", "asset_open"),
    ],
)
def test_dangling_semantic_refs_are_rejected(path: tuple[Any, ...]) -> None:
    document = _valid_document()
    parent = _node(document, path[:-1])
    parent[path[-1]] = "missing"
    _assert_invalid(document, "DANGLING_REF")


@pytest.mark.parametrize("key", ["users", "assets", "albums", "shared_links"])
def test_counts_must_match_collection_lengths(key: str) -> None:
    document = _valid_document()
    document["expected"]["counts"][key] += 1
    _assert_invalid(document, "COUNT_MISMATCH")


@pytest.mark.parametrize(
    ("path", "value", "reason_code"),
    [
        (("expected", "assets", 0, "sha256"), "A" * 64, "INVALID_SHA256"),
        (("expected", "assets", 0, "sha256"), "a" * 63, "INVALID_SHA256"),
        (("expected", "assets", 0, "byte_size"), True, "INVALID_SIZE"),
        (("expected", "assets", 0, "byte_size"), -1, "INVALID_SIZE"),
        (("expected", "assets", 0, "byte_size"), "101", "INVALID_SIZE"),
        (("support", "postgres_version"), 17, "INVALID_VERSION_TYPE"),
        (("support", "compose_size"), True, "INVALID_SIZE"),
        (("support", "compose_size"), 0, "INVALID_SIZE"),
        (("support", "compose_sha256"), "A" * 64, "INVALID_SHA256"),
        (
            ("support", "immich_server_image"),
            "ghcr.io/immich-app/immich-server:v3.4.2",
            "INVALID_IMAGE_DIGEST",
        ),
        (("support", "immich_source_commit"), "not-a-commit", "INVALID_VERSION_TYPE"),
        (("expected", "counts", "users"), True, "INVALID_COUNT"),
        (("expected", "users", 0, "admin"), 1, "INVALID_BOOLEAN_TYPE"),
    ],
)
def test_hash_size_version_and_boolean_types(
    path: tuple[Any, ...], value: Any, reason_code: str
) -> None:
    document = _valid_document()
    parent = _node(document, path[:-1])
    parent[path[-1]] = value
    _assert_invalid(document, reason_code)


@pytest.mark.parametrize("case", ["missing", "duplicate", "unknown", "not_list", "non_string"])
def test_required_checks_are_an_exact_nonduplicated_set(case: str) -> None:
    document = _valid_document()
    if case == "missing":
        document["required_checks"].pop()
        reason = "MISSING_REQUIRED_CHECK"
    elif case == "duplicate":
        document["required_checks"][0] = document["required_checks"][1]
        reason = "DUPLICATE_REQUIRED_CHECK"
    elif case == "unknown":
        document["required_checks"][0] = "container_health"
        reason = "UNKNOWN_REQUIRED_CHECK"
    elif case == "not_list":
        document["required_checks"] = "users"
        reason = "INVALID_ARRAY_TYPE"
    else:
        document["required_checks"][0] = 1
        reason = "INVALID_REQUIRED_CHECK"
    _assert_invalid(document, reason)


@pytest.mark.parametrize(
    "layout",
    [
        "/absolute/path",
        "../parent",
        "upload/*",
        "upload/{user.id}",
        "immich_nested_upload_v2",
    ],
)
def test_absolute_parent_glob_and_custom_path_templates_are_rejected(layout: str) -> None:
    document = _valid_document()
    document["expected"]["assets"][0]["path_layout"] = layout
    _assert_invalid(document, "UNSUPPORTED_PATH_LAYOUT")


@pytest.mark.parametrize("name", ["../rp-01.png", "/rp-01.png", "rp-*.png", "sub/rp.png"])
def test_asset_file_names_cannot_smuggle_paths_or_globs(name: str) -> None:
    document = _valid_document()
    document["expected"]["assets"][0]["original_file_name"] = name
    _assert_invalid(document, "UNSAFE_PATH")


def test_missing_credential_ref_field_is_rejected() -> None:
    document = _valid_document()
    del document["expected"]["users"][0]["credential_ref"]
    _assert_invalid(document, "MISSING_FIELD")


@pytest.mark.parametrize("secret", [None, "", 123])
def test_missing_or_invalid_resolved_secret_is_rejected_without_disclosure(secret: Any) -> None:
    credentials = dict(CREDENTIALS)
    credentials["owner_ref"] = secret
    with pytest.raises(ContractError) as caught:
        _parse_with_credentials(_valid_document(), credentials)
    assert caught.value.reason_code == "CREDENTIAL_UNAVAILABLE"
    assert all(value not in str(caught.value) for value in CREDENTIALS.values())


def _parse_with_credentials(document: dict[str, Any], credentials: dict[str, Any]):
    return parse_contract(_raw(document), credentials)


def test_validation_errors_never_echo_secret_values() -> None:
    document = _valid_document()
    document["unexpected"] = CREDENTIALS["owner_ref"]
    with pytest.raises(ContractError) as caught:
        _load(document)
    assert caught.value.reason_code == "UNKNOWN_FIELD"
    assert all(secret not in str(caught.value) for secret in CREDENTIALS.values())


def test_valid_foreign_support_and_input_are_fail_not_unknown() -> None:
    document = _valid_document()
    assert _support() == EXPECTED_SUPPORT
    compatible = input_compatibility(_load(document))
    assert compatible.status == "PASS"
    assert recovery_exit_code(compatible.status) == 0

    document["support"]["postgres_version"] = "18"
    incompatible = input_compatibility(_load(document))
    assert incompatible.status == "FAIL"
    assert incompatible.reason_code == "INPUT_INCOMPATIBLE"
    assert incompatible.evidence["mismatched_fields"] == ["support.postgres_version"]
    assert recovery_exit_code(incompatible.status) == 1

    document = _valid_document()
    document["input"]["storage_template"] = True
    incompatible_input = input_compatibility(_load(document))
    assert incompatible_input.status == "FAIL"
    assert incompatible_input.evidence["mismatched_fields"] == ["input.storage_template"]


def _passing_checks() -> list[Check]:
    return [Check(check_id, "PASS", "same", "same", "OK") for check_id in REQUIRED_CHECKS]


def test_recovery_aggregation_requires_all_mandatory_checks() -> None:
    checks = _passing_checks()
    assert aggregate_recovery_status(checks) == "PASS"
    assert recovery_exit_code(aggregate_recovery_status(checks)) == 0
    assert aggregate_recovery_status([*checks, Check("A1", "PASS", 1, 1, "OK")]) == "PASS"

    missing = _passing_checks()
    missing.pop()
    assert aggregate_recovery_status(missing) == "UNKNOWN"

    duplicated = _passing_checks()
    duplicated.append(copy.deepcopy(duplicated[0]))
    assert aggregate_recovery_status(duplicated) == "UNKNOWN"


def test_recovery_aggregation_preserves_fail_and_unknown_precedence() -> None:
    checks = _passing_checks()
    checks[1] = Check("users", "UNKNOWN", "observed", None, "NO_EVIDENCE")
    assert aggregate_recovery_status(checks) == "UNKNOWN"
    assert recovery_exit_code(aggregate_recovery_status(checks)) == 2

    checks[2] = Check("login", "FAIL", "PASS", "FAIL", "MISMATCH")
    assert aggregate_recovery_status(checks) == "FAIL"
    assert recovery_exit_code(aggregate_recovery_status(checks)) == 1
    assert [check.status for check in checks].count("UNKNOWN") == 1


def test_contract_observations_use_existing_redaction_and_absence_guard() -> None:
    check = Check(
        "login",
        "UNKNOWN",
        "credential_ref",
        f"password={CREDENTIALS['owner_ref']}",
        "NO_EVIDENCE",
        {"token": CREDENTIALS["viewer_ref"]},
    )
    safe = redact_value(check.as_dict(), CREDENTIALS)
    payload = json.dumps(safe, ensure_ascii=False).encode()
    assert_secrets_absent(payload, CREDENTIALS)
    assert safe["observed"] == "password=[REDACTED:owner_ref]"
    assert safe["evidence"]["token"] == "[REDACTED:viewer_ref]"
