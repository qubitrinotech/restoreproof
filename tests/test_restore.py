import gzip
import json
from pathlib import Path

import pytest

from restoreproof.evidence import Check
from restoreproof.fixture import (
    DB_CREDENTIAL_ENV,
    OWNER_CREDENTIAL_ENV,
    VIEWER_CREDENTIAL_ENV,
    expected_contract_bytes,
    generate_png,
)
from restoreproof.fixture_preflight import HttpResponse, PreflightResult
from restoreproof.immich import ApiResponse
from restoreproof.restore import (
    _SEARCH_PATH_SOURCE,
    _SEARCH_PATH_TARGET,
    EXPECTED_LATEST_MIGRATION,
    RestoreFailure,
    RestoreInputError,
    RestoreRun,
)

ENV = {
    OWNER_CREDENTIAL_ENV: "o" * 32,
    VIEWER_CREDENTIAL_ENV: "v" * 32,
    DB_CREDENTIAL_ENV: "d" * 32,
}
OWNER_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
VIEWER_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
ALBUM_ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
LINK_ID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"


def _native_dump() -> bytes:
    sql = b"-- PostgreSQL database dump\n" + _SEARCH_PATH_SOURCE + b"\nSELECT 1;\n"
    return gzip.compress(sql, mtime=0)


def _inputs(root: Path) -> tuple[Path, Path, Path, Path]:
    contract = root / "contract.json"
    contract.write_bytes(expected_contract_bytes())
    dump = root / "dump.sql.gz"
    dump.write_bytes(_native_dump())
    media = root / "media"
    media.mkdir()
    (media / "placeholder").write_bytes(b"input")
    output = root / "output"
    return contract, dump, media, output


class StubPreflight:
    def __init__(self, status: str) -> None:
        self.status = status

    def run(self, _output: Path) -> PreflightResult:
        check = Check("environment_compatible", self.status, "compatible", self.status, "TEST")
        return PreflightResult([check], {"host": {}, "resources": {}}, b"compose")


class StubHttp:
    def __init__(self, latest: str = EXPECTED_LATEST_MIGRATION) -> None:
        self.latest = latest

    def get(self, _url: str, *, limit: int, timeout: int = 20) -> HttpResponse:
        assert limit > 0
        return HttpResponse(200, {}, f"1744910873969-InitialMigration\n{self.latest}\n".encode())


class FakeDocker:
    def __init__(self) -> None:
        self.cleanup_calls = []

    def cleanup(self, project, compose_file, run_id, *, compose_prefix=()):
        self.cleanup_calls.append((project, compose_file, run_id, compose_prefix))
        return {"remaining": {"containers": 0, "networks": 0, "volumes": 0}, "errors": []}


def _runner(
    root: Path,
    *,
    status: str = "PASS",
    docker: FakeDocker | None = None,
    latest: str = EXPECTED_LATEST_MIGRATION,
) -> RestoreRun:
    contract, dump, media, output = _inputs(root)
    return RestoreRun(
        contract,
        dump,
        media,
        output,
        environ=ENV,
        docker=docker or FakeDocker(),
        preflight=StubPreflight(status),
        http=StubHttp(latest),
    )


def test_dump_transform_matches_official_restore(tmp_path: Path) -> None:
    restore = _runner(tmp_path)
    payload = restore._load_dump()
    assert payload.count(_SEARCH_PATH_TARGET) == 1
    assert _SEARCH_PATH_SOURCE not in payload
    assert b"SELECT 1;" in payload


def test_dump_requires_exactly_one_search_path_marker(tmp_path: Path) -> None:
    restore = _runner(tmp_path)
    restore.dump_path.write_bytes(gzip.compress(b"-- PostgreSQL database dump\n", mtime=0))
    with pytest.raises(RestoreFailure):
        restore._load_dump()


@pytest.mark.parametrize(
    ("preflight_status", "expected_status", "expected_code"),
    [("FAIL", "FAIL", 1), ("UNKNOWN", "UNKNOWN", 2)],
)
def test_preflight_stops_before_workspace_and_materializes_required_checks(
    tmp_path: Path,
    preflight_status: str,
    expected_status: str,
    expected_code: int,
) -> None:
    docker = FakeDocker()
    restore = _runner(tmp_path, status=preflight_status, docker=docker)
    outcome = restore.run()
    assert outcome.status == expected_status
    assert outcome.exit_code == expected_code
    assert docker.cleanup_calls == []
    report = json.loads((tmp_path / "output" / "report.json").read_text())
    assert report["status"] == expected_status
    required = {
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
    }
    checks = {check["id"]: check for check in report["checks"]}
    assert required <= set(checks)
    assert all(checks[name]["status"] == "UNKNOWN" for name in required)
    for value in ENV.values():
        assert value.encode() not in (tmp_path / "output" / "report.json").read_bytes()


def test_schema_order_mismatch_stops_before_workspace(tmp_path: Path) -> None:
    docker = FakeDocker()
    restore = _runner(tmp_path, docker=docker, latest="9999999999999-Other")
    outcome = restore.run()
    assert outcome.status == "FAIL"
    assert outcome.exit_code == 1
    assert docker.cleanup_calls == []
    report = json.loads((tmp_path / "output" / "report.json").read_text())
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["schema_source"]["status"] == "FAIL"


def test_sigint_uses_cleanup_and_removes_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker = FakeDocker()
    restore = _runner(tmp_path, docker=docker)
    workspaces = []

    def prepare(workspace: Path, _compose: bytes) -> None:
        workspaces.append(workspace)
        restore.base_compose = workspace / "docker-compose.yml"
        restore.override_compose = workspace / "override.yml"
        restore.env_file = workspace / ".env"
        restore.base_compose.write_bytes(b"base")

    def interrupt() -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(restore, "_prepare", prepare)
    monkeypatch.setattr(restore, "_validate_compose", interrupt)
    outcome = restore.run()
    assert outcome.status == "UNKNOWN"
    assert outcome.exit_code == 130
    assert len(docker.cleanup_calls) == 1
    assert not workspaces[0].exists()
    report = json.loads((tmp_path / "output" / "report.json").read_text())
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["restore_cleanup"]["status"] == "PASS"


def test_output_inside_media_is_rejected(tmp_path: Path) -> None:
    contract, dump, media, _output = _inputs(tmp_path)
    with pytest.raises(RestoreInputError):
        RestoreRun(contract, dump, media, media / "output", environ=ENV, docker=FakeDocker())


class FakeSemanticApi:
    def __init__(self, rows: list[dict], payloads: dict[str, bytes]) -> None:
        self.rows = rows
        self.payloads = payloads
        self.by_id = {row["id"]: row for row in rows}

    @staticmethod
    def _json(value, status: int = 200) -> ApiResponse:
        return ApiResponse(status, json.dumps(value).encode())

    def request(self, method: str, path: str, **kwargs) -> ApiResponse:
        if method == "POST" and path == "/auth/login":
            email = kwargs["json_body"]["email"]
            is_owner = email == "owner@restoreproof.invalid"
            return self._json(
                {
                    "accessToken": ("o" if is_owner else "v") * 32,
                    "userId": OWNER_ID if is_owner else VIEWER_ID,
                    "userEmail": email,
                },
                201,
            )
        if path == "/admin/users":
            return self._json(
                [
                    {"id": OWNER_ID, "email": "owner@restoreproof.invalid", "isAdmin": True},
                    {"id": VIEWER_ID, "email": "viewer@restoreproof.invalid", "isAdmin": False},
                ]
            )
        if path == "/albums":
            return self._json([{"id": ALBUM_ID}])
        if path == f"/albums/{ALBUM_ID}":
            return self._json({"albumName": "RestoreProof Synthetic", "assetCount": 3})
        if path == "/shared-links":
            return self._json(
                [
                    {
                        "id": LINK_ID,
                        "type": "ALBUM",
                        "album": {"id": ALBUM_ID},
                        "allowDownload": True,
                        "allowUpload": False,
                        "password": None,
                        "expiresAt": None,
                        "key": "k" * 32,
                    }
                ]
            )
        if path.startswith("/assets/") and path.endswith("/original"):
            asset_id = path.removeprefix("/assets/").removesuffix("/original")
            return ApiResponse(200, self.payloads[asset_id])
        if path.startswith("/assets/"):
            asset_id = path.removeprefix("/assets/")
            row = self.by_id[asset_id]
            return self._json(
                {
                    "id": asset_id,
                    "ownerId": OWNER_ID,
                    "originalFileName": row["original_file_name"],
                    "originalMimeType": "image/png",
                    "originalPath": row["original_path"],
                    "type": "IMAGE",
                }
            )
        raise AssertionError(f"unexpected API request: {method} {path}")


def _semantic_observation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    missing_aliases: tuple[str, ...] = (),
    viewer_role: str = "viewer",
) -> tuple[RestoreRun, list[Check], dict]:
    restore = _runner(tmp_path)
    restore.expected_migrations = [EXPECTED_LATEST_MIGRATION]
    restore.restored_media_root = tmp_path / "restored"
    document = json.loads(expected_contract_bytes())
    rows = []
    payloads = {}
    album_asset_ids = []
    for index, asset in enumerate(document["expected"]["assets"], start=1):
        asset_id = f"00000000-0000-4000-8000-0000000000{index:02d}"
        upload_uuid = f"00112233-4455-4677-8899-aabbccddee{index:02d}"
        relative = f"upload/{OWNER_ID}/{upload_uuid[:2]}/{upload_uuid[2:4]}/{upload_uuid}.png"
        original_path = f"/data/{relative}"
        rows.append(
            {
                "id": asset_id,
                "owner_id": OWNER_ID,
                "original_file_name": asset["original_file_name"],
                "original_path": original_path,
            }
        )
        payload = generate_png(index)
        payloads[asset_id] = payload
        if asset["alias"] not in missing_aliases:
            destination = restore.restored_media_root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(payload)
        if index <= 3:
            album_asset_ids.append(asset_id)
    fake_api = FakeSemanticApi(rows, payloads)
    monkeypatch.setattr("restoreproof.restore.ImmichApi", lambda _executor: fake_api)

    def observe(sql: str):
        if "FROM kysely_migrations" in sql:
            return [EXPECTED_LATEST_MIGRATION]
        if "FROM asset WHERE" in sql:
            return rows
        if "FROM album_asset" in sql:
            return {
                "album_assets": sorted(album_asset_ids),
                "album_acl": [
                    {"user_id": OWNER_ID, "role": "owner"},
                    {"user_id": VIEWER_ID, "role": viewer_role},
                ],
            }
        raise AssertionError(sql)

    monkeypatch.setattr(restore, "_sql_json", observe)
    return restore, restore._observe_semantics(), document


def test_positive_semantic_observation_has_all_required_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    restore, checks, document = _semantic_observation(tmp_path, monkeypatch)
    assert {check.check_id for check in checks} == set(document["required_checks"])
    assert all(check.status == "PASS" for check in checks), {
        check.check_id: check.evidence for check in checks if check.status != "PASS"
    }
    assert len(restore.bindings["assets"]) == 8
    assert restore.bindings["albums"]["album"] == ALBUM_ID
    assert restore.bindings["shared_links"]["album_link"] == LINK_ID


def test_missing_media_has_precise_fail_without_hiding_other_semantics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = tuple(f"asset_{index:02d}" for index in range(2, 7))
    _restore, checks, _document = _semantic_observation(
        tmp_path, monkeypatch, missing_aliases=missing
    )
    by_id = {check.check_id: check for check in checks}
    assert by_id["media_links"].status == "FAIL"
    assert by_id["media_links"].observed == {"missing": list(missing)}
    assert by_id["asset_hashes"].status == "FAIL"
    assert all(
        check.status == "PASS"
        for check in checks
        if check.check_id not in {"media_links", "asset_hashes"}
    )


def test_album_acl_mismatch_preserves_expected_and_observed_roles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _restore, checks, _document = _semantic_observation(
        tmp_path, monkeypatch, viewer_role="editor"
    )
    by_id = {check.check_id: check for check in checks}
    assert by_id["album_acl"].status == "FAIL"
    assert by_id["album_acl"].expected == [("owner", "owner"), ("viewer", "viewer")]
    assert by_id["album_acl"].observed == [("owner", "owner"), ("viewer", "editor")]
    assert all(check.status == "PASS" for check in checks if check.check_id != "album_acl")
