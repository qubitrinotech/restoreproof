import base64
import gzip
import hashlib
import json
from pathlib import Path

import pytest

from restoreproof.docker_ops import CommandResult
from restoreproof.evidence import Check
from restoreproof.fixture import (
    DB_CREDENTIAL_ENV,
    OWNER_CREDENTIAL_ENV,
    VIEWER_CREDENTIAL_ENV,
    FixtureFailure,
    FixtureGenerator,
    FixtureUnknown,
    ImmichApi,
    _compose_override,
    build_expected_document,
    expected_contract_bytes,
    fixture_timestamps,
    generate_png,
    make_asset_binding,
    resolve_credentials,
)
from restoreproof.fixture_preflight import PreflightResult
from restoreproof.immich import ApiResponse

ENV = {
    OWNER_CREDENTIAL_ENV: "o" * 32,
    VIEWER_CREDENTIAL_ENV: "v" * 32,
    DB_CREDENTIAL_ENV: "d" * 32,
}
OWNER_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
UPLOAD_UUID = "00112233-4455-4677-8899-aabbccddeeff"


def _contract_file(root: Path) -> Path:
    path = root / "contract.json"
    path.write_bytes(expected_contract_bytes())
    return path


def _generator(
    root: Path,
    preflight,
    docker,
    monkeypatch: pytest.MonkeyPatch,
) -> FixtureGenerator:
    monkeypatch.setattr(
        "restoreproof.fixture.uuid.uuid4", lambda: type("FixedUuid", (), {"hex": "a" * 32})()
    )
    return FixtureGenerator(
        _contract_file(root),
        root / "output",
        environ=ENV,
        docker=docker,
        preflight=preflight,
    )


class StubPreflight:
    def __init__(self, status: str) -> None:
        self.status = status

    def run(self, _output: Path) -> PreflightResult:
        check = Check("environment_compatible", self.status, "compatible", self.status, "TEST")
        return PreflightResult([check], {"host": {}, "resources": {}}, b"compose")


class FakeDocker:
    def __init__(self) -> None:
        self.cleanup_calls = []
        self.compose_responses = []

    def cleanup(self, project, compose_file, run_id, *, compose_prefix=()):
        self.cleanup_calls.append((project, compose_file, run_id, compose_prefix))
        return {"remaining": {"containers": 0, "networks": 0, "volumes": 0}, "errors": []}

    def compose(self, project, compose_file, *args, timeout=60):
        self.cleanup_calls.append((project, compose_file, args))
        result = self.compose_responses.pop(0)
        return result


def test_static_manifest_matches_deterministic_generator() -> None:
    root = Path(__file__).parents[1]
    static = root / "fixtures" / "synthetic-immich-v1" / "recovery-contract.json"
    assert static.read_bytes() == expected_contract_bytes()
    document = build_expected_document()
    credentials, _secrets = resolve_credentials(document, ENV)
    from restoreproof.contract import parse_contract

    loaded = parse_contract(static.read_bytes(), credentials)
    assert loaded.document == document
    assert len(loaded.semantic_sha256) == 64
    assert all(
        "device_id" not in asset and "device_asset_id" not in asset
        for asset in document["expected"]["assets"]
    )


def test_eight_pngs_are_unique_valid_and_deterministic() -> None:
    payloads = [generate_png(index) for index in range(1, 9)]
    assert len(set(payloads)) == 8
    assert payloads == [generate_png(index) for index in range(1, 9)]
    assert all(payload.startswith(b"\x89PNG\r\n\x1a\n") for payload in payloads)
    assert all(payload.endswith(b"IEND\xaeB`\x82") for payload in payloads)
    document = build_expected_document()
    for index, asset in enumerate(document["expected"]["assets"], start=1):
        assert asset["byte_size"] == len(payloads[index - 1])
        assert asset["sha256"] == hashlib.sha256(payloads[index - 1]).hexdigest()
        assert fixture_timestamps(index) == fixture_timestamps(index)


def test_credentials_require_distinct_environment_values() -> None:
    document = build_expected_document()
    credentials, secrets = resolve_credentials(document, ENV)
    assert len(credentials) == 2
    assert set(secrets.values()) == set(ENV.values())
    broken = dict(ENV)
    broken[OWNER_CREDENTIAL_ENV] = "short"
    with pytest.raises(ValueError) as caught:
        resolve_credentials(document, broken)
    assert "short" not in str(caught.value)


def test_asset_binding_matches_nested_upload_uuid() -> None:
    path = f"/data/upload/{OWNER_ID}/00/11/{UPLOAD_UUID}.png"
    binding = make_asset_binding("asset-id", path, OWNER_ID)
    assert binding == {
        "asset_id": "asset-id",
        "upload_uuid": UPLOAD_UUID,
        "relative_path": f"upload/{OWNER_ID}/00/11/{UPLOAD_UUID}.png",
    }


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        f"/data/upload/{OWNER_ID}/00/{UPLOAD_UUID}.png",
        f"/data/upload/{OWNER_ID}/11/00/{UPLOAD_UUID}.png",
        f"/data/upload/{OWNER_ID}/00/11/not-a-uuid.png",
        f"/data/upload/other/00/11/{UPLOAD_UUID}.png",
    ],
)
def test_asset_binding_rejects_wrong_layout(path: str) -> None:
    with pytest.raises(FixtureFailure):
        make_asset_binding("asset-id", path, OWNER_ID)


def test_api_bridge_uses_stdin_and_bounded_binary_response() -> None:
    seen = []

    def executor(payload: bytes) -> CommandResult:
        seen.append(json.loads(payload))
        body = base64.b64encode(b"png-bytes").decode()
        wire = json.dumps({"status": 200, "body": body}).encode()
        return CommandResult(("docker",), 0, wire, b"")

    response = ImmichApi(executor).request("GET", "/assets/example", token="secret-token")
    assert response.body == b"png-bytes"
    assert seen[0]["token"] == "secret-token"


def test_api_bridge_error_does_not_echo_credentials() -> None:
    def executor(_payload: bytes) -> CommandResult:
        return CommandResult(("docker",), 1, b"", b"secret-token")

    with pytest.raises(FixtureUnknown) as caught:
        ImmichApi(executor).request("POST", "/auth/login", json_body={"password": "secret"})
    assert "secret" not in str(caught.value)


def test_api_unexpected_status_is_safe_and_explicit() -> None:
    def executor(_payload: bytes) -> CommandResult:
        wire = json.dumps({"status": 401, "body": ""}).encode()
        return CommandResult(("docker",), 0, wire, b"")

    with pytest.raises(FixtureUnknown) as caught:
        ImmichApi(executor).request("GET", "/auth/status", token="secret-token")
    assert "HTTP 401" in str(caught.value)
    assert "secret-token" not in str(caught.value)


def test_login_expects_nest_post_created(tmp_path: Path) -> None:
    generator = FixtureGenerator(
        _contract_file(tmp_path), tmp_path / "output", environ=ENV, docker=FakeDocker()
    )
    calls = []

    class FakeApi:
        def request(self, method, path, **kwargs):
            calls.append(kwargs)
            return ApiResponse(
                201,
                json.dumps(
                    {
                        "accessToken": "t" * 32,
                        "userId": OWNER_ID,
                        "userEmail": "owner@restoreproof.invalid",
                    }
                ).encode(),
            )

    generator.api = FakeApi()
    user = build_expected_document()["expected"]["users"][0]
    assert generator._login(user) == "t" * 32
    assert calls[0]["expected_status"] == (201,)
    assert calls[0]["json_body"]["password"] == ENV[OWNER_CREDENTIAL_ENV]


@pytest.mark.parametrize(
    ("preflight_status", "expected_status", "expected_code"),
    [("FAIL", "FAIL", 1), ("UNKNOWN", "UNKNOWN", 2)],
)
def test_preflight_failure_creates_no_fixture_workspace_or_stack(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    preflight_status: str,
    expected_status: str,
    expected_code: int,
) -> None:
    docker = FakeDocker()
    generator = _generator(tmp_path, StubPreflight(preflight_status), docker, monkeypatch)
    outcome = generator.run()
    assert outcome.status == expected_status
    assert outcome.exit_code == expected_code
    assert docker.cleanup_calls == []
    report = json.loads((tmp_path / "output" / "fixture.json").read_text())
    assert report["status"] == expected_status
    assert report["real_immich_restore_performed"] is False
    for value in ENV.values():
        assert value.encode() not in (tmp_path / "output" / "evidence.json").read_bytes()


@pytest.mark.parametrize(
    ("exception", "expected_status", "expected_code"),
    [(FixtureFailure("forced"), "FAIL", 1), (KeyboardInterrupt(), "UNKNOWN", 130)],
)
def test_failure_and_sigint_share_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    exception: BaseException,
    expected_status: str,
    expected_code: int,
) -> None:
    docker = FakeDocker()
    generator = _generator(tmp_path, StubPreflight("PASS"), docker, monkeypatch)
    workspaces = []

    def prepare(workspace: Path, _compose: bytes) -> None:
        workspaces.append(workspace)
        generator.base_compose = workspace / "docker-compose.yml"
        generator.override_compose = workspace / "override.yml"
        generator.env_file = workspace / ".env"
        generator.base_compose.write_bytes(b"base")

    def interrupt() -> None:
        raise exception

    monkeypatch.setattr(generator, "_prepare", prepare)
    monkeypatch.setattr(generator, "_validate_compose", interrupt)
    outcome = generator.run()
    assert outcome.status == expected_status
    assert outcome.exit_code == expected_code
    assert len(docker.cleanup_calls) == 1
    assert not workspaces[0].exists()
    evidence = json.loads((tmp_path / "output" / "evidence.json").read_text())
    cleanup = next(check for check in evidence["checks"] if check["id"] == "fixture_cleanup")
    assert cleanup["status"] == "PASS"


def test_dump_is_native_sql_gzip_and_only_hash_is_evidence(tmp_path: Path) -> None:
    docker = FakeDocker()
    docker.compose_responses = [CommandResult(("docker",), 0, b"SELECT 1;\n", b"")]
    generator = FixtureGenerator(
        _contract_file(tmp_path), tmp_path / "output", environ=ENV, docker=docker
    )
    generator.output.mkdir()
    (generator.output / "dump").mkdir()
    generator._write_dump()
    destination = generator.output / "dump" / "immich-v3.4.2.sql.gz"
    assert gzip.decompress(destination.read_bytes()) == b"SELECT 1;\n"
    assert (
        generator.dump_evidence["sha256"] == hashlib.sha256(destination.read_bytes()).hexdigest()
    )
    assert b"SELECT 1" not in json.dumps(generator.dump_evidence).encode()


def test_postgres_packaging_suffix_does_not_change_numeric_pin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    generator = FixtureGenerator(
        _contract_file(tmp_path), tmp_path / "output", environ=ENV, docker=FakeDocker()
    )
    observation = {
        "postgres_version": "17.12 (Debian 17.12-1.pgdg12+1)",
        "vectorchord_version": "1.1.1",
        "pgvector_version": "0.8.7",
    }
    monkeypatch.setattr(generator, "_sql_json", lambda _sql: dict(observation))
    check = generator._database_pins(installed=False)
    assert check.status == "PASS"
    assert check.observed["postgres_version"] == observation["postgres_version"]
    assert check.observed["postgres_version_numeric"] == "17.12"


def test_unparseable_postgres_version_is_unknown_not_a_match(tmp_path: Path) -> None:
    generator = FixtureGenerator(
        _contract_file(tmp_path), tmp_path / "output", environ=ENV, docker=FakeDocker()
    )
    generator._sql_json = lambda _sql: {
        "postgres_version": "unavailable",
        "vectorchord_version": "1.1.1",
        "pgvector_version": "0.8.7",
    }
    check = generator._database_pins(installed=False)
    assert check.status == "UNKNOWN"
    assert check.evidence["unavailable"] == ["postgres_version"]


def test_database_uses_run_scoped_named_volume() -> None:
    document = _compose_override("rpf-" + "a" * 32)
    assert 'volumes: !override ["db-data:/var/lib/postgresql/data"]' in document
    assert "  db-data:\n" in document
    assert document.count('"restoreproof.run_id": "rpf-' + "a" * 32 + '"') >= 5


def test_installed_database_pins_query_uses_extname(tmp_path: Path) -> None:
    generator = FixtureGenerator(
        _contract_file(tmp_path), tmp_path / "output", environ=ENV, docker=FakeDocker()
    )
    queries = []

    def observe(sql: str):
        queries.append(sql)
        return {
            "postgres_version": "17.12",
            "vectorchord_version": "1.1.1",
            "pgvector_version": "0.8.7",
        }

    generator._sql_json = observe
    assert generator._database_pins(installed=True).status == "PASS"
    assert generator._database_pins(installed=False).status == "PASS"
    assert "FROM pg_extension WHERE extname = 'vchord'" in queries[0]
    assert "FROM pg_extension WHERE extname = 'vector'" in queries[0]
    assert "FROM pg_available_extensions WHERE name = 'vchord'" in queries[1]
    assert "FROM pg_available_extensions WHERE name = 'vector'" in queries[1]
