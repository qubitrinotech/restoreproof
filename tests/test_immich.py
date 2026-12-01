import base64
import json

import pytest

from restoreproof.docker_ops import CommandResult
from restoreproof.immich import (
    ImmichApi,
    ImmichFailure,
    ImmichUnknown,
    compose_override,
    make_asset_binding,
)

OWNER_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
UPLOAD_UUID = "00112233-4455-4677-8899-aabbccddeeff"


def test_asset_binding_matches_nested_upload_uuid() -> None:
    path = f"/data/upload/{OWNER_ID}/00/11/{UPLOAD_UUID}.png"
    assert make_asset_binding("asset-id", path, OWNER_ID) == {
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
    with pytest.raises(ImmichFailure):
        make_asset_binding("asset-id", path, OWNER_ID)


def test_api_bridge_uses_stdin_and_binary_response() -> None:
    seen = []

    def executor(payload: bytes) -> CommandResult:
        seen.append(json.loads(payload))
        body = base64.b64encode(b"png-bytes").decode()
        return CommandResult(
            ("docker",), 0, json.dumps({"status": 200, "body": body}).encode(), b""
        )

    response = ImmichApi(executor).request("GET", "/assets/example", token="secret-token")
    assert response.body == b"png-bytes"
    assert seen[0]["token"] == "secret-token"


def test_api_bridge_error_does_not_echo_credentials() -> None:
    def executor(_payload: bytes) -> CommandResult:
        return CommandResult(("docker",), 1, b"", b"secret-token")

    with pytest.raises(ImmichUnknown) as caught:
        ImmichApi(executor).request("POST", "/auth/login", json_body={"password": "secret"})
    assert "secret" not in str(caught.value)


def test_restore_override_is_run_scoped_and_distinct_from_fixture() -> None:
    run_id = "rpr-" + "b" * 32
    document = compose_override(run_id, "synthetic-restore")
    assert run_id in document
    assert '"restoreproof.role": "synthetic-restore"' in document
    assert "internal: true" in document
    assert "ports: !reset []" in document
    with pytest.raises(ValueError):
        compose_override(run_id, "production")
