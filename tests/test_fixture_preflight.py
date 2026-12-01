import hashlib
import json
from pathlib import Path

import pytest

import restoreproof.fixture_preflight as preflight_module
from restoreproof.fixture_preflight import (
    EXPECTED_ENVIRONMENT,
    ExternalObservationUnavailable,
    FixturePreflight,
    HttpResponse,
)

HOST = {"os": "Ubuntu test", "kernel": "test", "architecture": "x86_64", "cgroup": "2"}
RESOURCES = {"memory_available_bytes": 1, "disk_free_bytes": 2}


class FakeDocker:
    def __init__(self, environment=None, error=None) -> None:
        self.environment = environment or dict(EXPECTED_ENVIRONMENT)
        self.error = error

    def fixture_environment(self):
        if self.error:
            raise self.error
        return dict(self.environment)


class FakeHttp:
    def __init__(self, responses) -> None:
        self.responses = responses
        self.calls = []

    def get(self, url, **_kwargs):
        self.calls.append(url)
        response = self.responses.get(url)
        if isinstance(response, Exception):
            raise response
        if response is None:
            raise ExternalObservationUnavailable("unexpected URL")
        return response


def _response(document) -> HttpResponse:
    return HttpResponse(200, {}, json.dumps(document).encode())


def _passing_preflight(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    compose = b"official synthetic compose\n"
    monkeypatch.setitem(preflight_module.EXPECTED_SUPPORT, "compose_size", len(compose))
    monkeypatch.setitem(
        preflight_module.EXPECTED_SUPPORT,
        "compose_sha256",
        hashlib.sha256(compose).hexdigest(),
    )
    from restoreproof.contract import EXPECTED_SUPPORT

    responses = {
        EXPECTED_SUPPORT["compose_url"]: HttpResponse(200, {}, compose),
        EXPECTED_SUPPORT["compose_tag_url"]: HttpResponse(200, {}, compose),
        "https://api.github.com/repos/immich-app/immich/commits/v3.4.2": _response(
            {"sha": EXPECTED_SUPPORT["immich_source_commit"]}
        ),
    }
    http = FakeHttp(responses)
    preflight = FixturePreflight(
        docker=FakeDocker(),
        http=http,
        host_probe=lambda: dict(HOST),
        resource_probe=lambda _root: dict(RESOURCES),
    )
    monkeypatch.setattr(
        preflight,
        "_image_observation",
        lambda _image: {
            "digest_matches": True,
            "platform_matches": True,
            "observed_digest": "sha256:" + "a" * 64,
        },
    )
    return preflight, http, compose


def test_full_preflight_passes_with_bounded_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    preflight, _http, compose = _passing_preflight(tmp_path, monkeypatch)
    result = preflight.run(tmp_path / "new-output")
    assert result.status == "PASS"
    assert result.compose_bytes == compose
    assert result.metadata["host"] == HOST
    assert result.metadata["resources"] == RESOURCES
    assert [check.check_id for check in result.checks] == [
        "environment_compatible",
        "resource_observations",
        "official_compose",
        "immich_source",
        "image_pins",
    ]


def test_environment_mismatch_stops_before_network_or_workspace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    preflight, http, _compose = _passing_preflight(tmp_path, monkeypatch)
    preflight.docker = FakeDocker({"docker_client": "0.0.0"})

    def resource_probe(_root):
        raise AssertionError("resource probe must not run after environment mismatch")

    preflight.resource_probe = resource_probe
    result = preflight.run(tmp_path / "output")
    assert result.status == "FAIL"
    assert result.checks[0].check_id == "environment_compatible"
    assert result.checks[0].evidence["mismatched_fields"] == ["docker_client"]
    assert result.compose_bytes is None
    assert http.calls == []
    assert not (tmp_path / "output").exists()


def test_unavailable_environment_is_unknown_not_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    preflight, http, _compose = _passing_preflight(tmp_path, monkeypatch)
    preflight.docker = FakeDocker(error=OSError("docker unavailable"))
    result = preflight.run(tmp_path / "output")
    assert result.status == "UNKNOWN"
    assert result.checks[0].status == "UNKNOWN"
    assert result.compose_bytes is None
    assert http.calls == []


def test_source_commit_mismatch_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    preflight, http, _compose = _passing_preflight(tmp_path, monkeypatch)
    http.responses["https://api.github.com/repos/immich-app/immich/commits/v3.4.2"] = _response(
        {"sha": "0" * 40}
    )
    result = preflight.run(tmp_path / "output")
    assert result.status == "FAIL"
    assert result.compose_bytes is None
    source = next(check for check in result.checks if check.check_id == "immich_source")
    assert source.evidence["mismatched_fields"] == ["immich_source_commit"]


def test_external_network_failure_is_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    preflight, http, _compose = _passing_preflight(tmp_path, monkeypatch)
    from restoreproof.contract import EXPECTED_SUPPORT

    http.responses[EXPECTED_SUPPORT["compose_url"]] = ExternalObservationUnavailable("offline")
    result = preflight.run(tmp_path / "output")
    assert result.status == "UNKNOWN"
    assert result.compose_bytes is None


def test_registry_manifest_digest_and_platform_are_measured() -> None:
    manifest = json.dumps(
        {"manifests": [{"platform": {"os": "linux", "architecture": "amd64"}}]}
    ).encode()
    digest = hashlib.sha256(manifest).hexdigest()
    image = f"ghcr.io/immich-app/example:test@sha256:{digest}"
    url = f"https://ghcr.io/v2/immich-app/example/manifests/sha256:{digest}"
    preflight = FixturePreflight(
        docker=FakeDocker(),
        http=FakeHttp({url: HttpResponse(200, {}, manifest)}),
        host_probe=lambda: dict(HOST),
    )
    result = preflight._image_observation(image)
    assert result["digest_matches"] is True
    assert result["platform_matches"] is True
    assert result["observed_digest"] == f"sha256:{digest}"


def test_registry_auth_token_is_never_put_in_manifest_url() -> None:
    manifest = json.dumps(
        {"manifests": [{"platform": {"os": "linux", "architecture": "amd64"}}]}
    ).encode()
    digest = hashlib.sha256(manifest).hexdigest()
    image = f"ghcr.io/immich-app/example:test@sha256:{digest}"
    manifest_url = f"https://ghcr.io/v2/immich-app/example/manifests/sha256:{digest}"
    token_url = (
        "https://ghcr.io/token?service=ghcr.io&scope=repository%3Aimmich-app%2Fexample%3Apull"
    )
    http = FakeHttp(
        {
            manifest_url: HttpResponse(
                401,
                {
                    "Www-Authenticate": (
                        'Bearer realm="https://ghcr.io/token",service="ghcr.io",'
                        'scope="repository:immich-app/example:pull"'
                    )
                },
                b"",
            ),
            token_url: _response({"token": "anonymous-token"}),
        }
    )

    original_get = http.get

    def authenticated_get(url, **kwargs):
        if url == manifest_url and kwargs.get("headers", {}).get("Authorization"):
            return HttpResponse(200, {}, manifest)
        return original_get(url, **kwargs)

    preflight = FixturePreflight(docker=FakeDocker(), http=http, host_probe=lambda: dict(HOST))
    preflight.http.get = authenticated_get
    result = preflight._image_observation(image)
    assert result["digest_matches"] is True
    assert all("anonymous-token" not in url for url in http.calls)
