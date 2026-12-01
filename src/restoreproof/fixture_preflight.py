"""Fail-closed host and external preflight for Synthetic Fixture v1."""

from __future__ import annotations

import hashlib
import json
import platform
import re
import shutil
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen

from restoreproof.contract import EXPECTED_SUPPORT
from restoreproof.docker_ops import DockerClient, DockerFailure
from restoreproof.evidence import Check, Status, aggregate_status

EXPECTED_ENVIRONMENT = {
    "platform": "linux/amd64",
    "docker_client": "29.10.1",
    "docker_server": "29.10.1",
    "compose": "v5.8.1",
    "storage_driver": "overlayfs",
}
_MANIFEST_ACCEPT = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)
_AUTHENTICATE = re.compile(r"Bearer\s+(.*)", re.IGNORECASE)
_IMAGE_FIELDS = (
    "immich_server_image",
    "immich_machine_learning_image",
    "postgres_image",
    "valkey_image",
)


class ExternalObservationUnavailable(RuntimeError):
    """An external pin could not be measured without trusting the response."""


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: Mapping[str, str]
    body: bytes


class HttpClient:
    """Small bounded HTTP GET client; response bodies are never logged."""

    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        limit: int = 1024 * 1024,
        timeout: float = 20,
    ) -> HttpResponse:
        request_headers = {"User-Agent": "RestoreProof/0.0.0", **dict(headers or {})}
        request = Request(url, headers=request_headers, method="GET")
        try:
            with urlopen(request, timeout=timeout) as response:  # noqa: S310 - fixed official URLs
                return HttpResponse(
                    response.status,
                    dict(response.headers.items()),
                    _bounded_read(response, limit),
                )
        except HTTPError as exc:
            try:
                body = _bounded_read(exc, limit)
            except ExternalObservationUnavailable, OSError:
                body = b""
            return HttpResponse(exc.code, dict(exc.headers.items()), body)
        except (OSError, ValueError) as exc:
            raise ExternalObservationUnavailable(type(exc).__name__) from exc


def _bounded_read(stream: Any, limit: int) -> bytes:
    payload = stream.read(limit + 1)
    if len(payload) > limit:
        raise ExternalObservationUnavailable("response too large")
    return payload


def host_observations() -> dict[str, str]:
    """Return non-normative host observations required by ADR-0004."""
    fields: dict[str, str] = {}
    for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key] = value.strip().strip('"')
    cgroup = Path("/proc/self/cgroup").read_text(encoding="utf-8")
    if not any(line.startswith("0::") for line in cgroup.splitlines()):
        raise OSError("cgroup v2 observation unavailable")
    return {
        "os": fields["PRETTY_NAME"],
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "cgroup": "2",
    }


def resource_observations(root: Path) -> dict[str, int]:
    """Measure resources without inventing an acceptance threshold."""
    memory_fields = {}
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        key, value = line.split(":", 1)
        memory_fields[key] = value.strip()
    available = int(memory_fields["MemAvailable"].split()[0]) * 1024
    candidate = root.resolve()
    while not candidate.exists():
        candidate = candidate.parent
    return {
        "memory_available_bytes": available,
        "disk_free_bytes": shutil.disk_usage(candidate).free,
    }


@dataclass(frozen=True)
class PreflightResult:
    checks: list[Check]
    metadata: dict[str, Any]
    compose_bytes: bytes | None

    @property
    def status(self) -> Status:
        return aggregate_status(self.checks)


class FixturePreflight:
    def __init__(
        self,
        *,
        docker: DockerClient | None = None,
        http: HttpClient | None = None,
        host_probe: Callable[[], dict[str, str]] = host_observations,
        resource_probe: Callable[[Path], dict[str, int]] = resource_observations,
    ) -> None:
        self.docker = docker or DockerClient()
        self.http = http or HttpClient()
        self.host_probe = host_probe
        self.resource_probe = resource_probe

    def run(self, output: Path) -> PreflightResult:
        host: dict[str, str] = {}
        resources: dict[str, int] = {}
        environment = self._environment_check(host)
        if environment.status != "PASS":
            return PreflightResult([environment], {"host": host, "resources": resources}, None)
        try:
            resources = self.resource_probe(output)
            resource_check = Check(
                "resource_observations",
                "PASS",
                "memory and disk measured before the Docker gate",
                resources,
                "RESOURCES_MEASURED",
                resources,
            )
        except (OSError, ValueError, KeyError) as exc:
            resource_check = Check(
                "resource_observations",
                "UNKNOWN",
                "memory and disk measured before the Docker gate",
                {"error": type(exc).__name__},
                "RESOURCES_UNAVAILABLE",
            )
        compose_check, compose_bytes = self._compose_check()
        checks = [
            environment,
            resource_check,
            compose_check,
            self._source_check(),
            self._images_check(),
        ]
        metadata = {"host": host, "resources": resources}
        if any(check.status != "PASS" for check in checks):
            compose_bytes = None
        return PreflightResult(checks, metadata, compose_bytes)

    def _environment_check(self, host: dict[str, str]) -> Check:
        observed: dict[str, Any] = {}
        unavailable: list[str] = []
        try:
            observed = dict(self.docker.fixture_environment())
        except (DockerFailure, OSError, ValueError, KeyError) as exc:
            unavailable.append(type(exc).__name__)
        try:
            host.update(self.host_probe())
        except (OSError, ValueError, KeyError) as exc:
            unavailable.append(f"host:{type(exc).__name__}")
        unavailable.extend(
            key
            for key in EXPECTED_ENVIRONMENT
            if type(observed.get(key)) is not str or not observed.get(key)
        )
        unavailable.extend(
            f"host.{key}"
            for key in ("os", "kernel", "architecture", "cgroup")
            if type(host.get(key)) is not str or not host.get(key)
        )
        mismatches = [
            key
            for key, expected in EXPECTED_ENVIRONMENT.items()
            if observed.get(key) is not None and observed[key] != expected
        ]
        status: Status = "FAIL" if mismatches else "UNKNOWN" if unavailable else "PASS"
        reason = (
            "ENVIRONMENT_MISMATCH"
            if mismatches
            else "ENVIRONMENT_UNAVAILABLE"
            if unavailable
            else "ENVIRONMENT_COMPATIBLE"
        )
        return Check(
            "environment_compatible",
            status,
            {"required": dict(EXPECTED_ENVIRONMENT), "host_observations": "required"},
            {"measured": observed, "host": host, "unavailable": sorted(unavailable)},
            reason,
            {"mismatched_fields": mismatches},
        )

    def _compose_check(self) -> tuple[Check, bytes | None]:
        expected = {
            "compose_size": EXPECTED_SUPPORT["compose_size"],
            "compose_sha256": EXPECTED_SUPPORT["compose_sha256"],
            "release_equals_tag": True,
        }
        observed: dict[str, Any] = {
            "release_size": None,
            "release_sha256": None,
            "tag_size": None,
            "tag_sha256": None,
            "release_equals_tag": None,
        }
        mismatches: list[str] = []
        unavailable: list[str] = []
        payloads: dict[str, bytes] = {}
        for name, url in (
            ("release", EXPECTED_SUPPORT["compose_url"]),
            ("tag", EXPECTED_SUPPORT["compose_tag_url"]),
        ):
            try:
                response = self.http.get(url, limit=64 * 1024)
                if response.status != 200:
                    unavailable.append(name)
                    continue
                payloads[name] = response.body
                observed[f"{name}_size"] = len(response.body)
                observed[f"{name}_sha256"] = hashlib.sha256(response.body).hexdigest()
            except ExternalObservationUnavailable:
                unavailable.append(name)
        for name in payloads:
            if observed[f"{name}_size"] != EXPECTED_SUPPORT["compose_size"]:
                mismatches.append(f"{name}_size")
            if observed[f"{name}_sha256"] != EXPECTED_SUPPORT["compose_sha256"]:
                mismatches.append(f"{name}_sha256")
        if len(payloads) == 2:
            equal = payloads["release"] == payloads["tag"]
            observed["release_equals_tag"] = equal
            if not equal:
                mismatches.append("release_equals_tag")
        status = _pin_status(mismatches, unavailable)
        return (
            Check(
                "official_compose",
                status,
                expected,
                observed,
                _pin_reason(status),
                {"mismatched_fields": mismatches, "unavailable": unavailable},
            ),
            payloads.get("release") if status == "PASS" else None,
        )

    def _source_check(self) -> Check:
        expected = {"immich_source_commit": EXPECTED_SUPPORT["immich_source_commit"]}
        observed: dict[str, Any] = {"immich_source_commit": None}
        mismatches: list[str] = []
        unavailable: list[str] = []
        url = "https://api.github.com/repos/immich-app/immich/commits/v3.4.2"
        try:
            response = self.http.get(url, headers={"Accept": "application/vnd.github+json"})
            if response.status != 200:
                unavailable.append("immich_source_commit")
            else:
                document = json.loads(response.body)
                commit = document.get("sha")
                if type(commit) is not str:
                    unavailable.append("immich_source_commit")
                else:
                    observed["immich_source_commit"] = commit
                    if commit != EXPECTED_SUPPORT["immich_source_commit"]:
                        mismatches.append("immich_source_commit")
        except ExternalObservationUnavailable, json.JSONDecodeError, AttributeError:
            unavailable.append("immich_source_commit")
        status = _pin_status(mismatches, unavailable)
        return Check(
            "immich_source",
            status,
            expected,
            observed,
            _pin_reason(status),
            {"mismatched_fields": mismatches, "unavailable": unavailable},
        )

    def _images_check(self) -> Check:
        expected = {key: EXPECTED_SUPPORT[key] for key in _IMAGE_FIELDS}
        observed: dict[str, Any] = {}
        mismatches: list[str] = []
        unavailable: list[str] = []
        for key in _IMAGE_FIELDS:
            try:
                result = self._image_observation(EXPECTED_SUPPORT[key])
                observed[key] = result
                if not result["digest_matches"]:
                    mismatches.append(f"{key}.digest")
                if not result["platform_matches"]:
                    mismatches.append(f"{key}.platform")
            except ExternalObservationUnavailable:
                observed[key] = {"observation": "UNAVAILABLE"}
                unavailable.append(key)
        status = _pin_status(mismatches, unavailable)
        return Check(
            "image_pins",
            status,
            expected,
            observed,
            _pin_reason(status),
            {"mismatched_fields": mismatches, "unavailable": unavailable},
        )

    def _image_observation(self, image: str) -> dict[str, Any]:
        reference, expected_digest = image.rsplit("@", 1)
        host, repository_tag = reference.split("/", 1)
        repository, _tag = repository_tag.rsplit(":", 1)
        registry = "registry-1.docker.io" if host == "docker.io" else host
        if host not in {"docker.io", "ghcr.io"}:
            raise ExternalObservationUnavailable("unsupported registry")
        url = f"https://{registry}/v2/{repository}/manifests/{expected_digest}"
        response = self.http.get(url, headers={"Accept": _MANIFEST_ACCEPT}, limit=4 * 1024 * 1024)
        if response.status == 401:
            token = self._registry_token(response.headers)
            response = self.http.get(
                url,
                headers={"Accept": _MANIFEST_ACCEPT, "Authorization": f"Bearer {token}"},
                limit=4 * 1024 * 1024,
            )
        if response.status != 200:
            raise ExternalObservationUnavailable("manifest unavailable")
        actual_digest = f"sha256:{hashlib.sha256(response.body).hexdigest()}"
        try:
            manifest = json.loads(response.body)
            platforms = [
                item.get("platform", {})
                for item in manifest.get("manifests", [])
                if type(item) is dict
            ]
        except (json.JSONDecodeError, AttributeError) as exc:
            raise ExternalObservationUnavailable("invalid manifest") from exc
        platform_matches = any(
            item.get("os") == "linux" and item.get("architecture") == "amd64" for item in platforms
        )
        return {
            "digest_matches": actual_digest == expected_digest,
            "platform_matches": platform_matches,
            "observed_digest": actual_digest,
        }

    def _registry_token(self, headers: Mapping[str, str]) -> str:
        challenge = next(
            (value for key, value in headers.items() if key.lower() == "www-authenticate"), ""
        )
        match = _AUTHENTICATE.search(challenge)
        if match is None:
            raise ExternalObservationUnavailable("registry auth challenge unavailable")
        parameters = dict(re.findall(r'(\w+)="([^"]*)"', match.group(1)))
        realm = parameters.get("realm")
        if not realm or urlsplit(realm).scheme != "https":
            raise ExternalObservationUnavailable("unsafe registry realm")
        parts = urlsplit(realm)
        query = dict(parse_qsl(parts.query))
        for key in ("service", "scope"):
            if parameters.get(key):
                query[key] = parameters[key]
        url = urlunsplit(parts._replace(query=urlencode(query)))
        response = self.http.get(url, limit=64 * 1024)
        if response.status != 200:
            raise ExternalObservationUnavailable("registry token unavailable")
        try:
            token = json.loads(response.body).get("token")
        except (json.JSONDecodeError, AttributeError) as exc:
            raise ExternalObservationUnavailable("invalid registry token") from exc
        if type(token) is not str or not token:
            raise ExternalObservationUnavailable("registry token unavailable")
        return token


def _pin_status(mismatches: list[str], unavailable: list[str]) -> Status:
    if mismatches:
        return "FAIL"
    if unavailable:
        return "UNKNOWN"
    return "PASS"


def _pin_reason(status: Status) -> str:
    return {
        "PASS": "EXTERNAL_PIN_PASS",
        "FAIL": "EXTERNAL_PIN_MISMATCH",
        "UNKNOWN": "EXTERNAL_PIN_UNAVAILABLE",
    }[status]
