"""Evidence collection, input monitoring, redaction, and report generation."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import select
import stat
import struct
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

Status = Literal["PASS", "FAIL", "UNKNOWN"]
_WATCH_MASK = (
    0x00000004  # IN_ATTRIB
    | 0x00000008  # IN_CLOSE_WRITE
    | 0x00000040  # IN_MOVED_FROM
    | 0x00000080  # IN_MOVED_TO
    | 0x00000100  # IN_CREATE
    | 0x00000200  # IN_DELETE
    | 0x00000400  # IN_DELETE_SELF
    | 0x00000800  # IN_MOVE_SELF
)
_EVENT = struct.Struct("iIII")


class EvidenceUnavailable(RuntimeError):
    """A mandatory piece of evidence cannot be measured."""


@dataclass(frozen=True)
class Check:
    """One expected-versus-observed check."""

    check_id: str
    status: Status
    expected: Any
    observed: Any
    reason_code: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.check_id,
            "status": self.status,
            "expected": self.expected,
            "observed": self.observed,
            "reason_code": self.reason_code,
            "evidence": self.evidence,
        }


def aggregate_status(checks: list[Check]) -> Status:
    """Apply FAIL > UNKNOWN > PASS precedence."""
    statuses = {check.status for check in checks}
    if "FAIL" in statuses:
        return "FAIL"
    if "UNKNOWN" in statuses or not statuses:
        return "UNKNOWN"
    return "PASS"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def snapshot_tree(root: Path) -> list[dict[str, Any]]:
    """Return a deterministic manifest without following symlinks."""
    root = root.resolve()
    entries: list[dict[str, Any]] = []
    paths = [root, *sorted(root.rglob("*"), key=lambda path: path.relative_to(root).as_posix())]
    for path in paths:
        info = path.lstat()
        relative = "." if path == root else path.relative_to(root).as_posix()
        base = {"path": relative, "mode": format(stat.S_IMODE(info.st_mode), "04o")}
        if stat.S_ISLNK(info.st_mode):
            raise ValueError(f"symlink input is unsupported: {relative}")
        if stat.S_ISDIR(info.st_mode):
            base.update({"type": "directory", "size": None, "sha256": None})
        elif stat.S_ISREG(info.st_mode):
            base.update({"type": "file", "size": info.st_size, "sha256": _sha256(path)})
        else:
            raise ValueError(f"unsupported input type: {relative}")
        entries.append(base)
    return entries


def manifest_digest(manifest: list[dict[str, Any]]) -> str:
    payload = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()


class InotifyMonitor:
    """Linux inotify monitor for write-side effects on a static input tree."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self._fd: int | None = None
        self._watches: dict[int, Path] = {}
        self._events: list[dict[str, Any]] = []
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._error: str | None = None

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("monitor already started")
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            init = libc.inotify_init1
            init.argtypes = [ctypes.c_int]
            init.restype = ctypes.c_int
            add_watch = libc.inotify_add_watch
            add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
            add_watch.restype = ctypes.c_int
            fd = init(os.O_NONBLOCK | os.O_CLOEXEC)
            if fd < 0:
                raise OSError(ctypes.get_errno(), "inotify_init1")
            self._fd = fd
            self._libc = libc
            directories = [self.root, *(path for path in self.root.rglob("*") if path.is_dir())]
            for directory in directories:
                wd = add_watch(fd, os.fsencode(directory), _WATCH_MASK)
                if wd < 0:
                    raise OSError(ctypes.get_errno(), f"inotify_add_watch: {directory}")
                self._watches[wd] = directory
        except (AttributeError, OSError) as exc:
            self.close()
            raise EvidenceUnavailable(f"inotify unavailable: {exc}") from exc
        self._thread = threading.Thread(target=self._run, name="input-inotify", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        assert self._fd is not None
        try:
            while True:
                readable, _, _ = select.select(
                    [self._fd], [], [], 0 if self._stop.is_set() else 0.1
                )
                if not readable:
                    if self._stop.is_set():
                        break
                    continue
                try:
                    data = os.read(self._fd, 65536)
                except BlockingIOError:
                    continue
                offset = 0
                while offset + _EVENT.size <= len(data):
                    wd, mask, _cookie, name_length = _EVENT.unpack_from(data, offset)
                    offset += _EVENT.size
                    raw_name = data[offset : offset + name_length].split(b"\0", 1)[0]
                    offset += name_length
                    directory = self._watches.get(wd, self.root)
                    name = os.fsdecode(raw_name)
                    path = directory / name if name else directory
                    self._events.append(
                        {"path": path.relative_to(self.root).as_posix(), "mask": mask}
                    )
        except Exception as exc:  # Evidence failure must become UNKNOWN, not disappear.
            self._error = f"{type(exc).__name__}: {exc}"

    def stop(self) -> list[dict[str, Any]]:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3)
            if self._thread.is_alive():
                self._error = "inotify thread did not stop"
        self.close()
        if self._error:
            raise EvidenceUnavailable(self._error)
        return list(self._events)

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None


def redact_text(text: str, secrets: dict[str, str]) -> str:
    """Replace exact secret values with stable non-secret labels."""
    redacted = text
    for label, value in sorted(secrets.items(), key=lambda item: len(item[1]), reverse=True):
        if value:
            redacted = redacted.replace(value, f"[REDACTED:{label}]")
    return redacted


def redact_value(value: Any, secrets: dict[str, str]) -> Any:
    if isinstance(value, str):
        return redact_text(value, secrets)
    if isinstance(value, list):
        return [redact_value(item, secrets) for item in value]
    if isinstance(value, tuple):
        return [redact_value(item, secrets) for item in value]
    if isinstance(value, dict):
        return {
            redact_text(str(key), secrets): redact_value(item, secrets)
            for key, item in value.items()
        }
    return value


def assert_secrets_absent(payload: bytes, secrets: dict[str, str]) -> None:
    for value in secrets.values():
        if value and value.encode() in payload:
            raise EvidenceUnavailable("redaction verification failed")


def _markdown(report: dict[str, Any], title: str) -> str:
    lines = [
        f"# {title}",
        "",
        f"- Run ID: `{report['run_id']}`",
        f"- Scenario: `{report['scenario']}`",
        f"- Overall status: **{report['status']}**",
        "",
        "| Check | Status | Reason |",
        "|---|---|---|",
    ]
    lines.extend(
        f"| {check['id']} | {check['status']} | {check['reason_code']} |"
        for check in report["checks"]
    )
    lines.append("")
    return "\n".join(lines)


def write_reports(
    output: Path,
    *,
    run_id: str,
    scenario: str,
    checks: list[Check],
    metadata: dict[str, Any],
    secrets: dict[str, str],
    overall_status: Status | None = None,
    title: str = "RestoreProof safety report",
) -> dict[str, Any]:
    """Write consistent redacted JSON and Markdown reports."""
    evidence_document = {
        "schema_version": 1,
        "run_id": run_id,
        "scenario": scenario,
        "items": [
            {
                "id": check.check_id,
                "expected": check.expected,
                "observed": check.observed,
                "reason_code": check.reason_code,
                "details": check.evidence,
            }
            for check in checks
        ],
        "metadata": metadata,
    }
    safe_evidence = redact_value(evidence_document, secrets)
    evidence_text = json.dumps(safe_evidence, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    evidence_sha = hashlib.sha256(evidence_text.encode()).hexdigest()
    report_checks = []
    for index, check in enumerate(checks):
        item = check.as_dict()
        item["evidence"] = {
            **item["evidence"],
            "ref": {
                "document": "evidence.json",
                "sha256": evidence_sha,
                "pointer": f"/items/{index}",
            },
        }
        report_checks.append(item)
    report = {
        "schema_version": 1,
        "run_id": run_id,
        "scenario": scenario,
        "status": aggregate_status(checks) if overall_status is None else overall_status,
        "checks": report_checks,
        "metadata": metadata,
    }
    safe = redact_value(report, secrets)
    json_text = json.dumps(safe, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    markdown_text = _markdown(safe, title)
    for text in (evidence_text, json_text, markdown_text):
        assert_secrets_absent(text.encode(), secrets)
    output.mkdir(parents=True, exist_ok=True)
    for name, text in (
        ("evidence.json", evidence_text),
        ("report.json", json_text),
        ("report.md", markdown_text),
    ):
        destination = output / name
        if destination.exists():
            raise FileExistsError(destination)
        temporary = output / f".{name}.tmp"
        temporary.write_text(text, encoding="utf-8", newline="\n")
        os.replace(temporary, destination)
    return safe
