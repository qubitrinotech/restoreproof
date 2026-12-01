import hashlib
import json
from pathlib import Path

import pytest

from restoreproof.evidence import (
    Check,
    EvidenceUnavailable,
    InotifyMonitor,
    aggregate_status,
    redact_value,
    snapshot_tree,
    write_reports,
)


def test_manifest_detects_content_and_mode_changes(tmp_path: Path) -> None:
    root = tmp_path / "input"
    root.mkdir()
    probe = root / "probe.txt"
    probe.write_text("original", encoding="utf-8")
    before = snapshot_tree(root)
    assert snapshot_tree(root) == before
    probe.write_text("changed", encoding="utf-8")
    assert snapshot_tree(root) != before
    probe.write_text("original", encoding="utf-8")
    same_content = snapshot_tree(root)
    probe.chmod(0o600)
    assert snapshot_tree(root) != same_content


def test_inotify_positive_control(tmp_path: Path) -> None:
    root = tmp_path / "input"
    root.mkdir()
    (root / "probe.txt").write_text("original", encoding="utf-8")
    monitor = InotifyMonitor(root)
    monitor.start()
    try:
        (root / "probe.txt").write_text("changed", encoding="utf-8")
        (root / "created.txt").write_text("new", encoding="utf-8")
    finally:
        events = monitor.stop()
    assert events, "inotify must observe the known-good write control"
    assert any(event["path"] == "probe.txt" for event in events)
    assert any(event["path"] == "created.txt" for event in events)


def test_redact_nested_values() -> None:
    secrets = {"password": "a" * 32, "token": "b" * 32}
    value = {"password": secrets["password"], "nested": [f"token={secrets['token']}"]}
    safe = redact_value(value, secrets)
    assert safe["password"] == "[REDACTED:password]"
    assert secrets["token"] not in safe["nested"][0]


def test_reports_have_consistent_evidence_and_no_canaries(tmp_path: Path) -> None:
    secrets = {"password": "a" * 32, "token": "b" * 32}
    checks = [
        Check("A1", "PASS", "same", "same", "OK", {"note": secrets["password"]}),
        Check("A2", "UNKNOWN", "reachable", "timeout", "NO_EVIDENCE"),
    ]
    output = tmp_path / "out"
    report = write_reports(
        output,
        run_id="rpn-test",
        scenario="success",
        checks=checks,
        metadata={"secret": secrets["token"]},
        secrets=secrets,
    )
    assert report["status"] == "UNKNOWN"
    for name in ("evidence.json", "report.json", "report.md"):
        payload = (output / name).read_bytes()
        assert all(value.encode() not in payload for value in secrets.values())
    evidence_raw = (output / "evidence.json").read_bytes()
    evidence_sha = hashlib.sha256(evidence_raw).hexdigest()
    for check in report["checks"]:
        assert check["evidence"]["ref"]["sha256"] == evidence_sha
        assert check["evidence"]["ref"]["document"] == "evidence.json"
    markdown = (output / "report.md").read_text(encoding="utf-8")
    assert "**UNKNOWN**" in markdown
    assert "| A1 | PASS | OK |" in markdown
    assert "| A2 | UNKNOWN | NO_EVIDENCE |" in markdown
    evidence = json.loads(evidence_raw)
    assert evidence["items"][0]["details"]["note"] == "[REDACTED:password]"


def test_redaction_failure_is_not_ignored(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secrets = {"password": "a" * 32}
    checks = [Check("A1", "PASS", "same", "same", "OK")]
    monkeypatch.setattr("restoreproof.evidence.redact_text", lambda text, _secrets: text)
    with pytest.raises(EvidenceUnavailable):
        write_reports(
            tmp_path / "out",
            run_id="rpn-test",
            scenario="success",
            checks=checks,
            metadata={"secret": secrets["password"]},
            secrets=secrets,
        )


def test_recovery_report_uses_explicit_aggregate_and_title(tmp_path: Path) -> None:
    checks = [Check("schema_version", "PASS", "same", "same", "OK")]
    output = tmp_path / "out"
    report = write_reports(
        output,
        run_id="rpr-test",
        scenario="synthetic-restore",
        checks=checks,
        metadata={},
        secrets={},
        overall_status="UNKNOWN",
        title="RestoreProof recovery report",
    )
    assert report["status"] == "UNKNOWN"
    markdown = (output / "report.md").read_text(encoding="utf-8")
    assert markdown.startswith("# RestoreProof recovery report\n")
    assert "**UNKNOWN**" in markdown


def test_status_precedence() -> None:
    pass_check = Check("pass", "PASS", 1, 1, "OK")
    unknown = Check("unknown", "UNKNOWN", 1, None, "UNKNOWN")
    fail = Check("fail", "FAIL", 1, 2, "MISMATCH")
    assert aggregate_status([pass_check]) == "PASS"
    assert aggregate_status([pass_check, unknown]) == "UNKNOWN"
    assert aggregate_status([unknown, fail]) == "FAIL"
    assert aggregate_status([]) == "UNKNOWN"
