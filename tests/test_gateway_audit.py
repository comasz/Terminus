import json
import stat
from datetime import UTC, datetime
from pathlib import Path

from terminus.gateway.audit import AuditLog, Outcome, clean_command
from terminus.settings import Settings


def _lines(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_one_record_per_action_in_order(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit" / "gw.jsonl")
    when = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    log.record(
        device="fw1.example.com", vendor="asa", command="show version",
        outcome=Outcome.SENT, started_at=when, duration_ms=120,
    )  # fmt: skip
    log.record(
        device="fw1.example.com", vendor="asa", command="configure terminal",
        outcome=Outcome.REFUSED, detail="configuration, write or other state-changing command",
    )  # fmt: skip
    rows = _lines(log.path)
    assert [r["outcome"] for r in rows] == ["sent", "refused"]
    assert rows[0]["started_at"] == "2026-01-02T03:04:05.000+00:00"
    assert rows[0]["duration_ms"] == 120
    assert set(rows[0]) == {
        "device", "vendor", "command", "started_at", "duration_ms", "outcome", "detail",
    }  # fmt: skip


def test_appends_to_existing_file(tmp_path: Path) -> None:
    path = tmp_path / "gw.jsonl"
    path.write_text('{"existing": true}\n')
    AuditLog(path).record(device="d", vendor="ios", command="show version", outcome=Outcome.SENT)
    rows = _lines(path)
    assert rows[0] == {"existing": True}
    assert len(rows) == 2


def test_log_file_is_owner_only(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "gw.jsonl")
    log.record(device="d", vendor="ios", command="show version", outcome=Outcome.SENT)
    assert stat.S_IMODE(log.path.stat().st_mode) == 0o600


def test_control_characters_cannot_forge_extra_lines(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "gw.jsonl")
    log.record(
        device="d", vendor="ios", outcome=Outcome.REFUSED,
        command='show version\n{"outcome": "sent"}\x1b[2J',
    )  # fmt: skip
    rows = _lines(log.path)
    assert len(rows) == 1
    assert "\n" not in str(rows[0]["command"])
    assert "\x1b" not in str(rows[0]["command"])


def test_long_commands_are_truncated() -> None:
    cleaned = clean_command("show " + "x" * 1000, 50)
    assert cleaned.startswith("show xxx")
    assert cleaned.endswith("[truncated]")
    assert len(cleaned) < 80


def test_negative_duration_is_clamped(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "gw.jsonl")
    entry = log.record(
        device="d", vendor="ios", command="show version", outcome=Outcome.FAILED,
        duration_ms=-5, detail="TimeoutError",
    )  # fmt: skip
    assert entry.duration_ms == 0


def test_default_settings_document_the_audit_log() -> None:
    gateway = Settings().gateway
    assert gateway.audit_log_path.endswith(".jsonl")
    assert gateway.audit_command_max_length > 0
