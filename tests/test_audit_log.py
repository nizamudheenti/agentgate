from __future__ import annotations

import json
from pathlib import Path

from agentgate import Action, AuditLog, Decision, verify_audit_file


def test_audit_log_hash_chain_and_tamper_detection(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    log = AuditLog(path=log_path)
    log.record(Decision(action=Action.ALLOW, tool_name="read_file", reason="ok"))
    log.record(Decision(action=Action.DENY, tool_name="exec", reason="blocked"))

    ok, msg = log.verify_chain()
    assert ok is True
    assert "2" in msg

    ok_file, _ = verify_audit_file(log_path)
    assert ok_file is True

    # Reload existing file and append a third entry
    reloaded = AuditLog(path=log_path)
    reloaded.record(Decision(action=Action.ALLOW, tool_name="fetch", reason="ok"))
    assert verify_audit_file(log_path)[0] is True

    # Tamper with the second line's payload
    lines = log_path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[1])
    tampered["payload"]["decision"]["action"] = "allow"
    lines[1] = json.dumps(tampered)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok_after, reason = verify_audit_file(log_path)
    assert ok_after is False
    assert "mismatch" in reason
