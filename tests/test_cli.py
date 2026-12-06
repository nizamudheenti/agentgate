from __future__ import annotations

import json
from pathlib import Path

from agentgate import Action, AuditLog, Decision
from agentgate.cli import main


def test_cli_init_policy_and_audit(tmp_path: Path, capsys: object) -> None:
    policy_file = tmp_path / "policy.json"
    assert main(["init-policy", "-o", str(policy_file)]) == 0
    assert policy_file.exists()

    assert main(["audit", "-p", str(policy_file), "--format", "json"]) == 0
    assert main(["audit", "-p", str(policy_file), "--format", "sarif"]) == 0


def test_cli_audit_fails_on_weak_policy(tmp_path: Path) -> None:
    weak_file = tmp_path / "weak.json"
    weak_file.write_text(
        json.dumps({"name": "weak", "default_action": "allow", "block_path_traversal": False}),
        encoding="utf-8",
    )
    assert main(["audit", "-p", str(weak_file)]) == 1


def test_cli_verify_log(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    log = AuditLog(path=log_path)
    log.record(Decision(action=Action.ALLOW, tool_name="ping", reason="ok"))
    assert main(["verify-log", str(log_path)]) == 0
    assert main(["version"]) == 0
