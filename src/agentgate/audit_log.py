"""Tamper-evident SHA-256 hash-chained JSONL audit log for agent security decisions."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agentgate.types import Decision

GENESIS_HASH = "0" * 64


def _compute_entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        {"prev_hash": prev_hash, "payload": payload},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class AuditLog:
    """Append-only, hash-chained security audit trail (in-memory and/or JSONL file)."""

    path: Path | None = None
    _entries: list[dict[str, Any]] = field(default_factory=list, repr=False)
    _last_hash: str = field(default=GENESIS_HASH, repr=False)

    def __post_init__(self) -> None:
        if self.path is not None:
            self.path = Path(self.path)
            if self.path.exists():
                lines = [line for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]
                for line in lines:
                    entry = json.loads(line)
                    self._entries.append(entry)
                    self._last_hash = str(entry.get("hash", GENESIS_HASH))

    @property
    def entries(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._entries)

    def record(
        self,
        decision: Decision,
        *,
        phase: str = "input",
        principal: str | None = None,
    ) -> dict[str, Any]:
        """Append a hash-chained audit entry for a security decision."""
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "phase": phase,
            "principal": principal,
            "decision": decision.to_dict(),
        }
        entry_hash = _compute_entry_hash(self._last_hash, payload)
        entry: dict[str, Any] = {
            "prev_hash": self._last_hash,
            "hash": entry_hash,
            "payload": payload,
        }
        self._last_hash = entry_hash
        self._entries.append(entry)
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def verify_chain(self) -> tuple[bool, str]:
        """Verify that every entry in the audit log has an unbroken SHA-256 hash chain."""
        return verify_audit_entries(self._entries)


def verify_audit_entries(entries: list[dict[str, Any]]) -> tuple[bool, str]:
    """Verify hash-chain integrity over a list of audit log entries."""
    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(entries):
        if entry.get("prev_hash") != expected_prev:
            return False, f"Entry {idx} prev_hash mismatch (expected {expected_prev[:12]}...)"
        payload = entry.get("payload")
        if not isinstance(payload, dict):
            return False, f"Entry {idx} payload is not a JSON object"
        computed = _compute_entry_hash(expected_prev, payload)
        if entry.get("hash") != computed:
            return False, f"Entry {idx} hash mismatch (tampered payload or hash)"
        expected_prev = computed
    return True, f"Verified {len(entries)} audit entries with unbroken SHA-256 chain."


def verify_audit_file(path: str | Path) -> tuple[bool, str]:
    """Verify a JSONL audit log file on disk."""
    file_path = Path(path)
    if not file_path.exists():
        return False, f"Audit log file not found: {file_path}"
    entries: list[dict[str, Any]] = []
    for idx, line in enumerate(file_path.read_text(encoding="utf-8").splitlines()):
        if not line.strip():
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            return False, f"Line {idx + 1} is not valid JSON: {exc}"
        if not isinstance(parsed, dict):
            return False, f"Line {idx + 1} is not a JSON object"
        entries.append(parsed)
    return verify_audit_entries(entries)
