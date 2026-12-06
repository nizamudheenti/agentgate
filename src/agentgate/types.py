"""Core security types for AgentGate."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Action(str, Enum):
    """Security enforcement decision for a tool call or output."""

    ALLOW = "allow"
    DENY = "deny"
    REDACT = "redact"
    REQUIRE_APPROVAL = "require_approval"


class Capability(str, Enum):
    """Least-privilege capability categories for agent tools."""

    READ = "read"
    WRITE = "write"
    NETWORK = "network"
    EXEC = "exec"
    SECRETS = "secrets"
    EXTERNAL_API = "external_api"


class Severity(str, Enum):
    """Security finding severity levels (aligned with SARIF / OWASP)."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def penalty(self) -> int:
        """Readiness score deduction for a single finding of this severity."""
        return {
            Severity.CRITICAL: 25,
            Severity.HIGH: 15,
            Severity.MEDIUM: 8,
            Severity.LOW: 3,
            Severity.INFO: 0,
        }[self]

    @property
    def sarif_level(self) -> str:
        """Map severity to SARIF 2.1.0 result level."""
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self is Severity.MEDIUM:
            return "warning"
        return "note"


@dataclass(frozen=True, slots=True)
class Finding:
    """A single security or readiness finding."""

    rule_id: str
    title: str
    severity: Severity
    message: str
    owasp_category: str = ""
    tool_name: str | None = None
    parameter: str | None = None
    evidence: str | None = None
    remediation: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "message": self.message,
            "owasp_category": self.owasp_category,
            "tool_name": self.tool_name,
            "parameter": self.parameter,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass(frozen=True, slots=True)
class Decision:
    """Result of evaluating a tool call or output against a policy."""

    action: Action
    tool_name: str
    findings: tuple[Finding, ...] = ()
    reason: str = ""
    redacted_payload: Any = None

    @property
    def allowed(self) -> bool:
        return self.action in (Action.ALLOW, Action.REDACT)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "tool_name": self.tool_name,
            "reason": self.reason,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """Framework-agnostic metadata describing an agent tool."""

    name: str
    description: str = ""
    parameters_schema: Mapping[str, Any] = field(default_factory=dict)
    capabilities: frozenset[Capability] = field(default_factory=frozenset)


class SecurityViolationError(PermissionError):
    """Raised when AgentFirewall blocks a tool call or output."""

    def __init__(self, decision: Decision) -> None:
        self.decision = decision
        super().__init__(
            f"AgentGate blocked tool '{decision.tool_name}' ({decision.action.value}): {decision.reason}"
        )


class ApprovalRequiredError(SecurityViolationError):
    """Raised when a tool requires human approval and no approver granted it."""
