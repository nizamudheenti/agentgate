"""AgentGate: Framework-agnostic cybersecurity firewall and readiness auditor for AI agents."""

from __future__ import annotations

from agentgate.adapters import (
    aguard_tool_call,
    guard_tool_call,
    make_mcp_middleware,
    wrap_tools,
)
from agentgate.audit_log import AuditLog, verify_audit_entries, verify_audit_file
from agentgate.circuit_breaker import CircuitBreaker
from agentgate.detectors import (
    detect_destructive_sql,
    detect_path_traversal,
    detect_prompt_injection,
    detect_secrets,
    detect_shell_injection,
    detect_ssrf,
    redact_secrets,
)
from agentgate.firewall import AgentFirewall
from agentgate.mcp_proxy import (
    JSONRPC_SECURITY_DENIED,
    MCPSecurityProxy,
    ToolPinRegistry,
    compute_tool_fingerprint,
    run_stdio_proxy,
)
from agentgate.policy import BudgetPolicy, SecurityPolicy, ToolRule
from agentgate.readiness import ProbeResult, ReadinessAuditor, ReadinessReport
from agentgate.types import (
    Action,
    ApprovalRequiredError,
    Capability,
    Decision,
    Finding,
    SecurityViolationError,
    Severity,
    ToolSpec,
)

__version__ = "0.2.0"

__all__ = [
    "JSONRPC_SECURITY_DENIED",
    "Action",
    "AgentFirewall",
    "ApprovalRequiredError",
    "AuditLog",
    "BudgetPolicy",
    "Capability",
    "CircuitBreaker",
    "Decision",
    "Finding",
    "MCPSecurityProxy",
    "ProbeResult",
    "ReadinessAuditor",
    "ReadinessReport",
    "SecurityPolicy",
    "SecurityViolationError",
    "Severity",
    "ToolPinRegistry",
    "ToolRule",
    "ToolSpec",
    "__version__",
    "aguard_tool_call",
    "compute_tool_fingerprint",
    "detect_destructive_sql",
    "detect_path_traversal",
    "detect_prompt_injection",
    "detect_secrets",
    "detect_shell_injection",
    "detect_ssrf",
    "guard_tool_call",
    "make_mcp_middleware",
    "redact_secrets",
    "run_stdio_proxy",
    "verify_audit_entries",
    "verify_audit_file",
    "wrap_tools",
]
