"""Runtime security firewall for AI agent tool calls and outputs."""

from __future__ import annotations

import functools
import inspect
import re
from collections.abc import Callable, Mapping
from typing import Any, TypeVar

from agentgate.audit_log import AuditLog
from agentgate.circuit_breaker import CircuitBreaker
from agentgate.detectors import (
    detect_destructive_sql,
    detect_path_traversal,
    detect_prompt_injection,
    detect_secrets,
    detect_shell_injection,
    detect_ssrf,
    redact_secrets,
    walk_strings,
)
from agentgate.policy import SecurityPolicy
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

F = TypeVar("F", bound=Callable[..., Any])
ApprovalCallback = Callable[[str, Mapping[str, Any]], bool]

_PATH_PARAM_HINTS = ("path", "file", "dir", "folder", "filepath", "filename", "root", "target")
_URL_PARAM_HINTS = ("url", "uri", "endpoint", "href", "link", "callback", "webhook")
_URL_LIKE_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def _looks_like_path_param(param: str) -> bool:
    leaf = param.rsplit(".", 1)[-1].split("[", 1)[0].lower()
    return any(hint in leaf for hint in _PATH_PARAM_HINTS)


def _looks_like_url_param(param: str, value: str) -> bool:
    leaf = param.rsplit(".", 1)[-1].split("[", 1)[0].lower()
    return any(hint in leaf for hint in _URL_PARAM_HINTS) or bool(_URL_LIKE_RE.match(value.strip()))


def _redact_payload(value: Any) -> tuple[Any, list[Finding]]:
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, dict):
        all_findings: list[Finding] = []
        out: dict[Any, Any] = {}
        for k, v in value.items():
            rv, findings = _redact_payload(v)
            out[k] = rv
            all_findings.extend(findings)
        return out, all_findings
    if isinstance(value, list):
        all_findings = []
        out_list: list[Any] = []
        for item in value:
            ri, findings = _redact_payload(item)
            out_list.append(ri)
            all_findings.extend(findings)
        return out_list, all_findings
    return value, []


class AgentFirewall:
    """Framework-agnostic runtime security firewall wrapping agent tool execution."""

    def __init__(
        self,
        policy: SecurityPolicy | None = None,
        *,
        audit_log: AuditLog | None = None,
        approver: ApprovalCallback | None = None,
        principal: str | None = None,
    ) -> None:
        self.policy = policy or SecurityPolicy.permissive()
        self.audit_log = audit_log or AuditLog()
        self.breaker = CircuitBreaker(policy=self.policy.budget)
        self.approver = approver
        self.principal = principal
        self._registered_specs: dict[str, ToolSpec] = {}

    @property
    def registered_tools(self) -> tuple[ToolSpec, ...]:
        """Return all tools registered with this firewall via `wrap_tool` or `@firewall.tool`."""
        return tuple(self._registered_specs.values())

    def check_tool_call(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        *,
        capabilities: frozenset[Capability] | None = None,
        estimated_cost_usd: float = 0.0,
    ) -> Decision:
        """Evaluate a tool invocation before execution and record the decision."""
        rule = self.policy.rule_for(tool_name)
        effective_caps = capabilities if capabilities is not None else rule.capabilities
        findings: list[Finding] = []

        if not self.policy.is_tool_allowed(tool_name):
            findings.append(
                Finding(
                    rule_id="AG-POL-001",
                    title="Tool denied by security policy",
                    severity=Severity.HIGH,
                    message=f"Tool '{tool_name}' is not permitted by policy '{self.policy.name}'.",
                    owasp_category="ASI03: Identity & Privilege Abuse",
                    tool_name=tool_name,
                    remediation="Explicitly allow only required tools in allowed_tools or tool_rules.",
                )
            )
            decision = Decision(
                action=Action.DENY,
                tool_name=tool_name,
                findings=tuple(findings),
                reason=findings[0].message,
            )
            self.audit_log.record(decision, phase="input", principal=self.principal)
            return decision

        breaker_findings = self.breaker.check_before_call(
            tool_name, arguments, estimated_cost_usd=estimated_cost_usd
        )
        if breaker_findings:
            decision = Decision(
                action=Action.DENY,
                tool_name=tool_name,
                findings=tuple(breaker_findings),
                reason=breaker_findings[0].message,
            )
            self.audit_log.record(decision, phase="input", principal=self.principal)
            return decision

        allowed_paths = rule.allowed_paths or self.policy.allowed_paths
        allowed_domains = rule.allowed_domains or self.policy.allowed_domains
        blocked_domains = rule.blocked_domains or self.policy.blocked_domains
        allow_private = rule.allow_private_network or self.policy.allow_private_network

        for param, text in walk_strings(dict(arguments)):
            if self.policy.block_path_traversal and (
                _looks_like_path_param(param)
                or Capability.READ in effective_caps
                or Capability.WRITE in effective_caps
                or ".." in text
                or "\x00" in text
            ):
                findings.extend(
                    detect_path_traversal(
                        text,
                        allowed_roots=allowed_paths if _looks_like_path_param(param) else (),
                        tool_name=tool_name,
                        parameter=param,
                    )
                )

            if _looks_like_url_param(param, text) or (Capability.NETWORK in effective_caps and "://" in text):
                findings.extend(
                    detect_ssrf(
                        text,
                        allow_private_network=allow_private,
                        allowed_domains=allowed_domains,
                        blocked_domains=blocked_domains,
                        tool_name=tool_name,
                        parameter=param,
                    )
                )

            if self.policy.block_shell_injection and not rule.allow_shell_metacharacters:
                findings.extend(detect_shell_injection(text, tool_name=tool_name, parameter=param))

            if self.policy.block_destructive_sql and not rule.allow_destructive_sql:
                findings.extend(detect_destructive_sql(text, tool_name=tool_name, parameter=param))

            if self.policy.scan_secrets_in_args:
                findings.extend(detect_secrets(text, tool_name=tool_name, parameter=param))

        if findings:
            decision = Decision(
                action=Action.DENY,
                tool_name=tool_name,
                findings=tuple(findings),
                reason="; ".join(f.title for f in findings[:3]),
            )
            self.audit_log.record(decision, phase="input", principal=self.principal)
            return decision

        if rule.require_approval and (self.approver is None or not self.approver(tool_name, arguments)):
            approval_finding = Finding(
                rule_id="AG-POL-002",
                title="Human approval required",
                severity=Severity.MEDIUM,
                message=f"Tool '{tool_name}' requires explicit human approval before execution.",
                owasp_category="ASI09: Human-Agent Trust Exploitation",
                tool_name=tool_name,
                remediation="Provide an approval callback or confirm the action interactively.",
            )
            decision = Decision(
                action=Action.REQUIRE_APPROVAL,
                tool_name=tool_name,
                findings=(approval_finding,),
                reason=approval_finding.message,
            )
            self.audit_log.record(decision, phase="input", principal=self.principal)
            return decision

        decision = Decision(action=Action.ALLOW, tool_name=tool_name, reason="Passed all guards")
        self.audit_log.record(decision, phase="input", principal=self.principal)
        return decision

    def check_tool_output(self, tool_name: str, output: Any) -> Decision:
        """Scan and optionally redact tool output before returning it to the LLM."""
        rule = self.policy.rule_for(tool_name)
        findings: list[Finding] = []
        payload = output

        if self.policy.block_prompt_injection:
            for param, text in walk_strings(output):
                findings.extend(
                    detect_prompt_injection(text, source="tool_output", tool_name=tool_name, parameter=param)
                )
            if findings:
                decision = Decision(
                    action=Action.DENY,
                    tool_name=tool_name,
                    findings=tuple(findings),
                    reason=findings[0].message,
                )
                self.audit_log.record(decision, phase="output", principal=self.principal)
                return decision

        if self.policy.redact_secrets_in_output and rule.redact_secrets_in_output:
            redacted, secret_findings = _redact_payload(payload)
            if secret_findings:
                decision = Decision(
                    action=Action.REDACT,
                    tool_name=tool_name,
                    findings=tuple(secret_findings),
                    reason=f"Redacted {len(secret_findings)} secret(s) from tool output",
                    redacted_payload=redacted,
                )
                self.audit_log.record(decision, phase="output", principal=self.principal)
                return decision

        if isinstance(payload, str) and len(payload) > self.policy.budget.max_output_chars:
            truncated = payload[: self.policy.budget.max_output_chars]
            trunc_finding = Finding(
                rule_id="AG-DOS-005",
                title="Tool output truncated to max_output_chars",
                severity=Severity.LOW,
                message=(
                    f"Output length {len(payload)} exceeded max_output_chars "
                    f"({self.policy.budget.max_output_chars})."
                ),
                owasp_category="ASI08: Cascading Failures & DoS",
                tool_name=tool_name,
            )
            decision = Decision(
                action=Action.REDACT,
                tool_name=tool_name,
                findings=(trunc_finding,),
                reason=trunc_finding.message,
                redacted_payload=truncated,
            )
            self.audit_log.record(decision, phase="output", principal=self.principal)
            return decision

        decision = Decision(
            action=Action.ALLOW,
            tool_name=tool_name,
            reason="Output clean",
            redacted_payload=payload,
        )
        self.audit_log.record(decision, phase="output", principal=self.principal)
        return decision

    def wrap_tool(
        self,
        fn: F,
        *,
        name: str | None = None,
        capabilities: frozenset[Capability] | None = None,
    ) -> F:
        """Wrap any sync or async Python tool function with runtime firewall enforcement."""
        tool_name: str = name or str(getattr(fn, "__name__", "unnamed_tool"))
        sig = inspect.signature(fn)
        doc = inspect.getdoc(fn) or ""
        effective_caps = capabilities or self.policy.rule_for(tool_name).capabilities

        self._registered_specs[tool_name] = ToolSpec(
            name=tool_name,
            description=doc,
            parameters_schema={p.name: {"type": str(p.annotation)} for p in sig.parameters.values()},
            capabilities=effective_caps,
        )

        def _bind_args(args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
            try:
                bound = sig.bind_partial(*args, **kwargs)
                bound.apply_defaults()
                return dict(bound.arguments)
            except TypeError:
                return dict(kwargs)

        def _enforce_input(bound_args: dict[str, Any]) -> None:
            decision = self.check_tool_call(tool_name, bound_args, capabilities=effective_caps)
            if decision.action is Action.REQUIRE_APPROVAL:
                raise ApprovalRequiredError(decision)
            if not decision.allowed:
                raise SecurityViolationError(decision)

        def _enforce_output(result: Any) -> Any:
            out_decision = self.check_tool_output(tool_name, result)
            if not out_decision.allowed:
                raise SecurityViolationError(out_decision)
            return out_decision.redacted_payload

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                bound_args = _bind_args(args, kwargs)
                _enforce_input(bound_args)
                try:
                    result = await fn(*args, **kwargs)
                except Exception:
                    self.breaker.record_call(tool_name, bound_args, succeeded=False)
                    raise
                self.breaker.record_call(tool_name, bound_args, succeeded=True)
                return _enforce_output(result)

            return async_wrapper  # type: ignore[return-value]

        @functools.wraps(fn)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            bound_args = _bind_args(args, kwargs)
            _enforce_input(bound_args)
            try:
                result = fn(*args, **kwargs)
            except Exception:
                self.breaker.record_call(tool_name, bound_args, succeeded=False)
                raise
            self.breaker.record_call(tool_name, bound_args, succeeded=True)
            return _enforce_output(result)

        return sync_wrapper  # type: ignore[return-value]

    def tool(
        self,
        fn: F | None = None,
        *,
        name: str | None = None,
        capabilities: frozenset[Capability] | None = None,
    ) -> Any:
        """Decorator form of `wrap_tool`: `@firewall.tool` or `@firewall.tool(capabilities=...)`."""

        def decorator(target: F) -> F:
            return self.wrap_tool(target, name=name, capabilities=capabilities)

        if fn is not None:
            return decorator(fn)
        return decorator
