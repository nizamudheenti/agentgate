"""In-flight circuit breaker to stop runaway agent loops, thrashing, and budget DoS."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from agentgate.policy import BudgetPolicy
from agentgate.types import Finding, Severity


@dataclass
class CircuitBreaker:
    """Tracks per-run tool execution counts, error streaks, identical-call loops, and cost."""

    policy: BudgetPolicy = field(default_factory=BudgetPolicy)
    total_calls: int = 0
    consecutive_errors: int = 0
    total_cost_usd: float = 0.0
    _call_counts: dict[str, int] = field(default_factory=dict, repr=False)

    @staticmethod
    def _fingerprint(tool_name: str, arguments: Mapping[str, Any]) -> str:
        try:
            canonical = json.dumps(
                {"tool": tool_name, "args": arguments},
                sort_keys=True,
                default=repr,
                separators=(",", ":"),
            )
        except TypeError:
            canonical = f"{tool_name}:{arguments!r}"
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def check_before_call(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        *,
        estimated_cost_usd: float = 0.0,
    ) -> list[Finding]:
        """Validate whether the next tool call is within budget and loop limits."""
        findings: list[Finding] = []

        if self.total_calls >= self.policy.max_tool_calls:
            findings.append(
                Finding(
                    rule_id="AG-DOS-001",
                    title="Max tool calls budget exceeded",
                    severity=Severity.HIGH,
                    message=(f"Agent reached max_tool_calls limit ({self.policy.max_tool_calls})."),
                    owasp_category="ASI08: Cascading Failures & DoS",
                    tool_name=tool_name,
                    remediation="Increase max_tool_calls only for bounded workflows or halt the loop.",
                )
            )

        if self.consecutive_errors >= self.policy.max_consecutive_errors:
            findings.append(
                Finding(
                    rule_id="AG-DOS-002",
                    title="Consecutive tool error streak tripped breaker",
                    severity=Severity.HIGH,
                    message=(
                        f"Agent hit {self.consecutive_errors} consecutive tool failures "
                        f"(limit={self.policy.max_consecutive_errors})."
                    ),
                    owasp_category="ASI08: Cascading Failures & DoS",
                    tool_name=tool_name,
                    remediation="Inspect failing tool arguments or escalate to a human operator.",
                )
            )

        fp = self._fingerprint(tool_name, arguments)
        prior_identical = self._call_counts.get(fp, 0)
        if prior_identical >= self.policy.max_identical_calls:
            findings.append(
                Finding(
                    rule_id="AG-DOS-003",
                    title="Identical tool-call loop detected",
                    severity=Severity.HIGH,
                    message=(
                        f"Tool '{tool_name}' called {prior_identical + 1} times with identical "
                        f"arguments (limit={self.policy.max_identical_calls})."
                    ),
                    owasp_category="ASI08: Cascading Failures & DoS",
                    tool_name=tool_name,
                    remediation="Break the retry loop, compact context, or return an error to the caller.",
                )
            )

        if (
            self.policy.max_cost_usd is not None
            and self.total_cost_usd + estimated_cost_usd > self.policy.max_cost_usd
        ):
            findings.append(
                Finding(
                    rule_id="AG-DOS-004",
                    title="Run cost budget exceeded",
                    severity=Severity.HIGH,
                    message=(
                        f"Estimated spend ${self.total_cost_usd + estimated_cost_usd:.4f} exceeds "
                        f"max_cost_usd=${self.policy.max_cost_usd:.4f}."
                    ),
                    owasp_category="ASI08: Cascading Failures & DoS",
                    tool_name=tool_name,
                    remediation="Halt execution or switch to a lower-cost model.",
                )
            )

        return findings

    def record_call(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        *,
        succeeded: bool = True,
        cost_usd: float = 0.0,
    ) -> None:
        """Record a completed tool call in the breaker's state."""
        self.total_calls += 1
        self.total_cost_usd += max(0.0, cost_usd)
        fp = self._fingerprint(tool_name, arguments)
        self._call_counts[fp] = self._call_counts.get(fp, 0) + 1
        if succeeded:
            self.consecutive_errors = 0
        else:
            self.consecutive_errors += 1

    def reset(self) -> None:
        """Reset all per-run counters."""
        self.total_calls = 0
        self.consecutive_errors = 0
        self.total_cost_usd = 0.0
        self._call_counts.clear()
