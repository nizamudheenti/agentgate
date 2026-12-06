from __future__ import annotations

import pytest

from agentgate import (
    AgentFirewall,
    BudgetPolicy,
    CircuitBreaker,
    SecurityPolicy,
    SecurityViolationError,
)


def test_circuit_breaker_identical_call_loop() -> None:
    cb = CircuitBreaker(BudgetPolicy(max_identical_calls=2, max_tool_calls=10))
    for _ in range(2):
        assert cb.check_before_call("search", {"q": "same"}) == []
        cb.record_call("search", {"q": "same"}, succeeded=True)
    findings = cb.check_before_call("search", {"q": "same"})
    assert findings and findings[0].rule_id == "AG-DOS-003"


def test_circuit_breaker_error_streak_and_reset() -> None:
    cb = CircuitBreaker(BudgetPolicy(max_consecutive_errors=2, max_tool_calls=10))
    cb.record_call("tool", {"a": 1}, succeeded=False)
    cb.record_call("tool", {"a": 2}, succeeded=False)
    findings = cb.check_before_call("tool", {"a": 3})
    assert findings and findings[0].rule_id == "AG-DOS-002"
    cb.reset()
    assert cb.check_before_call("tool", {"a": 3}) == []


def test_circuit_breaker_cost_cap() -> None:
    cb = CircuitBreaker(BudgetPolicy(max_cost_usd=1.0))
    cb.record_call("llm", {"p": "a"}, cost_usd=0.8)
    findings = cb.check_before_call("llm", {"p": "b"}, estimated_cost_usd=0.3)
    assert findings and findings[0].rule_id == "AG-DOS-004"


def test_firewall_enforces_max_tool_calls() -> None:
    fw = AgentFirewall(
        SecurityPolicy.permissive().__class__(
            default_action=SecurityPolicy.permissive().default_action,
            budget=BudgetPolicy(max_tool_calls=2),
        )
    )

    @fw.tool
    def ping(n: int) -> int:
        return n

    assert ping(1) == 1
    assert ping(2) == 2
    with pytest.raises(SecurityViolationError):
        ping(3)
