"""Thin, zero-dependency adapters for integrating AgentGate into any AI agent framework."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Iterable, Mapping
from typing import Any, TypeVar

from agentgate.firewall import AgentFirewall
from agentgate.types import Action, ApprovalRequiredError, Capability, SecurityViolationError

F = TypeVar("F", bound=Callable[..., Any])


def wrap_tools(
    firewall: AgentFirewall,
    tools: Iterable[Callable[..., Any]],
    *,
    capabilities_by_name: Mapping[str, frozenset[Capability]] | None = None,
) -> list[Callable[..., Any]]:
    """Wrap a list of plain Python callables for Pydantic AI, Google ADK, LangGraph, or Smolagents."""
    caps_map = capabilities_by_name or {}
    wrapped: list[Callable[..., Any]] = []
    for fn in tools:
        tool_name = getattr(fn, "__name__", None)
        caps = caps_map.get(tool_name) if tool_name else None
        wrapped.append(firewall.wrap_tool(fn, capabilities=caps))
    return wrapped


def guard_tool_call(
    firewall: AgentFirewall,
    tool_name: str,
    arguments: Mapping[str, Any],
    executor: Callable[[Mapping[str, Any]], Any],
) -> Any:
    """Guard a synchronous OpenAI / LiteLLM / custom tool-call dispatch step."""
    decision = firewall.check_tool_call(tool_name, arguments)
    if decision.action is Action.REQUIRE_APPROVAL:
        raise ApprovalRequiredError(decision)
    if not decision.allowed:
        raise SecurityViolationError(decision)
    try:
        output = executor(arguments)
    except Exception:
        firewall.breaker.record_call(tool_name, arguments, succeeded=False)
        raise
    firewall.breaker.record_call(tool_name, arguments, succeeded=True)
    out_decision = firewall.check_tool_output(tool_name, output)
    if not out_decision.allowed:
        raise SecurityViolationError(out_decision)
    return out_decision.redacted_payload


async def aguard_tool_call(
    firewall: AgentFirewall,
    tool_name: str,
    arguments: Mapping[str, Any],
    executor: Callable[[Mapping[str, Any]], Awaitable[Any] | Any],
) -> Any:
    """Guard an async MCP / FastMCP / OpenAI / LiteLLM tool-call dispatch step."""
    decision = firewall.check_tool_call(tool_name, arguments)
    if decision.action is Action.REQUIRE_APPROVAL:
        raise ApprovalRequiredError(decision)
    if not decision.allowed:
        raise SecurityViolationError(decision)
    try:
        raw = executor(arguments)
        output = await raw if inspect.isawaitable(raw) else raw
    except Exception:
        firewall.breaker.record_call(tool_name, arguments, succeeded=False)
        raise
    firewall.breaker.record_call(tool_name, arguments, succeeded=True)
    out_decision = firewall.check_tool_output(tool_name, output)
    if not out_decision.allowed:
        raise SecurityViolationError(out_decision)
    return out_decision.redacted_payload


def make_mcp_middleware(
    firewall: AgentFirewall,
) -> Callable[[str, Mapping[str, Any], Callable[[Mapping[str, Any]], Awaitable[Any]]], Awaitable[Any]]:
    """Return an async middleware hook `(tool_name, arguments, call_next)` for MCP / FastMCP servers."""

    async def middleware(
        tool_name: str,
        arguments: Mapping[str, Any],
        call_next: Callable[[Mapping[str, Any]], Awaitable[Any]],
    ) -> Any:
        return await aguard_tool_call(firewall, tool_name, arguments, call_next)

    return middleware
