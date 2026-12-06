"""Declarative least-privilege security policies for AI agents."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentgate.types import Action, Capability


@dataclass(frozen=True, slots=True)
class BudgetPolicy:
    """Runtime circuit-breaker limits to prevent agentic DoS and runaway spend."""

    max_tool_calls: int = 50
    max_consecutive_errors: int = 5
    max_identical_calls: int = 3
    max_cost_usd: float | None = None
    max_output_chars: int = 100_000

    def __post_init__(self) -> None:
        if self.max_tool_calls < 1:
            raise ValueError("max_tool_calls must be >= 1")
        if self.max_consecutive_errors < 1:
            raise ValueError("max_consecutive_errors must be >= 1")
        if self.max_identical_calls < 1:
            raise ValueError("max_identical_calls must be >= 1")
        if self.max_cost_usd is not None and self.max_cost_usd < 0:
            raise ValueError("max_cost_usd must be >= 0")
        if self.max_output_chars < 1:
            raise ValueError("max_output_chars must be >= 1")


@dataclass(frozen=True, slots=True)
class ToolRule:
    """Per-tool capability and approval rules."""

    name: str
    capabilities: frozenset[Capability] = field(default_factory=frozenset)
    require_approval: bool = False
    allowed: bool = True
    allowed_paths: tuple[str, ...] = ()
    allowed_domains: tuple[str, ...] = ()
    blocked_domains: tuple[str, ...] = ()
    allow_private_network: bool = False
    allow_shell_metacharacters: bool = False
    allow_destructive_sql: bool = False
    redact_secrets_in_output: bool = True


@dataclass(frozen=True, slots=True)
class SecurityPolicy:
    """Top-level security policy enforced by AgentFirewall and audited by ReadinessAuditor."""

    name: str = "default-strict"
    default_action: Action = Action.DENY
    allowed_tools: frozenset[str] = field(default_factory=frozenset)
    denied_tools: frozenset[str] = field(default_factory=frozenset)
    tool_rules: Mapping[str, ToolRule] = field(default_factory=dict)
    allowed_paths: tuple[str, ...] = ()
    allowed_domains: tuple[str, ...] = ()
    blocked_domains: tuple[str, ...] = ()
    allow_private_network: bool = False
    block_path_traversal: bool = True
    block_shell_injection: bool = True
    block_destructive_sql: bool = True
    block_prompt_injection: bool = True
    scan_secrets_in_args: bool = True
    redact_secrets_in_output: bool = True
    budget: BudgetPolicy = field(default_factory=BudgetPolicy)

    def rule_for(self, tool_name: str) -> ToolRule:
        """Return the effective ToolRule for a tool, falling back to policy defaults."""
        if tool_name in self.tool_rules:
            return self.tool_rules[tool_name]
        return ToolRule(
            name=tool_name,
            allowed=self.is_tool_allowed(tool_name),
            allowed_paths=self.allowed_paths,
            allowed_domains=self.allowed_domains,
            blocked_domains=self.blocked_domains,
            allow_private_network=self.allow_private_network,
            redact_secrets_in_output=self.redact_secrets_in_output,
        )

    def is_tool_allowed(self, tool_name: str) -> bool:
        """Return True if the tool is permitted by allow/deny lists and default_action."""
        if tool_name in self.denied_tools:
            return False
        if tool_name in self.tool_rules:
            return self.tool_rules[tool_name].allowed
        if self.allowed_tools:
            return tool_name in self.allowed_tools
        return self.default_action is Action.ALLOW

    @classmethod
    def permissive(cls, *, name: str = "permissive-guarded") -> SecurityPolicy:
        """Allow unlisted tools while still enforcing all injection, SSRF, DLP, and budget guards."""
        return cls(name=name, default_action=Action.ALLOW)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SecurityPolicy:
        """Construct a SecurityPolicy from a JSON/YAML dictionary."""
        raw_rules = data.get("tool_rules", {})
        parsed_rules: dict[str, ToolRule] = {}
        if isinstance(raw_rules, Mapping):
            for tname, cfg in raw_rules.items():
                if not isinstance(cfg, Mapping):
                    raise ValueError(f"tool_rules[{tname!r}] must be a mapping")
                caps = frozenset(Capability(c) for c in cfg.get("capabilities", ()))
                parsed_rules[str(tname)] = ToolRule(
                    name=str(tname),
                    capabilities=caps,
                    require_approval=bool(cfg.get("require_approval", False)),
                    allowed=bool(cfg.get("allowed", True)),
                    allowed_paths=tuple(str(p) for p in cfg.get("allowed_paths", ())),
                    allowed_domains=tuple(str(d) for d in cfg.get("allowed_domains", ())),
                    blocked_domains=tuple(str(d) for d in cfg.get("blocked_domains", ())),
                    allow_private_network=bool(cfg.get("allow_private_network", False)),
                    allow_shell_metacharacters=bool(cfg.get("allow_shell_metacharacters", False)),
                    allow_destructive_sql=bool(cfg.get("allow_destructive_sql", False)),
                    redact_secrets_in_output=bool(cfg.get("redact_secrets_in_output", True)),
                )

        raw_budget = data.get("budget", {})
        if not isinstance(raw_budget, Mapping):
            raise ValueError("budget must be a mapping")
        budget = BudgetPolicy(
            max_tool_calls=int(raw_budget.get("max_tool_calls", 50)),
            max_consecutive_errors=int(raw_budget.get("max_consecutive_errors", 5)),
            max_identical_calls=int(raw_budget.get("max_identical_calls", 3)),
            max_cost_usd=(
                float(raw_budget["max_cost_usd"]) if raw_budget.get("max_cost_usd") is not None else None
            ),
            max_output_chars=int(raw_budget.get("max_output_chars", 100_000)),
        )

        return cls(
            name=str(data.get("name", "custom")),
            default_action=Action(str(data.get("default_action", "deny"))),
            allowed_tools=frozenset(str(t) for t in data.get("allowed_tools", ())),
            denied_tools=frozenset(str(t) for t in data.get("denied_tools", ())),
            tool_rules=parsed_rules,
            allowed_paths=tuple(str(p) for p in data.get("allowed_paths", ())),
            allowed_domains=tuple(str(d) for d in data.get("allowed_domains", ())),
            blocked_domains=tuple(str(d) for d in data.get("blocked_domains", ())),
            allow_private_network=bool(data.get("allow_private_network", False)),
            block_path_traversal=bool(data.get("block_path_traversal", True)),
            block_shell_injection=bool(data.get("block_shell_injection", True)),
            block_destructive_sql=bool(data.get("block_destructive_sql", True)),
            block_prompt_injection=bool(data.get("block_prompt_injection", True)),
            scan_secrets_in_args=bool(data.get("scan_secrets_in_args", True)),
            redact_secrets_in_output=bool(data.get("redact_secrets_in_output", True)),
            budget=budget,
        )

    @classmethod
    def from_file(cls, path: str | Path) -> SecurityPolicy:
        """Load a SecurityPolicy from a `.json` or `.yaml`/`.yml` file."""
        file_path = Path(path)
        text = file_path.read_text(encoding="utf-8")
        if file_path.suffix.lower() in (".yaml", ".yml"):
            try:
                import yaml  # type: ignore[import-untyped]
            except ImportError as exc:
                raise ImportError("Loading YAML policies requires PyYAML: pip install 'agentgate[yaml]'") from exc
            parsed = yaml.safe_load(text)
        else:
            parsed = json.loads(text)
        if not isinstance(parsed, Mapping):
            raise ValueError(f"Policy file {file_path} must contain a mapping")
        return cls.from_dict(parsed)

    def to_dict(self) -> dict[str, Any]:
        """Serialize policy to a JSON-compatible dictionary."""
        return {
            "name": self.name,
            "default_action": self.default_action.value,
            "allowed_tools": sorted(self.allowed_tools),
            "denied_tools": sorted(self.denied_tools),
            "tool_rules": {
                name: {
                    "capabilities": sorted(c.value for c in rule.capabilities),
                    "require_approval": rule.require_approval,
                    "allowed": rule.allowed,
                    "allowed_paths": list(rule.allowed_paths),
                    "allowed_domains": list(rule.allowed_domains),
                    "blocked_domains": list(rule.blocked_domains),
                    "allow_private_network": rule.allow_private_network,
                    "allow_shell_metacharacters": rule.allow_shell_metacharacters,
                    "allow_destructive_sql": rule.allow_destructive_sql,
                    "redact_secrets_in_output": rule.redact_secrets_in_output,
                }
                for name, rule in sorted(self.tool_rules.items())
            },
            "allowed_paths": list(self.allowed_paths),
            "allowed_domains": list(self.allowed_domains),
            "blocked_domains": list(self.blocked_domains),
            "allow_private_network": self.allow_private_network,
            "block_path_traversal": self.block_path_traversal,
            "block_shell_injection": self.block_shell_injection,
            "block_destructive_sql": self.block_destructive_sql,
            "block_prompt_injection": self.block_prompt_injection,
            "scan_secrets_in_args": self.scan_secrets_in_args,
            "redact_secrets_in_output": self.redact_secrets_in_output,
            "budget": {
                "max_tool_calls": self.budget.max_tool_calls,
                "max_consecutive_errors": self.budget.max_consecutive_errors,
                "max_identical_calls": self.budget.max_identical_calls,
                "max_cost_usd": self.budget.max_cost_usd,
                "max_output_chars": self.budget.max_output_chars,
            },
        }
