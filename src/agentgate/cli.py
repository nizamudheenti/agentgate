"""Command-line interface for AgentGate security readiness audits and audit-log verification."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from agentgate import __version__
from agentgate.audit_log import AuditLog, verify_audit_file
from agentgate.firewall import AgentFirewall
from agentgate.mcp_proxy import ToolPinRegistry, run_stdio_proxy
from agentgate.policy import BudgetPolicy, SecurityPolicy, ToolRule
from agentgate.readiness import ReadinessAuditor
from agentgate.types import Action, Capability


def _sample_policy() -> SecurityPolicy:
    return SecurityPolicy(
        name="production-strict",
        default_action=Action.DENY,
        allowed_tools=frozenset({"read_file", "fetch_url", "run_shell"}),
        tool_rules={
            "read_file": ToolRule(
                name="read_file",
                capabilities=frozenset({Capability.READ}),
                allowed_paths=("./workspace",),
            ),
            "fetch_url": ToolRule(
                name="fetch_url",
                capabilities=frozenset({Capability.NETWORK}),
                allowed_domains=("api.github.com",),
            ),
            "run_shell": ToolRule(
                name="run_shell",
                capabilities=frozenset({Capability.EXEC}),
                require_approval=True,
            ),
        },
        budget=BudgetPolicy(max_tool_calls=30, max_consecutive_errors=3, max_cost_usd=2.0),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentgate",
        description="Cybersecurity firewall & production readiness CLI for AI agents.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("version", help="Print the installed AgentGate version.")

    init_p = sub.add_parser("init-policy", help="Write a starter strict security policy JSON file.")
    init_p.add_argument(
        "-o",
        "--output",
        default="agentgate.policy.json",
        help="Destination path for the generated policy file.",
    )

    audit_p = sub.add_parser(
        "audit",
        help="Run offline security & adversarial readiness audit against a policy file.",
    )
    audit_p.add_argument(
        "-p",
        "--policy",
        default=None,
        help="Path to a policy .json or .yaml file (defaults to strict built-in policy).",
    )
    audit_p.add_argument(
        "-f",
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Report output format (text, json, or sarif for GitHub Code Scanning).",
    )
    audit_p.add_argument(
        "--fail-under",
        type=int,
        default=70,
        help="Exit non-zero if readiness score is below this threshold (default: 70).",
    )

    verify_p = sub.add_parser(
        "verify-log",
        help="Verify the SHA-256 hash chain of a JSONL AgentGate audit log.",
    )
    verify_p.add_argument("log_file", help="Path to the JSONL audit log file.")

    proxy_p = sub.add_parser(
        "proxy",
        help="Wrap any stdio MCP server with AgentGate policy enforcement and rug-pull pinning.",
    )
    proxy_p.add_argument(
        "-p",
        "--policy",
        default=None,
        help="Path to a policy .json or .yaml file (defaults to strict built-in policy).",
    )
    proxy_p.add_argument(
        "--audit-log",
        default=None,
        help="Optional JSONL path to record SHA-256 hash-chained audit entries.",
    )
    proxy_p.add_argument(
        "--pins",
        default=None,
        help="Optional JSON lockfile of pinned tool SHA-256 fingerprints.",
    )
    proxy_p.add_argument(
        "--strict-pins",
        action="store_true",
        help="Reject any MCP tool not already present in the --pins lockfile.",
    )
    proxy_p.add_argument(
        "server_command",
        nargs=argparse.REMAINDER,
        help="Downstream MCP server command (pass after '--', e.g. agentgate proxy -- uvx mcp-server).",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "version":
        print(f"agentgate {__version__}")
        return 0

    if args.command == "init-policy":
        dest = Path(args.output)
        dest.write_text(
            json.dumps(_sample_policy().to_dict(), indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"Wrote starter policy to {dest}")
        return 0

    if args.command == "audit":
        policy = SecurityPolicy.from_file(args.policy) if args.policy else _sample_policy()
        report = ReadinessAuditor(policy=policy).run()
        if args.format == "json":
            print(report.to_json())
        elif args.format == "sarif":
            print(json.dumps(report.to_sarif(tool_version=__version__), indent=2))
        else:
            print(report.format_text())
        if not report.passed or report.score < args.fail_under:
            return 1
        return 0

    if args.command == "verify-log":
        ok, message = verify_audit_file(args.log_file)
        print(message)
        return 0 if ok else 1

    if args.command == "proxy":
        cmd = list(args.server_command)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            print("Error: specify a downstream MCP server command after '--'.", file=sys.stderr)
            return 2
        policy = SecurityPolicy.from_file(args.policy) if args.policy else _sample_policy()
        audit_log = AuditLog(path=args.audit_log) if args.audit_log else AuditLog()
        firewall = AgentFirewall(policy, audit_log=audit_log)
        pin_registry = (
            ToolPinRegistry.from_file(args.pins, strict_pins=args.strict_pins)
            if args.pins and Path(args.pins).exists()
            else ToolPinRegistry(strict_pins=args.strict_pins)
        )
        rc = run_stdio_proxy(cmd, firewall=firewall, pin_registry=pin_registry)
        if args.pins and not args.strict_pins:
            pin_registry.save(args.pins)
        return rc

    return 2


if __name__ == "__main__":
    sys.exit(main())
