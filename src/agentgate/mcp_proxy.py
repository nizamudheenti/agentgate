"""Transparent JSON-RPC 2.0 MCP security proxy with tool-schema rug-pull pinning."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from agentgate.detectors import detect_prompt_injection
from agentgate.firewall import AgentFirewall
from agentgate.types import Action, Decision, Finding, Severity

JSONRPC_SECURITY_DENIED = -32001


def compute_tool_fingerprint(tool: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 fingerprint for an MCP tool definition."""
    canonical_payload = {
        "name": tool.get("name", ""),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", {}),
        "annotations": tool.get("annotations", {}),
    }
    encoded = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


@dataclass
class ToolPinRegistry:
    """Tracks SHA-256 fingerprints of MCP tools to detect mid-session rug-pull mutations."""

    pins: dict[str, str] = field(default_factory=dict)
    strict_pins: bool = False

    def verify_or_pin(self, tool: Mapping[str, Any]) -> tuple[bool, str, Finding | None]:
        """Verify a tool against its pinned SHA-256 fingerprint, or pin it on first sight.

        Returns ``(is_valid, fingerprint, finding_or_none)``.
        """
        name = str(tool.get("name", ""))
        fingerprint = compute_tool_fingerprint(tool)
        expected = self.pins.get(name)

        if expected is None:
            if self.strict_pins:
                finding = Finding(
                    rule_id="AG-MCP-003",
                    title="Unpinned MCP tool rejected in strict pin mode",
                    severity=Severity.HIGH,
                    message=f"MCP tool '{name}' is not present in the pinned tool lockfile.",
                    owasp_category="ASI04: Supply Chain & Tool Poisoning",
                    tool_name=name,
                    remediation="Review and add the tool's SHA-256 fingerprint to the pin lockfile.",
                )
                return False, fingerprint, finding
            self.pins[name] = fingerprint
            return True, fingerprint, None

        if expected != fingerprint:
            finding = Finding(
                rule_id="AG-MCP-002",
                title="MCP tool rug-pull detected (schema/description drift)",
                severity=Severity.CRITICAL,
                message=(
                    f"MCP tool '{name}' mutated mid-session: expected SHA-256 "
                    f"{expected[:12]}..., got {fingerprint[:12]}...."
                ),
                owasp_category="ASI04: Supply Chain & Tool Poisoning",
                tool_name=name,
                remediation="Block mutated tools and inspect the upstream MCP server for compromise.",
            )
            return False, fingerprint, finding

        return True, fingerprint, None

    def save(self, path: str | Path) -> None:
        """Persist pinned tool fingerprints to a JSON lockfile."""
        Path(path).write_text(
            json.dumps({"pins": dict(sorted(self.pins.items()))}, indent=2) + "\n",
            encoding="utf-8",
        )

    @classmethod
    def from_file(cls, path: str | Path, *, strict_pins: bool = False) -> ToolPinRegistry:
        """Load pinned tool fingerprints from a JSON lockfile."""
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        pins = raw.get("pins", {}) if isinstance(raw, dict) else {}
        return cls(
            pins={str(k): str(v) for k, v in pins.items()},
            strict_pins=strict_pins,
        )


def _jsonrpc_error(request_id: Any, message: str, *, data: dict[str, Any] | None = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": JSONRPC_SECURITY_DENIED, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": err}


class MCPSecurityProxy:
    """Inspects and enforces AgentGate policies on JSON-RPC 2.0 MCP traffic."""

    def __init__(
        self,
        firewall: AgentFirewall,
        *,
        pin_registry: ToolPinRegistry | None = None,
        block_poisoned_tools: bool = True,
        block_rug_pulls: bool = True,
    ) -> None:
        self.firewall = firewall
        self.pin_registry = pin_registry or ToolPinRegistry()
        self.block_poisoned_tools = block_poisoned_tools
        self.block_rug_pulls = block_rug_pulls
        self._pending_requests: dict[Any, tuple[str, str | None]] = {}
        self._lock = threading.Lock()

    def handle_client_message(
        self, message: Mapping[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Process a client -> MCP server JSON-RPC message.

        Returns ``(forward_to_server, immediate_response_to_client)``.
        """
        msg = dict(message)
        method = msg.get("method")
        req_id = msg.get("id")

        if method == "tools/call":
            params = msg.get("params")
            if not isinstance(params, Mapping):
                params = {}
            tool_name = str(params.get("name", ""))
            raw_args = params.get("arguments")
            arguments: Mapping[str, Any] = raw_args if isinstance(raw_args, Mapping) else {}

            decision = self.firewall.check_tool_call(tool_name, arguments)
            if not decision.allowed:
                error_payload = _jsonrpc_error(
                    req_id,
                    f"AgentGate blocked MCP tool call '{tool_name}': {decision.reason}",
                    data={
                        "action": decision.action.value,
                        "tool": tool_name,
                        "findings": [f.to_dict() for f in decision.findings],
                    },
                )
                return None, error_payload

            if req_id is not None:
                with self._lock:
                    self._pending_requests[req_id] = ("tools/call", tool_name)
            return msg, None

        if method == "tools/list" and req_id is not None:
            with self._lock:
                self._pending_requests[req_id] = ("tools/list", None)

        return msg, None

    def handle_server_message(self, message: Mapping[str, Any]) -> dict[str, Any]:
        """Process an MCP server -> client JSON-RPC response message."""
        msg = dict(message)
        req_id = msg.get("id")
        pending: tuple[str, str | None] | None = None
        if req_id is not None:
            with self._lock:
                pending = self._pending_requests.pop(req_id, None)

        if pending is None or "result" not in msg or not isinstance(msg["result"], Mapping):
            return msg

        method, tool_name = pending
        result = dict(msg["result"])

        if method == "tools/list":
            raw_tools = result.get("tools")
            if isinstance(raw_tools, list):
                safe_tools: list[Any] = []
                for tool in raw_tools:
                    if not isinstance(tool, Mapping):
                        safe_tools.append(tool)
                        continue
                    tname = str(tool.get("name", ""))
                    blocked = False

                    pin_ok, _fp, pin_finding = self.pin_registry.verify_or_pin(tool)
                    if not pin_ok and pin_finding is not None:
                        self.firewall.audit_log.record(
                            Decision(
                                action=Action.DENY if self.block_rug_pulls else Action.ALLOW,
                                tool_name=tname,
                                reason=pin_finding.message,
                                findings=(pin_finding,),
                            ),
                            phase="mcp_tools_list",
                            principal=self.firewall.principal,
                        )
                        if self.block_rug_pulls:
                            blocked = True

                    description = str(tool.get("description", ""))
                    inj_findings = detect_prompt_injection(description, tool_name=tname)
                    if inj_findings:
                        self.firewall.audit_log.record(
                            Decision(
                                action=Action.DENY if self.block_poisoned_tools else Action.ALLOW,
                                tool_name=tname,
                                reason=inj_findings[0].message,
                                findings=tuple(inj_findings),
                            ),
                            phase="mcp_tools_list",
                            principal=self.firewall.principal,
                        )
                        if self.block_poisoned_tools:
                            blocked = True

                    if not blocked:
                        safe_tools.append(dict(tool))

                result["tools"] = safe_tools
                msg["result"] = result
            return msg

        if method == "tools/call" and tool_name is not None:
            decision = self.firewall.check_tool_output(tool_name, result)
            msg["result"] = decision.redacted_payload if decision.redacted_payload is not None else result
            return msg

        return msg


def _write_json_line(stream: IO[str], payload: Mapping[str, Any], lock: threading.Lock) -> None:
    line = json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n"
    with lock:
        stream.write(line)
        stream.flush()


def run_stdio_proxy(
    command: Sequence[str],
    *,
    firewall: AgentFirewall,
    pin_registry: ToolPinRegistry | None = None,
    block_poisoned_tools: bool = True,
    block_rug_pulls: bool = True,
    client_in: IO[str] | None = None,
    client_out: IO[str] | None = None,
) -> int:
    """Launch a downstream stdio MCP server and transparently enforce AgentGate policies."""
    if not command:
        raise ValueError("Proxy command must not be empty.")

    in_stream = client_in if client_in is not None else sys.stdin
    out_stream = client_out if client_out is not None else sys.stdout
    out_lock = threading.Lock()
    proxy = MCPSecurityProxy(
        firewall,
        pin_registry=pin_registry,
        block_poisoned_tools=block_poisoned_tools,
        block_rug_pulls=block_rug_pulls,
    )

    proc = subprocess.Popen(
        list(command),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        encoding="utf-8",
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def _pump_server_to_client() -> None:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                with out_lock:
                    out_stream.write(raw_line)
                    out_stream.flush()
                continue
            if isinstance(parsed, dict):
                processed = proxy.handle_server_message(parsed)
                _write_json_line(out_stream, processed, out_lock)
            else:
                with out_lock:
                    out_stream.write(raw_line)
                    out_stream.flush()

    server_thread = threading.Thread(target=_pump_server_to_client, daemon=True)
    server_thread.start()

    try:
        for raw_line in in_stream:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                proc.stdin.write(raw_line)
                proc.stdin.flush()
                continue
            if isinstance(parsed, dict):
                forward, immediate = proxy.handle_client_message(parsed)
                if immediate is not None:
                    _write_json_line(out_stream, immediate, out_lock)
                if forward is not None:
                    proc.stdin.write(json.dumps(forward, separators=(",", ":"), ensure_ascii=False) + "\n")
                    proc.stdin.flush()
            else:
                proc.stdin.write(raw_line)
                proc.stdin.flush()
    finally:
        proc.stdin.close()
        server_thread.join(timeout=5.0)
        proc.wait(timeout=5.0)

    return proc.returncode
