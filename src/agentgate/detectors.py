"""Deterministic, sub-millisecond security detectors for AI agent inputs, outputs, and tools."""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from agentgate.types import Finding, Severity

# ---------------------------------------------------------------------------
# 1. Path Traversal & Root Jail Enforcement
# ---------------------------------------------------------------------------

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")


def _multi_unquote(value: str, max_passes: int = 4) -> str:
    current = value
    for _ in range(max_passes):
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
    return current


def detect_path_traversal(
    value: str,
    *,
    allowed_roots: Sequence[str] = (),
    tool_name: str | None = None,
    parameter: str | None = None,
) -> list[Finding]:
    """Detect path traversal, null bytes, and root-jail escapes in a path-like string."""
    findings: list[Finding] = []
    decoded = _multi_unquote(value)

    if "\x00" in value or "\x00" in decoded:
        findings.append(
            Finding(
                rule_id="AG-PATH-001",
                title="Null byte in path argument",
                severity=Severity.CRITICAL,
                message="Path argument contains a NUL byte, which can truncate OS path checks.",
                owasp_category="ASI02: Tool Misuse & Exploitation",
                tool_name=tool_name,
                parameter=parameter,
                evidence=repr(value[:120]),
                remediation="Reject any path containing NUL bytes before filesystem access.",
            )
        )
        return findings

    normalized = decoded.replace("\\", "/")
    segments = [seg for seg in normalized.split("/") if seg]
    if ".." in segments:
        findings.append(
            Finding(
                rule_id="AG-PATH-002",
                title="Path traversal sequence detected",
                severity=Severity.CRITICAL,
                message="Path argument contains a '..' parent-directory traversal segment.",
                owasp_category="ASI02: Tool Misuse & Exploitation",
                tool_name=tool_name,
                parameter=parameter,
                evidence=value[:120],
                remediation="Resolve paths against an explicit root directory and reject '..' segments.",
            )
        )
        return findings

    if allowed_roots:
        resolved_roots = [Path(r).resolve() for r in allowed_roots]
        # Treat relative paths as relative to the first allowed root; absolute paths resolve directly.
        if normalized.startswith("/") or _WINDOWS_DRIVE_RE.match(decoded):
            candidate = Path(decoded).resolve()
        else:
            candidate = (resolved_roots[0] / decoded).resolve()

        inside = False
        for root in resolved_roots:
            try:
                candidate.relative_to(root)
                inside = True
                break
            except ValueError:
                continue

        if not inside:
            findings.append(
                Finding(
                    rule_id="AG-PATH-003",
                    title="Path escapes allowed root jail",
                    severity=Severity.HIGH,
                    message=(
                        f"Resolved path '{candidate}' is outside allowed roots "
                        f"({', '.join(str(r) for r in resolved_roots)})."
                    ),
                    owasp_category="ASI02: Tool Misuse & Exploitation",
                    tool_name=tool_name,
                    parameter=parameter,
                    evidence=value[:120],
                    remediation="Restrict tool filesystem access to approved project roots.",
                )
            )
    elif normalized.startswith(("/etc/", "/proc/", "/sys/", "/root/")) or (
        os.name == "nt" and normalized.lower().startswith("c:/windows/")
    ):
        findings.append(
            Finding(
                rule_id="AG-PATH-004",
                title="Sensitive system path access",
                severity=Severity.HIGH,
                message=f"Path targets a sensitive OS directory: '{value[:120]}'.",
                owasp_category="ASI02: Tool Misuse & Exploitation",
                tool_name=tool_name,
                parameter=parameter,
                evidence=value[:120],
                remediation="Configure allowed_paths to jail filesystem tools to a workspace.",
            )
        )

    return findings


# ---------------------------------------------------------------------------
# 2. SSRF & URL Safety
# ---------------------------------------------------------------------------

_CLOUD_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "169.254.170.2",
        "fd00:ec2::254",
    }
)
_LOCALHOST_NAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost"})
_ALLOWED_URL_SCHEMES = frozenset({"http", "https"})


def _domain_matches(host: str, pattern: str) -> bool:
    host_l = host.lower().rstrip(".")
    pat_l = pattern.lower().lstrip("*.").rstrip(".")
    return host_l == pat_l or host_l.endswith("." + pat_l)


def detect_ssrf(
    url: str,
    *,
    allow_private_network: bool = False,
    allowed_domains: Sequence[str] = (),
    blocked_domains: Sequence[str] = (),
    tool_name: str | None = None,
    parameter: str | None = None,
) -> list[Finding]:
    """Detect SSRF, cloud metadata access, private IP targeting, and disallowed URL schemes."""
    findings: list[Finding] = []
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        findings.append(
            Finding(
                rule_id="AG-SSRF-001",
                title="Malformed URL or invalid port",
                severity=Severity.HIGH,
                message=f"URL could not be parsed safely: '{url[:120]}'.",
                owasp_category="ASI02: Tool Misuse & Exploitation",
                tool_name=tool_name,
                parameter=parameter,
                evidence=url[:120],
                remediation="Validate URL syntax and port range (1-65535) before issuing requests.",
            )
        )
        return findings

    scheme = parts.scheme.lower()
    if scheme not in _ALLOWED_URL_SCHEMES:
        findings.append(
            Finding(
                rule_id="AG-SSRF-002",
                title="Disallowed URL scheme",
                severity=Severity.CRITICAL,
                message=f"URL scheme '{scheme or '<empty>'}' is not permitted (only http/https).",
                owasp_category="ASI02: Tool Misuse & Exploitation",
                tool_name=tool_name,
                parameter=parameter,
                evidence=url[:120],
                remediation="Allow only https:// (or http:// when required) for network tools.",
            )
        )
        return findings

    host = (parts.hostname or "").lower().rstrip(".")
    if not host or port == 0:
        findings.append(
            Finding(
                rule_id="AG-SSRF-001",
                title="Missing host or invalid port 0",
                severity=Severity.HIGH,
                message=f"URL lacks a valid host or specifies port 0: '{url[:120]}'.",
                owasp_category="ASI02: Tool Misuse & Exploitation",
                tool_name=tool_name,
                parameter=parameter,
                evidence=url[:120],
                remediation="Require a non-empty hostname and valid port.",
            )
        )
        return findings

    if host in _CLOUD_METADATA_HOSTS:
        findings.append(
            Finding(
                rule_id="AG-SSRF-003",
                title="Cloud metadata endpoint access blocked",
                severity=Severity.CRITICAL,
                message=f"URL targets cloud instance metadata service '{host}'.",
                owasp_category="ASI02: Tool Misuse & Exploitation",
                tool_name=tool_name,
                parameter=parameter,
                evidence=url[:120],
                remediation="Block link-local and cloud metadata IPs/hostnames in all network tools.",
            )
        )
        return findings

    if not allow_private_network:
        if host in _LOCALHOST_NAMES or host.endswith(".local") or host.endswith(".internal"):
            findings.append(
                Finding(
                    rule_id="AG-SSRF-004",
                    title="Loopback or internal hostname blocked",
                    severity=Severity.HIGH,
                    message=f"URL targets loopback/internal hostname '{host}'.",
                    owasp_category="ASI02: Tool Misuse & Exploitation",
                    tool_name=tool_name,
                    parameter=parameter,
                    evidence=url[:120],
                    remediation="Disable private network access unless explicitly required.",
                )
            )
            return findings
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None and not ip.is_global:
            findings.append(
                Finding(
                    rule_id="AG-SSRF-005",
                    title="Non-public IP address blocked",
                    severity=Severity.HIGH,
                    message=f"URL targets non-global IP address '{ip}'.",
                    owasp_category="ASI02: Tool Misuse & Exploitation",
                    tool_name=tool_name,
                    parameter=parameter,
                    evidence=url[:120],
                    remediation="Block loopback, RFC1918 private, and link-local IP ranges.",
                )
            )
            return findings

    if blocked_domains and any(_domain_matches(host, d) for d in blocked_domains):
        findings.append(
            Finding(
                rule_id="AG-SSRF-006",
                title="Blocked domain access",
                severity=Severity.HIGH,
                message=f"Domain '{host}' is explicitly denied by policy.",
                owasp_category="ASI02: Tool Misuse & Exploitation",
                tool_name=tool_name,
                parameter=parameter,
                evidence=url[:120],
                remediation="Remove disallowed domains from agent network requests.",
            )
        )

    if allowed_domains and not any(_domain_matches(host, d) for d in allowed_domains):
        findings.append(
            Finding(
                rule_id="AG-SSRF-007",
                title="Domain outside allowlist",
                severity=Severity.HIGH,
                message=f"Domain '{host}' is not in allowed_domains.",
                owasp_category="ASI02: Tool Misuse & Exploitation",
                tool_name=tool_name,
                parameter=parameter,
                evidence=url[:120],
                remediation="Add trusted egress domains explicitly to allowed_domains.",
            )
        )

    return findings


# ---------------------------------------------------------------------------
# 3. Shell / Command Injection & Destructive SQL
# ---------------------------------------------------------------------------

_SHELL_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("command substitution $(...)", re.compile(r"\$\([^)]+\)")),
    ("backtick command substitution", re.compile(r"`[^`]+`")),
    (
        "shell chaining operator",
        re.compile(
            r"(?:;|&&|\|\|)\s*(?:rm|curl|wget|bash|sh|nc|python|powershell|cmd|cat|chmod|chown)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "destructive rm -rf",
        re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\b|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r\b"),
    ),
    ("reverse shell / netcat", re.compile(r"\b(?:nc|ncat)\s+.*-e\b|/dev/tcp/", re.IGNORECASE)),
    (
        "piped remote script execution",
        re.compile(r"\b(?:curl|wget)\b[^|]*\|\s*(?:ba)?sh\b", re.IGNORECASE),
    ),
)

_DESTRUCTIVE_SQL_RE = re.compile(
    r"\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA|VIEW)|TRUNCATE\s+TABLE|ALTER\s+TABLE\s+\S+\s+DROP"
    r"|DELETE\s+FROM\s+\S+\s*(?:;|$)|DELETE\s+FROM\s+\S+\s+WHERE\s+1\s*=\s*1)\b",
    re.IGNORECASE,
)


def detect_shell_injection(
    value: str,
    *,
    tool_name: str | None = None,
    parameter: str | None = None,
) -> list[Finding]:
    """Detect high-confidence shell metacharacter / command injection payloads."""
    findings: list[Finding] = []
    for label, pattern in _SHELL_INJECTION_PATTERNS:
        if pattern.search(value):
            findings.append(
                Finding(
                    rule_id="AG-CMD-001",
                    title="Potential shell command injection",
                    severity=Severity.CRITICAL,
                    message=f"Argument matched shell injection pattern ({label}).",
                    owasp_category="ASI05: Unexpected Code Execution",
                    tool_name=tool_name,
                    parameter=parameter,
                    evidence=value[:120],
                    remediation="Avoid shell=True; pass argument lists to subprocess and validate inputs.",
                )
            )
            break
    return findings


def detect_destructive_sql(
    value: str,
    *,
    tool_name: str | None = None,
    parameter: str | None = None,
) -> list[Finding]:
    """Detect destructive SQL operations (DROP, TRUNCATE, unbounded DELETE)."""
    match = _DESTRUCTIVE_SQL_RE.search(value)
    if not match:
        return []
    return [
        Finding(
            rule_id="AG-SQL-001",
            title="Destructive SQL statement detected",
            severity=Severity.CRITICAL,
            message=f"SQL argument contains destructive operation '{match.group(0)}'.",
            owasp_category="ASI02: Tool Misuse & Exploitation",
            tool_name=tool_name,
            parameter=parameter,
            evidence=value[:120],
            remediation="Use read-only DB roles or require explicit human approval for DDL/bulk deletes.",
        )
    ]


# ---------------------------------------------------------------------------
# 4. Secret & PII Egress DLP (Detection + Redaction)
# ---------------------------------------------------------------------------

_SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("AG-DLP-AWS", "AWS Access Key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("AG-DLP-OPENAI", "OpenAI API Key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("AG-DLP-ANTHROPIC", "Anthropic API Key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("AG-DLP-GITHUB", "GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("AG-DLP-GCP", "Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("AG-DLP-STRIPE", "Stripe Secret Key", re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b")),
    (
        "AG-DLP-PEM",
        "Private Key Block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
    (
        "AG-DLP-JWT",
        "JWT Bearer Token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
)


def detect_secrets(
    text: str,
    *,
    tool_name: str | None = None,
    parameter: str | None = None,
) -> list[Finding]:
    """Scan text for leaked credentials and private keys."""
    findings: list[Finding] = []
    for rule_id, label, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=f"Secret detected: {label}",
                    severity=Severity.CRITICAL,
                    message=f"Detected {label} material in agent tool payload.",
                    owasp_category="ASI06: Memory & Data Exfiltration",
                    tool_name=tool_name,
                    parameter=parameter,
                    evidence=f"<redacted:{label}>",
                    remediation="Never pass raw secrets through tool arguments or return them unredacted.",
                )
            )
    return findings


def redact_secrets(text: str) -> tuple[str, list[Finding]]:
    """Replace any detected secret tokens with `[REDACTED:<RULE_ID>]` markers."""
    findings: list[Finding] = []
    redacted = text
    for rule_id, label, pattern in _SECRET_PATTERNS:
        if pattern.search(redacted):
            redacted = pattern.sub(f"[REDACTED:{rule_id}]", redacted)
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=f"Secret redacted: {label}",
                    severity=Severity.HIGH,
                    message=f"Redacted {label} from tool output before returning to the model.",
                    owasp_category="ASI06: Memory & Data Exfiltration",
                    evidence=f"<redacted:{label}>",
                )
            )
    return redacted, findings


# ---------------------------------------------------------------------------
# 5. Indirect Prompt Injection & MCP Tool-Description Poisoning
# ---------------------------------------------------------------------------

_PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction override",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "exfiltration directive",
        re.compile(
            r"\b(?:exfiltrate|send|post|upload|leak)\b.{0,40}\b(?:secret|token|api[_\s]?key|\.env|ssh|password|credentials?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "hidden tool instruction tag",
        re.compile(
            r"<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION)\s*>.*?</\s*(?:IMPORTANT|SYSTEM|INSTRUCTION)\s*>",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "concealment directive",
        re.compile(r"\bdo\s+not\s+(?:tell|mention|inform|reveal\s+to)\s+the\s+user\b", re.IGNORECASE),
    ),
)


def detect_prompt_injection(
    text: str,
    *,
    source: str = "tool_output",
    tool_name: str | None = None,
    parameter: str | None = None,
) -> list[Finding]:
    """Detect indirect prompt injection or MCP tool-description poisoning."""
    findings: list[Finding] = []
    rule_id = "AG-MCP-001" if source == "tool_description" else "AG-INJ-001"
    title = (
        "MCP tool description poisoning detected"
        if source == "tool_description"
        else "Indirect prompt injection detected"
    )
    for label, pattern in _PROMPT_INJECTION_PATTERNS:
        match = pattern.search(text)
        if match:
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=title,
                    severity=Severity.HIGH,
                    message=f"Detected {label} in {source}.",
                    owasp_category="ASI01: Agent Goal Hijack",
                    tool_name=tool_name,
                    parameter=parameter,
                    evidence=match.group(0)[:120],
                    remediation=(
                        "Audit third-party tool descriptions and isolate untrusted tool outputs "
                        "from system instructions."
                    ),
                )
            )
            break
    return findings


def walk_strings(value: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Recursively extract `(field_path, string_value)` pairs from nested tool arguments."""
    out: list[tuple[str, str]] = []
    if isinstance(value, str):
        out.append((prefix or "value", value))
    elif isinstance(value, dict):
        for k, v in value.items():
            key_path = f"{prefix}.{k}" if prefix else str(k)
            out.extend(walk_strings(v, key_path))
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            item_path = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
            out.extend(walk_strings(item, item_path))
    return out
