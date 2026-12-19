# AgentGate

**Framework-agnostic cybersecurity firewall, runtime circuit breaker, and offline readiness auditor for AI agents.**

Zero required runtime dependencies. Pure Python 3.10+. Drops into **Pydantic AI, Google ADK, LangGraph, Smolagents, FastMCP, LiteLLM, OpenAI SDK**, or plain Python tools in 3 lines of code.

## Why AgentGate?

Prompt-injection regexes aren't enough for tool-using agents. Production agents fail at the **tool execution boundary**: path traversal, SSRF to cloud metadata (`169.254.169.254`), shell/SQL injection, secret exfiltration, MCP tool-description poisoning, and runaway DoS loops.

AgentGate gives you **two layers in one package**:
1. **Runtime Capability Firewall (`AgentFirewall`)** — sub-millisecond deterministic enforcement on every tool call and output, with SHA-256 hash-chained audit logs and human-in-the-loop approval hooks.
2. **Offline Agent Readiness Auditor (`ReadinessAuditor` / `agentgate audit`)** — \$0-cost static + adversarial red-team CI gate producing a **0–100 Readiness Score** and **SARIF 2.1.0** output for GitHub Code Scanning.

## Installation

```bash
pip install agentgate
# Optional YAML policy support:
pip install "agentgate[yaml]"
```

## 3-Line Quickstart

```python
from agentgate import AgentFirewall, Capability, SecurityPolicy, ToolRule

policy = SecurityPolicy(
    allowed_tools=frozenset({"read_file", "fetch_url"}),
    tool_rules={
        "read_file": ToolRule(name="read_file", capabilities=frozenset({Capability.READ}), allowed_paths=("./workspace",)),
        "fetch_url": ToolRule(name="fetch_url", capabilities=frozenset({Capability.NETWORK}), allowed_domains=("api.github.com",)),
    },
)
fw = AgentFirewall(policy)

@fw.tool
def read_file(path: str) -> str:
    """Read a workspace file."""
    return open(path).read()
```

Now `read_file("../../etc/passwd")` raises `SecurityViolationError`, leaked AWS/OpenAI/GitHub tokens in tool outputs are automatically redacted, and every decision is recorded to a tamper-evident SHA-256 hash-chained audit log.

## Framework Integration

- **Pydantic AI / Google ADK / LangGraph / Smolagents:**
  ```python
  from agentgate import wrap_tools
  safe_tools = wrap_tools(fw, [read_file, fetch_url])
  ```
- **MCP / FastMCP:**
  ```python
  from agentgate import make_mcp_middleware
  middleware = make_mcp_middleware(fw)
  ```
- **LiteLLM / OpenAI tool dispatch:**
  ```python
  from agentgate import guard_tool_call
  result = guard_tool_call(fw, tool_name, arguments, executor)
  ```

## Offline Readiness Audit & CI Gate

```bash
# Generate a starter strict policy
agentgate init-policy -o agentgate.policy.json

# Run offline security + adversarial probe audit (exits 1 if score < 70 or high/critical findings)
agentgate audit -p agentgate.policy.json

# Export SARIF 2.1.0 for GitHub Code Scanning
agentgate audit -p agentgate.policy.json --format sarif > agentgate.sarif

# Verify tamper-evident audit log integrity
agentgate verify-log audit.jsonl

# Transparently proxy ANY stdio MCP server with policy enforcement & SHA-256 rug-pull pinning
agentgate proxy -p agentgate.policy.json --pins agentgate.pins.json -- uvx some-mcp-server
```

## GitHub Actions CI Integration

```yaml
- uses: nizamudheenti/agentgate@v0.2.0
  with:
    policy: agentgate.policy.json
    fail-under: "80"
    sarif-output: agentgate.sarif
```

## License

Apache-2.0
