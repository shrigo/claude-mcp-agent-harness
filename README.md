# Claude MCP Agent Harness

[![CI Gate](https://img.shields.io/badge/CI-MCP%20%26%20Eval%20Gate-0284c7?style=flat-square)](#quickstart)
[![SDK](https://img.shields.io/badge/Anthropic-Claude%20SDK%20%2B%20Bedrock%20%2B%20MCP-7c3aed?style=flat-square)](#architecture)
[![Python](https://img.shields.io/badge/Python-3.10%2B-059669?style=flat-square)](#quickstart)
[![License: MIT](https://img.shields.io/badge/License-MIT-slate?style=flat-square)](LICENSE)

Production **Model Context Protocol (MCP)** server, **Anthropic Claude SDK** tool-use orchestrator (with Prompt Caching & AWS Bedrock support), **HMAC-SHA256 Human-in-the-Loop (HITL)** execution gate, and automated **eval harness** for enterprise Forward Deployed Engineering (FDE) & AI Security deployments.

---

## Architecture

```mermaid
flowchart LR
    C["Claude Client / Orchestrator<br/>(Anthropic API · Amazon Bedrock)"] -->|Prompt Caching + Tool Use| G["Policy & HITL Gate<br/>(Allowlist · SSRF/Path Block · HMAC-SHA256)"]
    G -->|JSON-RPC 2.0 over stdio| M["MCP Server<br/>(lookup_cve_policy · scan_iac_snippet · draft_remediation_ticket)"]
    M --> E["Eval Harness & CI<br/>(Protocol · Security · Live Claude Evals)"]
```

---

## What's Included

| Component | Path | Purpose |
| :--- | :--- | :--- |
| **MCP JSON-RPC 2.0 Server** | `src/mcp_server.py` | Standards-compliant `stdio` MCP server compatible with **Claude Desktop** and **Claude Code** (`tools/list`, `tools/call`) |
| **Claude SDK Orchestrator** | `src/claude_agent.py` | Multi-turn Claude `tool_use` loop with **Prompt Caching** (`ephemeral`), `max_turns` circuit breaker, token accounting, and `anthropic` / `bedrock` provider switch |
| **Policy & HMAC HITL Gate** | `src/policy_gate.py` | Enforces tool allowlists, blocks SSRF/path-traversal/shell-injection arguments, and verifies **HMAC-SHA256** signed HITL tokens before mutating actions |
| **Automated Eval Harness** | `evals/run_evals.py` | Deterministic security, IaC detection, and live `stdio` MCP protocol evals (+ optional `--live` Claude API eval mode) |
| **Unit & Integration Tests** | `tests/test_harness.py` | Verifies HMAC HITL signing/tamper rejection, IaC scanning, policy gating, and live subprocess JSON-RPC `stdio` calls |
| **Claude Desktop Config** | `claude_desktop_config.example.json` | Drop-in MCP server config for Claude Desktop / Claude Code |

---

## Quickstart

### 1. Run Deterministic Tests & Evals (Zero API Key Required)
```bash
# Run unit & live MCP stdio integration tests
python3 -m unittest discover -s tests -v

# Run automated FDE eval suite
python3 evals/run_evals.py --strict
```

### 2. Run with Live Anthropic Claude API (or Amazon Bedrock)
```bash
pip install -r requirements.txt
export ANTHROPIC_API_KEY="sk-ant-..."

# Run live multi-turn Claude tool-use loop with Prompt Caching
python3 src/claude_agent.py \
  --provider anthropic \
  --prompt "Scan this Terraform snippet for security risks: resource aws_security_group { cidr_blocks = ['0.0.0.0/0'] to_port = 22 }"
```

### 3. Connect to Claude Desktop / Claude Code
Copy `claude_desktop_config.example.json` into your Claude Desktop MCP config and point `args` to your local path for `src/mcp_server.py`.

---

## Author
Built by **Shrigo** — Cybersecurity Engineer & AI Security Architect · [aimit.pro](https://www.aimit.pro) · [posturepilot.io](https://posturepilot.io)
