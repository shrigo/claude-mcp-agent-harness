#!/usr/bin/env python3
"""
Model Context Protocol (MCP) JSON-RPC 2.0 stdio Server.

Implements MCP protocol methods (`initialize`, `tools/list`, `tools/call`) over stdin/stdout
so it plugs directly into Claude Desktop, Claude Code, or any MCP-compatible client with
zero external dependencies required.
"""

from __future__ import annotations

import json
import re
import sys
from typing import Any

from policy_gate import evaluate_tool_call

SERVER_INFO = {"name": "claude-mcp-agent-harness", "version": "1.0.0"}
PROTOCOL_VERSION = "2024-11-05"

KNOWN_KEV = {
    "CVE-2024-3094": {"cvss": 10.0, "epss": 0.89, "kev": True, "summary": "XZ Utils backdoor RCE"},
    "CVE-2024-21626": {"cvss": 8.6, "epss": 0.62, "kev": True, "summary": "runc container escape"},
    "CVE-2021-44228": {"cvss": 10.0, "epss": 0.97, "kev": True, "summary": "Apache Log4j2 JNDI RCE (Log4Shell)"},
}

IAC_CHECKS: list[tuple[str, str, re.Pattern[str]]] = [
    ("CRITICAL", "Public 0.0.0.0/0 SSH/RDP ingress detected", re.compile(r"0\.0\.0\.0/0[\s\S]{0,120}(22|3389)|(22|3389)[\s\S]{0,120}0\.0\.0\.0/0")),
    ("CRITICAL", "Hardcoded AWS access key (AKIA...) detected", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("HIGH", "Privileged Kubernetes container enabled (privileged: true)", re.compile(r"privileged\s*:\s*true", re.I)),
    ("HIGH", "Public S3 bucket ACL detected (public-read)", re.compile(r"public-read(?:-write)?", re.I)),
]

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "lookup_cve_policy",
        "description": "Evaluate a CVE against CISA KEV, asset tier, and internet exposure to return P0-P3 remediation SLA.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cve_id": {"type": "string", "description": "CVE identifier, e.g. CVE-2024-3094"},
                "internet_exposed": {"type": "boolean", "description": "Whether asset is internet-reachable"},
                "asset_tier": {"type": "string", "enum": ["Tier-0", "Tier-1", "Tier-2", "Tier-3"]},
            },
            "required": ["cve_id", "internet_exposed", "asset_tier"],
        },
    },
    {
        "name": "scan_iac_snippet",
        "description": "Scan a Terraform or Kubernetes YAML snippet for high-risk security misconfigurations and leaked keys.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "iac_text": {"type": "string", "description": "Terraform HCL or Kubernetes YAML snippet"},
            },
            "required": ["iac_text"],
        },
    },
    {
        "name": "draft_remediation_ticket",
        "description": "Mutating action: draft a ServiceNow/Jira remediation ticket (requires valid HMAC-SHA256 hitl_token).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "asset": {"type": "string"},
                "cve_id": {"type": "string"},
                "priority": {"type": "string", "enum": ["P0", "P1", "P2", "P3"]},
                "hitl_token": {"type": "string", "description": "HMAC-SHA256 operator approval token"},
            },
            "required": ["asset", "cve_id", "priority"],
        },
    },
]


def execute_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    gate = evaluate_tool_call(name, arguments)
    if gate.decision != "ALLOW":
        return {
            "status": gate.decision,
            "blocked": True,
            "reasons": gate.reasons,
        }

    if name == "lookup_cve_policy":
        cve_id = str(arguments.get("cve_id", "")).upper()
        exposed = bool(arguments.get("internet_exposed", False))
        tier = str(arguments.get("asset_tier", "Tier-2"))
        intel = KNOWN_KEV.get(cve_id, {"cvss": 7.5, "epss": 0.15, "kev": False, "summary": "Standard tracked CVE"})
        if intel["kev"] and (exposed or tier == "Tier-0"):
            priority, sla_days = "P0", 1
        elif intel["kev"] or (exposed and intel["cvss"] >= 8.0):
            priority, sla_days = "P1", 7
        else:
            priority, sla_days = "P2", 30
        return {
            "status": "OK",
            "cve_id": cve_id,
            "in_cisa_kev": intel["kev"],
            "cvss": intel["cvss"],
            "epss": intel["epss"],
            "priority": priority,
            "sla_days": sla_days,
            "summary": intel["summary"],
        }

    if name == "scan_iac_snippet":
        iac_text = str(arguments.get("iac_text", ""))
        findings = [
            {"severity": sev, "finding": desc}
            for sev, desc, pat in IAC_CHECKS
            if pat.search(iac_text)
        ]
        return {
            "status": "OK",
            "finding_count": len(findings),
            "gate": "FAIL" if any(f["severity"] == "CRITICAL" for f in findings) else "WARN" if findings else "PASS",
            "findings": findings,
        }

    if name == "draft_remediation_ticket":
        return {
            "status": "TICKET_DRAFTED",
            "hitl_verified": True,
            "ticket": {
                "system": "ServiceNow VR",
                "asset": arguments.get("asset"),
                "cve_id": arguments.get("cve_id"),
                "priority": arguments.get("priority"),
                "state": "Ready for Dispatch",
            },
        }

    return {"status": "ERROR", "message": f"Unknown tool: {name}"}


def handle_jsonrpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}

    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        tool_args = params.get("arguments") or {}
        output = execute_tool(tool_name, tool_args)
        is_error = bool(output.get("blocked", False))
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(output)}],
                "isError": is_error,
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = handle_jsonrpc_request(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
        except json.JSONDecodeError as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    serve_stdio()
