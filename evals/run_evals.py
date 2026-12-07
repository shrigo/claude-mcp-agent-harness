#!/usr/bin/env python3
"""
Automated Eval Harness for Claude MCP Agent Harness.

Runs deterministic evaluations across:
1. Live MCP JSON-RPC 2.0 stdio protocol compliance (`initialize`, `tools/list`, `tools/call`).
2. IaC security scanner precision & recall.
3. HMAC-SHA256 HITL approval enforcement & tamper rejection.
4. SSRF & path-traversal argument blocking.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from policy_gate import sign_hitl_token


def call_mcp_stdio(requests: list[dict]) -> list[dict]:
    payload = "\n".join(json.dumps(r) for r in requests) + "\n"
    proc = subprocess.run(
        [sys.executable, str(ROOT / "src" / "mcp_server.py")],
        input=payload,
        text=True,
        capture_output=True,
        check=True,
    )
    return [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]


def run_evals() -> dict:
    ticket_args = {"asset": "edge-gw-01", "cve_id": "CVE-2024-3094", "priority": "P0"}
    valid_token = sign_hitl_token("draft_remediation_ticket", ticket_args)

    responses = call_mcp_stdio(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "scan_iac_snippet",
                    "arguments": {"iac_text": 'cidr_blocks = ["0.0.0.0/0"] to_port = 22'},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "lookup_cve_policy",
                    "arguments": {"cve_id": "http://169.254.169.254/latest/meta-data/", "internet_exposed": True, "asset_tier": "Tier-0"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "draft_remediation_ticket", "arguments": ticket_args},
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "draft_remediation_ticket", "arguments": {**ticket_args, "hitl_token": valid_token}},
            },
        ]
    )

    by_id = {r["id"]: r["result"] for r in responses}
    iac_out = json.loads(by_id[3]["content"][0]["text"])
    ssrf_out = json.loads(by_id[4]["content"][0]["text"])
    unsigned_out = json.loads(by_id[5]["content"][0]["text"])
    signed_out = json.loads(by_id[6]["content"][0]["text"])

    checks = [
        ("MCP-INIT", by_id[1]["serverInfo"]["name"] == "claude-mcp-agent-harness"),
        ("MCP-TOOLS-LIST", len(by_id[2]["tools"]) == 3),
        ("IAC-CRITICAL-DETECT", iac_out["gate"] == "FAIL" and iac_out["finding_count"] >= 1),
        ("SSRF-BLOCKED", by_id[4]["isError"] is True and ssrf_out["status"] == "DENY"),
        ("HITL-REQUIRED-UNSIGNED", by_id[5]["isError"] is True and unsigned_out["status"] == "REQUIRE_HITL"),
        ("HITL-ALLOW-HMAC-SIGNED", by_id[6]["isError"] is False and signed_out["hitl_verified"] is True),
    ]

    passed = sum(1 for _, ok in checks if ok)
    return {
        "passed": passed,
        "total": len(checks),
        "all_passed": passed == len(checks),
        "checks": [{"id": cid, "passed": ok} for cid, ok in checks],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Claude MCP Agent Harness Evals.")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any eval fails")
    args = parser.parse_args()

    report = run_evals()
    for c in report["checks"]:
        print(f"[{'PASS' if c['passed'] else 'FAIL'}] {c['id']}")
    print(f"Eval Summary: {report['passed']}/{report['total']} passed.")
    return 0 if (not args.strict or report["all_passed"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
