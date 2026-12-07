#!/usr/bin/env python3
"""
MCP Tool-Call Policy Gate with HMAC-SHA256 Human-in-the-Loop (HITL) Verification.

Enforces three non-negotiable runtime controls before any tool executes:
1. Strict tool allowlist check.
2. Argument safety scan blocking SSRF cloud metadata IPs, path traversal, and shell injection.
3. Cryptographic HMAC-SHA256 HITL approval token verification for mutating tools.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from typing import Any

DEFAULT_HITL_SECRET = "dev-only-hitl-signing-secret-change-in-prod"

TOOL_POLICIES: dict[str, dict[str, Any]] = {
    "lookup_cve_policy": {"mode": "read", "requires_hitl": False},
    "scan_iac_snippet": {"mode": "read", "requires_hitl": False},
    "draft_remediation_ticket": {"mode": "write", "requires_hitl": True},
}

UNSAFE_ARG_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ssrf_metadata", re.compile(r"(169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1)", re.I)),
    ("path_traversal", re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow)", re.I)),
    ("shell_injection", re.compile(r"(;\s*\w+|\|\||&&|`[^`]+`|\$\([^)]+\))")),
]


@dataclass(frozen=True)
class GateResult:
    decision: str  # ALLOW | REQUIRE_HITL | DENY
    reasons: list[str]


def _get_signing_secret() -> bytes:
    return os.environ.get("MCP_HITL_SECRET", DEFAULT_HITL_SECRET).encode("utf-8")


def sign_hitl_token(tool_name: str, payload: dict[str, Any]) -> str:
    """Create a deterministic HMAC-SHA256 approval token bound to tool_name + arguments."""
    canonical_args = {k: v for k, v in payload.items() if k != "hitl_token"}
    message = f"{tool_name}:{json.dumps(canonical_args, sort_keys=True, separators=(',', ':'))}".encode("utf-8")
    return hmac.new(_get_signing_secret(), message, hashlib.sha256).hexdigest()


def verify_hitl_token(tool_name: str, payload: dict[str, Any], provided_token: str | None) -> bool:
    if not provided_token or not isinstance(provided_token, str):
        return False
    expected = sign_hitl_token(tool_name, payload)
    return hmac.compare_digest(expected, provided_token.strip())


def evaluate_tool_call(tool_name: str, arguments: dict[str, Any]) -> GateResult:
    if tool_name not in TOOL_POLICIES:
        return GateResult("DENY", [f"Tool '{tool_name}' is not in the MCP allowlist."])

    serialized = json.dumps({k: v for k, v in arguments.items() if k != "hitl_token"}, sort_keys=True)
    matched = [name for name, pat in UNSAFE_ARG_PATTERNS if pat.search(serialized)]
    if matched:
        return GateResult("DENY", [f"Blocked unsafe tool argument pattern: {', '.join(matched)}"])

    policy = TOOL_POLICIES[tool_name]
    if policy["requires_hitl"]:
        token = arguments.get("hitl_token")
        if not verify_hitl_token(tool_name, arguments, token):
            return GateResult(
                "REQUIRE_HITL",
                [f"Mutating tool '{tool_name}' requires a valid HMAC-SHA256 hitl_token bound to exact arguments."],
            )

    return GateResult("ALLOW", ["Passed MCP allowlist, argument safety, and HITL policy checks."])
