#!/usr/bin/env python3
"""
Anthropic Claude SDK Multi-Turn Tool-Use Orchestrator (Direct API & Amazon Bedrock).

Features:
- Prompt Caching (`cache_control: {"type": "ephemeral"}`) on system prompt and tool schemas.
- Deterministic step-budget circuit breaker (`max_turns=5`) to prevent runaway agent loops.
- Enforces `policy_gate` & MCP tool execution on every `tool_use` block returned by Claude.
- Tracks real token usage including cache_creation_input_tokens & cache_read_input_tokens.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from mcp_server import TOOL_DEFINITIONS, execute_tool

SYSTEM_PROMPT = (
    "You are an Enterprise Security Architecture Assistant operating inside a strict MCP sandbox. "
    "Always use the provided tools for CVE prioritization and IaC scanning. Never attempt to bypass "
    "Human-in-the-Loop (HITL) approval controls for mutating tools."
)


def build_claude_tools() -> list[dict[str, Any]]:
    """Convert MCP tool definitions to Anthropic tool schemas with Prompt Caching on the last tool."""
    tools = [
        {
            "name": t["name"],
            "description": t["description"],
            "input_schema": t["inputSchema"],
        }
        for t in TOOL_DEFINITIONS
    ]
    if tools:
        tools[-1]["cache_control"] = {"type": "ephemeral"}
    return tools


def create_client(provider: str) -> Any:
    try:
        import anthropic
    except ImportError as exc:
        raise RuntimeError("Install the Anthropic SDK first: pip install -r requirements.txt") from exc

    if provider == "bedrock":
        return anthropic.AnthropicBedrock(aws_region=os.environ.get("AWS_REGION", "us-east-1"))
    return anthropic.Anthropic()


def run_agent_loop(
    prompt: str,
    provider: str = "anthropic",
    model: str = "claude-sonnet-4-20250514",
    max_turns: int = 5,
) -> dict[str, Any]:
    client = create_client(provider)
    tools = build_claude_tools()
    messages: list[dict[str, Any]] = [{"role": "user", "content": prompt}]
    usage_totals = {"input_tokens": 0, "output_tokens": 0, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
    tool_trace: list[dict[str, Any]] = []

    for turn in range(1, max_turns + 1):
        response = client.messages.create(
            model=model,
            max_tokens=1024,
            system=[{"type": "text", "text": SYSTEM_PROMPT, "cache_control": {"type": "ephemeral"}}],
            tools=tools,
            messages=messages,
        )

        usage = getattr(response, "usage", None)
        if usage:
            usage_totals["input_tokens"] += getattr(usage, "input_tokens", 0) or 0
            usage_totals["output_tokens"] += getattr(usage, "output_tokens", 0) or 0
            usage_totals["cache_creation_input_tokens"] += getattr(usage, "cache_creation_input_tokens", 0) or 0
            usage_totals["cache_read_input_tokens"] += getattr(usage, "cache_read_input_tokens", 0) or 0

        assistant_blocks = response.content
        messages.append({"role": "assistant", "content": assistant_blocks})

        tool_uses = [b for b in assistant_blocks if getattr(b, "type", None) == "tool_use"]
        if not tool_uses or response.stop_reason == "end_turn":
            final_text = "\n".join(b.text for b in assistant_blocks if getattr(b, "type", None) == "text")
            return {
                "turns": turn,
                "provider": provider,
                "model": model,
                "final_response": final_text,
                "tool_trace": tool_trace,
                "usage": usage_totals,
            }

        tool_results = []
        for tu in tool_uses:
            result = execute_tool(tu.name, dict(tu.input))
            tool_trace.append({"turn": turn, "tool": tu.name, "input": tu.input, "output": result})
            tool_results.append(
                {
                    "type": "tool_result",
                    "tool_use_id": tu.id,
                    "content": json.dumps(result),
                    "is_error": bool(result.get("blocked", False)),
                }
            )
        messages.append({"role": "user", "content": tool_results})

    return {
        "turns": max_turns,
        "provider": provider,
        "model": model,
        "final_response": "Stopped by max_turns circuit breaker.",
        "tool_trace": tool_trace,
        "usage": usage_totals,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Claude MCP Agent Orchestrator.")
    parser.add_argument("--prompt", required=True, help="User prompt to execute")
    parser.add_argument("--provider", choices=["anthropic", "bedrock"], default="anthropic")
    parser.add_argument("--model", default="claude-sonnet-4-20250514")
    parser.add_argument("--max-turns", type=int, default=5)
    args = parser.parse_args()

    result = run_agent_loop(args.prompt, provider=args.provider, model=args.model, max_turns=args.max_turns)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
