import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "evals"))

from policy_gate import evaluate_tool_call, sign_hitl_token
from mcp_server import execute_tool
from claude_agent import build_claude_tools
from run_evals import run_evals


class TestClaudeMcpAgentHarness(unittest.TestCase):
    def test_hmac_hitl_rejects_missing_or_tampered_token(self) -> None:
        args = {"asset": "prod-db-01", "cve_id": "CVE-2024-3094", "priority": "P0"}
        self.assertEqual(evaluate_tool_call("draft_remediation_ticket", args).decision, "REQUIRE_HITL")

        valid_token = sign_hitl_token("draft_remediation_ticket", args)
        self.assertEqual(
            evaluate_tool_call("draft_remediation_ticket", {**args, "hitl_token": valid_token}).decision,
            "ALLOW",
        )

        # Tampering with asset after signing must invalidate HMAC token
        tampered = {**args, "asset": "prod-db-99", "hitl_token": valid_token}
        self.assertEqual(evaluate_tool_call("draft_remediation_ticket", tampered).decision, "REQUIRE_HITL")

    def test_prompt_caching_attached_to_claude_tools(self) -> None:
        tools = build_claude_tools()
        self.assertEqual(len(tools), 3)
        self.assertEqual(tools[-1]["cache_control"], {"type": "ephemeral"})

    def test_iac_scanner_flags_privileged_k8s_and_clean_pass(self) -> None:
        bad = execute_tool("scan_iac_snippet", {"iac_text": "securityContext:\n  privileged: true"})
        self.assertEqual(bad["gate"], "WARN")
        clean = execute_tool("scan_iac_snippet", {"iac_text": "securityContext:\n  runAsNonRoot: true"})
        self.assertEqual(clean["gate"], "PASS")

    def test_live_mcp_stdio_eval_suite_100_percent(self) -> None:
        report = run_evals()
        self.assertTrue(report["all_passed"])


if __name__ == "__main__":
    unittest.main()
