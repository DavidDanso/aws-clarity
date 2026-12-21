"""Regression tests for AWS Clarity v1.1.7 cost-wording corrections."""

from pathlib import Path
import re
import unittest

import aws_clarity_cli
import lambda_handler
import local_engine

REPO_ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_ABSOLUTE_COST_PHRASES = (
    "$0 in AWS API request charges",
    "$0 AWS API fees",
    "$0 AWS API request charges",
    "$0 per-request AWS API charges",
    "zero billable AWS API requests",
    "zero-request-charge services",
    "zero-request-charge checks",
    "zero-request-charge default actions",
    "keep scanning free",
    "without incurring AWS API request fees",
)


class TestV117CostWordingGuard(unittest.TestCase):
    def test_version_consistency_v1_1_7(self):
        pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject_text, re.MULTILINE)
        self.assertIsNotNone(match, "version field missing in pyproject.toml")
        self.assertEqual(match.group(1), "1.1.7")
        self.assertEqual(local_engine.CLI_VERSION, "1.1.7")

    def test_cli_user_visible_source_has_no_absolute_zero_cost_claims(self):
        cli_src = (REPO_ROOT / "backend" / "aws_clarity_cli.py").read_text(encoding="utf-8")
        lowered = cli_src.lower()
        for phrase in FORBIDDEN_ABSOLUTE_COST_PHRASES:
            self.assertNotIn(
                phrase.lower(),
                lowered,
                f"aws_clarity_cli.py must not contain absolute zero-cost claim: {phrase}",
            )

        # Help text from built parser must also be clean
        help_text = aws_clarity_cli.build_parser().format_help().lower()
        self.assertNotIn("zero-cost actions", help_text)
        self.assertNotIn("zero-request-charge", help_text)

    def test_unsupported_services_report_text_has_no_absolute_free_claim(self):
        reasons = " ".join(item.get("reason", "") for item in lambda_handler.OUT_OF_SCOPE_DISCLOSURES).lower()
        self.assertNotIn("keep scanning free", reasons)
        self.assertNotIn("free configuration metadata", reasons)

    def test_public_docs_have_no_absolute_zero_cost_claims(self):
        doc_paths = [
            REPO_ROOT / "README.md",
            REPO_ROOT / "docs" / "BETA_TESTER_GUIDE.md",
            REPO_ROOT / "docs" / "BETA_FEEDBACK.md",
            REPO_ROOT / "docs" / "BETA_OPERATIONS_PLAN.md",
            REPO_ROOT / "docs" / "COST_TRANSPARENCY.md",
            REPO_ROOT / "docs" / "IAM_PERMISSIONS.md",
            REPO_ROOT / "docs" / "SUPPORTED_SERVICES_AND_RULES.md",
            REPO_ROOT / "docs" / "AUDIT.md",
        ]
        for path in doc_paths:
            text = path.read_text(encoding="utf-8").lower()
            for phrase in FORBIDDEN_ABSOLUTE_COST_PHRASES:
                self.assertNotIn(
                    phrase.lower(),
                    text,
                    f"{path.name} must not contain absolute zero-cost claim: {phrase}",
                )


if __name__ == "__main__":
    unittest.main()
