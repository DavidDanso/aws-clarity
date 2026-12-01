"""Customer Onboarding & IAM Trust-Hardening Regression Tests.

Covers:
  1. Partition-aware IAM Role ARN validation (aws, aws-us-gov, aws-cn vs invalid inputs).
  2. CloudFormation template syntax, exact 28/6/34 permission parity, TrustedPrincipalArn
     backward-compatibility & account-root delegation warning, and ExternalId condition logic.
  3. Local CLI ExternalId non-substitution and MFA shared-config profile invocation without
     duplicate AssumeRole calls.
  4. Documentation & onboarding UI accuracy (TrustedPrincipalArn, ExternalId, MFA profiles,
     CloudWatch alarm type coverage, and stale reference cleanup).
"""

import io
import re
import sys
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import MagicMock, patch

BACKEND_DIR = Path(__file__).resolve().parent
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import aws_clarity_cli  # noqa: E402
import local_engine  # noqa: E402
import utils  # noqa: E402
from exceptions import InvalidRoleARNError  # noqa: E402


class TestPartitionAwareRoleArnValidation(unittest.TestCase):
    def test_accepts_supported_aws_partitions(self):
        valid_arns = [
            "arn:aws:iam::123456789012:role/AWSClarityLocalReadOnlyRole",
            "arn:aws:iam::123456789012:role/service-role/team/Audit.Role+1_2=3,4@5-6",
            "arn:aws-us-gov:iam::123456789012:role/AWSClarityLocalReadOnlyRole",
            "arn:aws-us-gov:iam::123456789012:role/audit/GovAuditRole",
            "arn:aws-cn:iam::123456789012:role/AWSClarityLocalReadOnlyRole",
            "arn:aws-cn:iam::123456789012:role/sec/ChinaAuditRole",
        ]
        for arn in valid_arns:
            with self.subTest(arn=arn):
                self.assertEqual(utils.validate_role_arn(f"  {arn}  "), arn)

    def test_rejects_invalid_partitions_namespaces_types_and_formats(self):
        invalid_arns = [
            # Invalid / unsupported partitions
            "arn:aws-fake:iam::123456789012:role/AuditRole",
            "arn:aws-iso:iam::123456789012:role/AuditRole",
            "arn:aws-eusc:iam::123456789012:role/AuditRole",
            "arn:gcp:iam::123456789012:role/AuditRole",
            "arn::iam::123456789012:role/AuditRole",
            # Invalid service namespace
            "arn:aws:sts::123456789012:role/AuditRole",
            "arn:aws:s3::123456789012:role/AuditRole",
            # Invalid resource type
            "arn:aws:iam::123456789012:user/Alice",
            "arn:aws:iam::123456789012:root",
            "arn:aws:iam::123456789012:group/Auditors",
            "arn:aws:iam::123456789012:policy/ReadOnly",
            # Malformed account ID (including non-ASCII Unicode digits)
            "arn:aws:iam::12345678901:role/AuditRole",
            "arn:aws:iam::1234567890123:role/AuditRole",
            "arn:aws:iam::1234567890ab:role/AuditRole",
            "arn:aws:iam::١٢٣٤٥٦٧٨٩٠١٢:role/AuditRole",
            "arn:aws:iam:::role/AuditRole",
            # Malformed ARN structure / non-empty region / invalid or non-ASCII chars
            "arn:aws:iam:us-east-1:123456789012:role/AuditRole",
            "arn:aws:iam::123456789012:role/",
            "arn:aws:iam::123456789012:role/bad role",
            "arn:aws:iam::123456789012:role/Rôle",
            "arn:aws:iam::123456789012:role/path/Rôle",
            "not-an-arn",
            "",
        ]
        for arn in invalid_arns:
            with self.subTest(arn=arn):
                with self.assertRaises(InvalidRoleARNError):
                    utils.validate_role_arn(arn)


class TestCustomerCloudFormationTemplateHardening(unittest.TestCase):
    def setUp(self):
        self.cfn_path = REPO_ROOT / "infra" / "aws-clarity-readonly-role.yaml"
        self.cfn_text = self.cfn_path.read_text(encoding="utf-8")

    def test_trusted_principal_retains_root_compat_and_warns_about_account_delegation(self):
        pattern_m = re.search(
            r"TrustedPrincipalArn:.*?AllowedPattern:\s*\"([^\"]+)\"",
            self.cfn_text,
            re.DOTALL,
        )
        self.assertIsNotNone(pattern_m, "TrustedPrincipalArn AllowedPattern missing")
        pattern = re.compile(pattern_m.group(1))

        # Backward compatibility preserved: exact role, exact user, and account root across partitions
        self.assertIsNotNone(pattern.fullmatch("arn:aws:iam::123456789012:role/YourSSOPermissionSetRole"))
        self.assertIsNotNone(pattern.fullmatch("arn:aws:iam::123456789012:user/YourAuditorUser"))
        self.assertIsNotNone(pattern.fullmatch("arn:aws:iam::123456789012:root"))
        self.assertIsNotNone(pattern.fullmatch("arn:aws-us-gov:iam::123456789012:role/GovAuditRole"))
        self.assertIsNotNone(pattern.fullmatch("arn:aws-cn:iam::123456789012:root"))
        self.assertIsNone(pattern.fullmatch("arn:aws:iam::123456789012:group/Bad"))

        flat = " ".join(self.cfn_text.split()).lower()
        self.assertIn("delegates trust to the entire aws account", flat)
        self.assertIn("not only the root user", flat)
        self.assertIn("exact iam role", flat)

    def test_external_id_is_optional_and_not_described_as_secret(self):
        self.assertIn("HasExternalId: !Not [!Equals [!Ref ExternalId, \"\"]]", self.cfn_text)
        self.assertIn("sts:ExternalId: !Ref ExternalId", self.cfn_text)
        self.assertIn("!Ref AWS::NoValue", self.cfn_text)
        flat = " ".join(self.cfn_text.split()).lower()
        self.assertIn("not a password or secret", flat)
        self.assertIn("confused-deputy", flat)
        self.assertNotIn("aws:multifactorauthpresent", flat)

    def test_customer_permission_counts_unchanged_at_28_default_6_s3_34_combined(self):
        default_block = self.cfn_text.split("Sid: AWSClarityLocalZeroRequestCostReadOnly")[1].split('Resource: "*"')[0]
        s3_block = self.cfn_text.split("Sid: AWSClarityLocalOptionalS3Metadata")[1].split('Resource: "*"')[0]
        default_actions = re.findall(r"^\s*-\s+([a-z0-9-]+:[A-Za-z0-9*]+)\s*$", default_block, re.MULTILINE)
        s3_actions = re.findall(r"^\s*-\s+([a-z0-9-]+:[A-Za-z0-9*]+)\s*$", s3_block, re.MULTILINE)

        self.assertEqual(len(default_actions), 28)
        self.assertEqual(len(s3_actions), 6)
        self.assertEqual(len(set(default_actions) | set(s3_actions)), 34)
        self.assertEqual(default_actions, local_engine.build_policy_document(include_s3=False)["Statement"][0]["Action"])
        self.assertEqual(
            set(default_actions) | set(s3_actions),
            set(local_engine.build_policy_document(include_s3=True)["Statement"][0]["Action"]),
        )


class TestCustomerCliAuthSeparation(unittest.TestCase):
    def test_local_role_arn_without_external_id_does_not_substitute_default_external_id(self):
        base_session = MagicMock()
        sts_client = MagicMock()
        sts_client.assume_role.return_value = {
            "Credentials": {
                "AccessKeyId": "ASIAEXAMPLEKEY123456",
                "SecretAccessKey": "synthetic-secret-value",
                "SessionToken": "synthetic-session-token",
            }
        }
        base_session.client.return_value = sts_client

        with patch("local_engine.boto3.Session", side_effect=[base_session, MagicMock()]):
            local_engine.create_local_session(
                profile="customer-prof",
                role_arn="arn:aws-us-gov:iam::123456789012:role/AWSClarityLocalReadOnlyRole",
                external_id=None,
            )

        sts_client.assume_role.assert_called_once_with(
            RoleArn="arn:aws-us-gov:iam::123456789012:role/AWSClarityLocalReadOnlyRole",
            RoleSessionName="AWSClarityLocalScan",
            DurationSeconds=3600,
        )
        call_kwargs = sts_client.assume_role.call_args.kwargs
        self.assertNotIn("ExternalId", call_kwargs)
        self.assertNotIn("SerialNumber", call_kwargs)
        self.assertNotIn("TokenCode", call_kwargs)

    def test_mfa_shared_config_profile_without_role_arn_does_not_call_custom_assume_role(self):
        fake_session = MagicMock()
        with patch("local_engine.boto3.Session", return_value=fake_session) as mock_sess:
            sess = local_engine.create_local_session(profile="customer-mfa-ro", role_arn=None)

        self.assertIs(sess, fake_session)
        mock_sess.assert_called_once_with(profile_name="customer-mfa-ro", region_name="us-east-1")
        fake_session.client.assert_not_called()

    def test_external_id_without_role_arn_rejected_before_any_aws_call(self):
        # 1. Direct engine guard raises ValueError before boto3.Session
        with patch("local_engine.boto3.Session") as mock_sess:
            with self.assertRaises(ValueError) as ctx:
                local_engine.create_local_session(
                    profile="customer-mfa-ro",
                    role_arn=None,
                    external_id="cust-ext-123",
                )
        mock_sess.assert_not_called()
        msg = str(ctx.exception)
        self.assertIn("--role-arn", msg)
        self.assertIn("~/.aws/config", msg)
        self.assertIn("external_id", msg)

        # 2. CLI `scan` and `doctor` reject `--external-id` without `--role-arn` (exit code 2, zero AWS calls)
        for argv in (
            ["scan", "--profile", "customer-mfa-ro", "--external-id", "cust-ext-123", "--yes"],
            ["doctor", "--profile", "customer-mfa-ro", "--external-id", "cust-ext-123"],
        ):
            stderr_buf = io.StringIO()
            with patch("aws_clarity_cli.create_local_session") as mock_create, redirect_stderr(stderr_buf):
                rc = aws_clarity_cli.main(argv)
            self.assertEqual(rc, 2, f"Expected exit code 2 for {argv}")
            mock_create.assert_not_called()
            err_text = stderr_buf.getvalue()
            self.assertIn("--external-id", err_text)
            self.assertIn("--role-arn", err_text)
            self.assertIn("~/.aws/config", err_text)
            self.assertIn("external_id", err_text)

    def test_external_id_with_role_arn_continues_working(self):
        base_session = MagicMock()
        sts_client = MagicMock()
        sts_client.assume_role.return_value = {
            "Credentials": {
                "AccessKeyId": "ASIAEXAMPLEKEY123456",
                "SecretAccessKey": "synthetic-secret-value",
                "SessionToken": "synthetic-session-token",
            }
        }
        base_session.client.return_value = sts_client

        with patch("local_engine.boto3.Session", side_effect=[base_session, MagicMock()]):
            local_engine.create_local_session(
                profile="customer-prof",
                role_arn="arn:aws-cn:iam::123456789012:role/AWSClarityLocalReadOnlyRole",
                external_id="cust-ext-9876",
            )

        sts_client.assume_role.assert_called_once_with(
            RoleArn="arn:aws-cn:iam::123456789012:role/AWSClarityLocalReadOnlyRole",
            RoleSessionName="AWSClarityLocalScan",
            DurationSeconds=3600,
            ExternalId="cust-ext-9876",
        )


class TestDocumentationAndStaleReferenceAccuracy(unittest.TestCase):
    def test_audit_doc_external_id_wording_fixed(self):
        audit = (REPO_ROOT / "docs" / "AUDIT.md").read_text(encoding="utf-8")
        self.assertNotIn("sts:ExternalId` secret values", audit)
        self.assertIn("`sts:ExternalId` condition values", audit)

    def test_cloudwatch_alarm_type_coverage_documented_accurately(self):
        rules = (REPO_ROOT / "docs" / "SUPPORTED_SERVICES_AND_RULES.md").read_text(encoding="utf-8").lower()
        self.assertIn("metric alarms:** assessed", rules)
        self.assertIn("composite alarms:** not assessed", rules)
        self.assertIn("log alarms:** not assessed", rules)
        self.assertIn("alarmtypes", rules)

    def test_mfa_and_external_id_and_root_guidance_present_in_docs(self):
        for rel in ("docs/GETTING_STARTED.md", "docs/IAM_PERMISSIONS.md"):
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            flat = " ".join(text.split()).lower().replace("**", "")
            self.assertRegex(flat, r"delegat(?:es|ing) trust to the entire aws account", f"Missing :root warning in {rel}")
            self.assertIn("not a password or secret", flat, f"Missing ExternalId clarification in {rel}")
            self.assertIn("mfa_serial", flat, f"Missing MFA profile guidance in {rel}")
            self.assertIn("source_profile", flat, f"Missing source_profile guidance in {rel}")
            self.assertIn("duration_seconds", flat, f"Missing duration_seconds guidance in {rel}")
            self.assertIn("external_id = your-customer-specific-external-id", flat, f"Missing optional external_id in MFA profile docs in {rel}")
            self.assertIn("~/.aws/config", flat, f"Missing ~/.aws/config guidance in {rel}")

    def test_stale_doc_references_and_maintainer_identifiers_cleaned(self):
        sec_priv = (REPO_ROOT / "docs" / "SECURITY_AND_PRIVACY.md").read_text(encoding="utf-8")
        self.assertNotIn("not yet live", sec_priv.lower())
        self.assertIn("releases/tag/v1.1.0", sec_priv)

        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("Legacy hosted Terraform (`scans_enabled = false` default", readme)

        constants_js = (REPO_ROOT / "frontend" / "src" / "utils" / "constants.js").read_text(encoding="utf-8")
        self.assertNotIn("infra/iam.tf", constants_js)
        self.assertIn("infra/aws-clarity-readonly-role.yaml", constants_js)

        for rel in ("docs/REPOSITORY_EXPOSURE_PREFLIGHT.md", "docs/RELEASE_NEXT_STEPS.md"):
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("252-day-old", text, f"Stale key age still present in {rel}")
            self.assertNotIn("`danso`", text, f"Maintainer IAM username still present in {rel}")


if __name__ == "__main__":
    unittest.main()
