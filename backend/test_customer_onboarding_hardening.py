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

import datetime
import io
import json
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
from botocore.exceptions import ClientError  # noqa: E402
from exceptions import AssumeRoleError, InvalidRoleARNError  # noqa: E402
from scanner import ec2 as ec2_scanner  # noqa: E402
from scanner import iam as iam_scanner  # noqa: E402
from scanner import misconfig  # noqa: E402


class TestCommercialPartitionRoleArnValidation(unittest.TestCase):
    def test_accepts_commercial_aws_partition_role_arns(self):
        self.assertEqual(utils.SUPPORTED_AWS_PARTITIONS, ("aws",))
        valid_arns = [
            "arn:aws:iam::123456789012:role/AWSClarityLocalReadOnlyRole",
            "arn:aws:iam::123456789012:role/service-role/team/Audit.Role+1_2=3,4@5-6",
        ]
        for arn in valid_arns:
            with self.subTest(arn=arn):
                self.assertEqual(utils.validate_role_arn(f"  {arn}  "), arn)

    def test_rejects_govcloud_china_and_isolated_partitions_with_clear_error(self):
        unsupported_partition_arns = [
            ("aws-us-gov", "arn:aws-us-gov:iam::123456789012:role/AWSClarityLocalReadOnlyRole"),
            ("aws-us-gov", "arn:aws-us-gov:iam::123456789012:role/audit/GovAuditRole"),
            ("aws-cn", "arn:aws-cn:iam::123456789012:role/AWSClarityLocalReadOnlyRole"),
            ("aws-cn", "arn:aws-cn:iam::123456789012:role/sec/ChinaAuditRole"),
            ("aws-iso", "arn:aws-iso:iam::123456789012:role/AuditRole"),
            ("aws-eusc", "arn:aws-eusc:iam::123456789012:role/AuditRole"),
        ]
        for partition, arn in unsupported_partition_arns:
            with self.subTest(arn=arn):
                with self.assertRaises(InvalidRoleARNError) as ctx:
                    utils.validate_role_arn(arn)
                msg = str(ctx.exception)
                self.assertIn(partition, msg)
                self.assertIn("commercial AWS partition", msg)

    def test_rejects_invalid_namespaces_types_and_formats(self):
        invalid_arns = [
            "arn:aws-fake:iam::123456789012:role/AuditRole",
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

    def test_python_javascript_and_cloudformation_partition_parity(self):
        formatters_js = (REPO_ROOT / "frontend" / "src" / "utils" / "formatters.js").read_text(encoding="utf-8")
        conn_js = (REPO_ROOT / "frontend" / "src" / "utils" / "connectionStorage.js").read_text(encoding="utf-8")
        cfn_text = (REPO_ROOT / "infra" / "aws-clarity-readonly-role.yaml").read_text(encoding="utf-8")

        js_role_m = re.search(r"ROLE_ARN_REGEX\s*=\s*/([^/]+(?:\\/[^/]+)*)/;", formatters_js)
        self.assertIsNotNone(js_role_m, "ROLE_ARN_REGEX missing in formatters.js")
        js_pattern = re.compile(js_role_m.group(1).replace("\\/", "/"), re.ASCII)

        cfn_m = re.search(r"TrustedPrincipalArn:.*?AllowedPattern:\s*\"([^\"]+)\"", cfn_text, re.DOTALL)
        self.assertIsNotNone(cfn_m, "TrustedPrincipalArn AllowedPattern missing in CloudFormation template")
        cfn_pattern = re.compile(cfn_m.group(1), re.ASCII)

        self.assertIn("validateRoleArn", conn_js)
        self.assertNotIn("aws-us-gov", formatters_js)
        self.assertNotIn("aws-cn", formatters_js)

        # Role ARN parity across Python, JavaScript, and CloudFormation
        role_matrix = [
            ("arn:aws:iam::123456789012:role/AWSClarityLocalReadOnlyRole", True),
            ("arn:aws:iam::123456789012:role/team/AuditRole", True),
            ("arn:aws-us-gov:iam::123456789012:role/GovAuditRole", False),
            ("arn:aws-cn:iam::123456789012:role/ChinaAuditRole", False),
            ("arn:aws-iso:iam::123456789012:role/IsoRole", False),
            ("arn:aws:sts::123456789012:role/Bad", False),
            ("arn:aws:iam::12345:role/ShortAcct", False),
        ]
        for arn, expected in role_matrix:
            with self.subTest(arn=arn):
                py_ok = bool(utils.ROLE_ARN_PATTERN.fullmatch(arn))
                js_ok = bool(js_pattern.fullmatch(arn))
                cfn_ok = bool(cfn_pattern.fullmatch(arn))
                self.assertEqual(py_ok, expected, f"Python mismatch for {arn}")
                self.assertEqual(js_ok, expected, f"JS mismatch for {arn}")
                self.assertEqual(cfn_ok, expected, f"CloudFormation mismatch for {arn}")

    def test_rejects_govcloud_and_china_regions_and_caller_arns_before_scan(self):
        for bad_region in ("us-gov-west-1", "us-gov-east-1", "cn-north-1", "cn-northwest-1"):
            with self.subTest(region=bad_region):
                with self.assertRaises(RuntimeError) as ctx:
                    utils.validate_commercial_aws_partition(region_name=bad_region)
                self.assertIn("commercial AWS partition", str(ctx.exception))

        for bad_caller in (
            "arn:aws-us-gov:sts::123456789012:assumed-role/ReadOnly/s",
            "arn:aws-cn:iam::123456789012:user/auditor",
        ):
            with self.subTest(caller=bad_caller):
                with self.assertRaises(RuntimeError) as ctx:
                    utils.validate_commercial_aws_partition(caller_arn=bad_caller)
                self.assertIn("commercial AWS partition", str(ctx.exception))


class TestCustomerCloudFormationTemplateHardening(unittest.TestCase):
    def setUp(self):
        self.cfn_path = REPO_ROOT / "infra" / "aws-clarity-readonly-role.yaml"
        self.cfn_text = self.cfn_path.read_text(encoding="utf-8")

    def test_trusted_principal_retains_root_compat_for_commercial_aws_and_rejects_other_partitions(self):
        pattern_m = re.search(
            r"TrustedPrincipalArn:.*?AllowedPattern:\s*\"([^\"]+)\"",
            self.cfn_text,
            re.DOTALL,
        )
        self.assertIsNotNone(pattern_m, "TrustedPrincipalArn AllowedPattern missing")
        pattern = re.compile(pattern_m.group(1), re.ASCII)

        # Commercial AWS principals supported (exact role, exact user, and account root for compat)
        self.assertIsNotNone(pattern.fullmatch("arn:aws:iam::123456789012:role/YourSSOPermissionSetRole"))
        self.assertIsNotNone(pattern.fullmatch("arn:aws:iam::123456789012:user/YourAuditorUser"))
        self.assertIsNotNone(pattern.fullmatch("arn:aws:iam::123456789012:root"))
        # Non-commercial partitions explicitly rejected
        self.assertIsNone(pattern.fullmatch("arn:aws-us-gov:iam::123456789012:role/GovAuditRole"))
        self.assertIsNone(pattern.fullmatch("arn:aws-cn:iam::123456789012:root"))
        self.assertIsNone(pattern.fullmatch("arn:aws:iam::123456789012:group/Bad"))

        flat = " ".join(self.cfn_text.split()).lower()
        self.assertIn("delegates trust to the entire aws account", flat)
        self.assertIn("not only the root user", flat)
        self.assertIn("exact iam role", flat)
        self.assertIn("commercial aws", flat)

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
                role_arn="arn:aws:iam::123456789012:role/AWSClarityLocalReadOnlyRole",
                external_id=None,
            )

        sts_client.assume_role.assert_called_once_with(
            RoleArn="arn:aws:iam::123456789012:role/AWSClarityLocalReadOnlyRole",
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
                role_arn="arn:aws:iam::123456789012:role/AWSClarityLocalReadOnlyRole",
                external_id="cust-ext-9876",
            )

        sts_client.assume_role.assert_called_once_with(
            RoleArn="arn:aws:iam::123456789012:role/AWSClarityLocalReadOnlyRole",
            RoleSessionName="AWSClarityLocalScan",
            DurationSeconds=3600,
            ExternalId="cust-ext-9876",
        )

    def test_empty_and_whitespace_external_id_rejected_without_default_fallback(self):
        role_arn = "arn:aws:iam::123456789012:role/AWSClarityLocalReadOnlyRole"
        for bad_ext in ("", "   ", "\t\n  "):
            with self.assertRaises(InvalidRoleARNError) as v_ctx:
                utils.validate_external_id(bad_ext)
            self.assertNotIn(utils.DEFAULT_EXTERNAL_ID, str(v_ctx.exception))

            base_session = MagicMock()
            sts_client = MagicMock()
            base_session.client.return_value = sts_client
            with patch("local_engine.boto3.Session", return_value=base_session):
                with self.assertRaises(InvalidRoleARNError):
                    local_engine.create_local_session(
                        profile="customer-prof",
                        role_arn=role_arn,
                        external_id=bad_ext,
                    )
            sts_client.assume_role.assert_not_called()

            for argv in (
                ["doctor", "--role-arn", role_arn, "--external-id", bad_ext],
                ["scan", "--role-arn", role_arn, "--external-id", bad_ext, "--yes"],
            ):
                stderr_buf = io.StringIO()
                with patch("aws_clarity_cli.create_local_session") as mock_create, redirect_stderr(stderr_buf):
                    rc = aws_clarity_cli.main(argv)
                self.assertEqual(rc, 2, f"Expected exit code 2 for {argv!r}")
                mock_create.assert_not_called()
                err_text = stderr_buf.getvalue()
                self.assertIn("External ID", err_text)
                self.assertNotIn(utils.DEFAULT_EXTERNAL_ID, err_text)

    def test_whitespace_external_id_without_role_arn_rejected_in_engine_and_cli(self):
        for bad_ext in ("", "   "):
            with patch("local_engine.boto3.Session") as mock_sess:
                with self.assertRaises(ValueError):
                    local_engine.create_local_session(
                        profile="customer-mfa-ro",
                        role_arn=None,
                        external_id=bad_ext,
                    )
            mock_sess.assert_not_called()

            stderr_buf = io.StringIO()
            with patch("aws_clarity_cli.create_local_session") as mock_create, redirect_stderr(stderr_buf):
                rc = aws_clarity_cli.main(["doctor", "--external-id", bad_ext])
            self.assertEqual(rc, 2)
            mock_create.assert_not_called()

    def test_invalid_external_id_characters_rejected_without_echoing_value(self):
        role_arn = "arn:aws:iam::123456789012:role/AWSClarityLocalReadOnlyRole"
        for bad_ext in ("bad spaces value", "x", "bad;shell$chars"):
            with self.assertRaises(InvalidRoleARNError) as ctx:
                utils.validate_external_id(bad_ext, allow_default=False)
            if len(bad_ext) > 1:
                self.assertNotIn(bad_ext, str(ctx.exception))

            stderr_buf = io.StringIO()
            with patch("aws_clarity_cli.create_local_session") as mock_create, redirect_stderr(stderr_buf):
                rc = aws_clarity_cli.main(["doctor", "--role-arn", role_arn, "--external-id", bad_ext])
            self.assertEqual(rc, 2)
            mock_create.assert_not_called()
            if len(bad_ext) > 1:
                self.assertNotIn(bad_ext, stderr_buf.getvalue())

    def test_missing_required_external_id_fails_safely_without_default_retry(self):
        role_arn = "arn:aws:iam::123456789012:role/AWSClarityLocalReadOnlyRole"
        base_session = MagicMock()
        sts_client = MagicMock()
        sts_client.assume_role.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "User is not authorized to perform: sts:AssumeRole"}},
            "AssumeRole",
        )
        base_session.client.return_value = sts_client

        with patch("local_engine.boto3.Session", return_value=base_session):
            with self.assertRaises(AssumeRoleError) as ctx:
                local_engine.create_local_session(
                    profile="customer-prof",
                    role_arn=role_arn,
                    external_id=None,
                )

        sts_client.assume_role.assert_called_once()
        self.assertNotIn("ExternalId", sts_client.assume_role.call_args.kwargs)
        msg = str(ctx.exception)
        self.assertIn("ExternalId", msg)
        self.assertIn("********9012", msg)
        self.assertNotIn("123456789012", msg)

    def test_github_issue_templates_exist_and_include_privacy_warnings(self):
        bug_tpl = (REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "bug_report.md").read_text(encoding="utf-8")
        feat_tpl = (REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "feature_request.md").read_text(encoding="utf-8")

        for required in (
            "security/advisories/new",
            "AWS Clarity version",
            "Python version",
            "12-digit AWS account IDs",
            "Raw private",
            "session tokens",
        ):
            self.assertIn(required, bug_tpl, f"Missing '{required}' in bug_report.md")

        for required in (
            "security/advisories/new",
            "Problem Being Experienced",
            "Proposed Improvement",
            "Affected Workflow",
            "How Success Would Be Measured",
        ):
            self.assertIn(required, feat_tpl, f"Missing '{required}' in feature_request.md")


class TestPrivacyMinimizationAndDisclosureParity(unittest.TestCase):
    def test_iam_010_detects_aged_keys_and_masks_full_access_key_ids(self):
        full_key_id = "AKIAIOSFODNN7EXAMPLE"
        canary_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        old_date = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=125)

        fake_iam = MagicMock()
        p_users = MagicMock()
        p_users.paginate.return_value = [
            {"Users": [{"UserName": "deploy-bot", "UserId": "AIDATEST1", "Arn": "arn:aws:iam::123456789012:user/deploy-bot"}]}
        ]
        p_mfa = MagicMock()
        p_mfa.paginate.return_value = [{"MFADevices": [{"SerialNumber": "arn:aws:iam::123456789012:mfa/deploy-bot"}]}]
        p_keys = MagicMock()
        p_keys.paginate.return_value = [
            {
                "AccessKeyMetadata": [
                    {
                        "AccessKeyId": full_key_id,
                        "Status": "Active",
                        "CreateDate": old_date,
                        "SecretAccessKey": canary_secret,  # synthetic canary to verify never copied
                    }
                ]
            }
        ]
        p_attached = MagicMock()
        p_attached.paginate.return_value = [{"AttachedPolicies": []}]
        p_inline = MagicMock()
        p_inline.paginate.return_value = [{"PolicyNames": []}]

        def get_paginator(name):
            return {
                "list_users": p_users,
                "list_mfa_devices": p_mfa,
                "list_access_keys": p_keys,
                "list_attached_user_policies": p_attached,
                "list_user_policies": p_inline,
            }[name]

        fake_iam.get_paginator.side_effect = get_paginator
        fake_session = MagicMock()
        fake_session.client.return_value = fake_iam

        users = iam_scanner.scan_users(fake_session)
        self.assertEqual(len(users), 1)
        evaluated = misconfig.evaluate(None, {"iam_users": users}, account_id="123456789012")
        serialized = json.dumps(evaluated, default=str)

        # 1. IAM-010 still fires with useful masked identifier + age
        iam_010_issues = [i for i in evaluated["iam_users"][0]["issues"] if i["rule_id"] == "IAM-010"]
        self.assertEqual(len(iam_010_issues), 1)
        self.assertIn("AKIA************MPLE", iam_010_issues[0]["evidence"]["KeysOver90Days"])
        self.assertIn("125d", iam_010_issues[0]["evidence"]["KeysOver90Days"])

        # 2 & 3. Full Access Key ID and secret access key never enter serialized report
        self.assertNotIn(full_key_id, serialized)
        self.assertNotIn(canary_secret, serialized)
        self.assertEqual(evaluated["iam_users"][0]["raw"]["access_keys"][0]["access_key_id"], "AKIA************MPLE")

    def test_ec2_retains_sanitized_name_tag_and_drops_non_name_tags(self):
        fake_ec2 = MagicMock()
        p_inst = MagicMock()
        p_inst.paginate.return_value = [
            {
                "Reservations": [
                    {
                        "Instances": [
                            {
                                "InstanceId": "i-0123456789abcdef0",
                                "InstanceType": "t3.micro",
                                "State": {"Name": "running"},
                                "MetadataOptions": {"HttpTokens": "required"},
                                "Tags": [
                                    {"Key": "Name", "Value": "web-app-01\x00"},
                                    {"Key": "CustomerSecret", "Value": "CANARY_NON_NAME_TAG_VALUE"},
                                    {"Key": "OwnerEmail", "Value": "private-owner@example.com"},
                                ],
                            }
                        ]
                    }
                ]
            }
        ]
        fake_ec2.get_paginator.return_value = p_inst
        fake_session = MagicMock()
        fake_session.client.return_value = fake_ec2

        instances = ec2_scanner.scan(fake_session, region="us-east-1")
        serialized = json.dumps(instances, default=str)
        self.assertEqual(instances[0]["name"], "web-app-01")
        self.assertNotIn("CANARY_NON_NAME_TAG_VALUE", serialized)
        self.assertNotIn("private-owner@example.com", serialized)

    def test_privacy_disclosures_across_ui_cli_and_docs_match_implementation(self):
        trust_modal = " ".join((REPO_ROOT / "frontend" / "src" / "components" / "TrustModal.jsx").read_text(encoding="utf-8").split())
        setup_screen = " ".join((REPO_ROOT / "frontend" / "src" / "pages" / "SetupScreen.jsx").read_text(encoding="utf-8").split())
        cli_src = " ".join((REPO_ROOT / "backend" / "aws_clarity_cli.py").read_text(encoding="utf-8").split())
        audit_doc = " ".join((REPO_ROOT / "docs" / "AUDIT.md").read_text(encoding="utf-8").split())

        self.assertNotIn("AWS access keys, secret keys", trust_modal)
        self.assertIn("AWS secret access keys, session tokens, or IAM passwords", trust_modal)
        self.assertIn("masked in reports", trust_modal)
        self.assertIn("masked IAM Access Key IDs", setup_screen)
        self.assertIn("sanitized resource Name tags", setup_screen)
        self.assertIn("non-Name resource tags", cli_src)
        self.assertIn("masked IAM Access Key IDs", cli_src)
        self.assertIn("AKIA************XXXX", audit_doc)

        # Ensure GovCloud/China support claims are removed from customer-facing docs
        for rel in ("docs/GETTING_STARTED.md", "docs/IAM_PERMISSIONS.md", "docs/SUPPORTED_SERVICES_AND_RULES.md", "README.md"):
            text = " ".join((REPO_ROOT / rel).read_text(encoding="utf-8").split()).lower()
            self.assertIn("commercial aws partition", text, f"Missing commercial-partition scope in {rel}")
            self.assertNotIn("validates standard `aws`, govcloud", text, f"Stale GovCloud claim in {rel}")
            self.assertNotIn("validates commercial (`aws`), govcloud", text, f"Stale GovCloud claim in {rel}")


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
        self.assertIn(f"releases/tag/v{local_engine.CLI_VERSION}", sec_priv)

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
