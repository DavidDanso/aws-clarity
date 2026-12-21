"""Regression tests for AWS Clarity v1.1.6 independent audit fixes (F-15, F-07, F-08, F-12, F-09, F-05, F-16)."""

import datetime
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

from botocore.exceptions import ClientError, ReadTimeoutError

sys.path.insert(0, os.path.dirname(__file__))

import api_guard
import lambda_handler
import local_engine
from scanner import iam, misconfig


def _client_error(code: str, message: str, op: str = "TestOp") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": message}}, op)


class TestF15MultiPermissionServiceAttribution(unittest.TestCase):
    """F-15: Genuine AccessDenied on S3, IAM, DynamoDB, and CloudTrail must map to MISSING, not UNAVAILABLE."""

    def test_genuine_access_denied_on_all_four_multi_permission_services_reports_missing(self):
        cases = [
            ("S3", "s3:GetBucketPolicyStatus", "AccessDenied: User is not authorized to perform s3:GetBucketPolicyStatus"),
            ("IAM", "iam:ListAccessKeys", "AccessDenied: User is not authorized to perform iam:ListAccessKeys"),
            ("DynamoDB", "dynamodb:DescribeTable", "AccessDeniedException: User is not authorized to perform dynamodb:DescribeTable"),
            ("CloudTrail", "cloudtrail:GetTrailStatus", "AccessDeniedException: User is not authorized to perform cloudtrail:GetTrailStatus"),
        ]
        for svc, perm, reason in cases:
            with self.subTest(service=svc, action=perm):
                failures = [
                    {
                        "service": svc,
                        "label": f"{svc} Collector",
                        "region": "us-east-1" if svc not in ("S3", "IAM") else "global",
                        "reason": reason,
                        "required_permission": perm,
                    }
                ]
                perms = lambda_handler._derive_service_permission_checks(
                    failures, include_s3_checks=True
                )
                self.assertEqual(
                    perms[svc]["status"],
                    "MISSING",
                    f"Expected {svc} AccessDenied ({perm}) to be MISSING, got {perms[svc]}",
                )

    def test_combined_comma_separated_required_permission_also_reports_missing(self):
        for svc, key in (
            ("S3", "s3_buckets"),
            ("IAM", "iam_users"),
            ("DynamoDB", "dynamodb_tables"),
            ("CloudTrail", "cloudtrail_trails"),
        ):
            with self.subTest(service=svc):
                meta = lambda_handler.SCANNER_METADATA[key]
                failures = [
                    {
                        "service": svc,
                        "label": meta["label"],
                        "region": "global" if svc in ("S3", "IAM") else "us-east-1",
                        "reason": f"AccessDenied: not authorized on {svc}",
                        "required_permission": meta["permission"],
                    }
                ]
                perms = lambda_handler._derive_service_permission_checks(
                    failures, include_s3_checks=True
                )
                self.assertEqual(perms[svc]["status"], "MISSING")


def _make_clean_local_session(overrides=None):
    """Create a minimal mock boto3 session for run_local_scan tests with optional per-service overrides."""
    overrides = overrides or {}
    session = MagicMock()
    session.profile_name = None

    def _pag_empty(key):
        p = MagicMock()
        p.paginate.return_value = [{key: []}]
        return p

    def _client(service_name, region_name=None, config=None, **kwargs):
        if service_name in overrides:
            return overrides[service_name](region_name)
        c = MagicMock()
        if service_name == "sts":
            c.get_caller_identity.return_value = {
                "Account": "123456789012",
                "Arn": "arn:aws:iam::123456789012:role/AWSClarityReadOnly",
            }
        elif service_name == "ec2":
            c.describe_regions.return_value = {"Regions": [{"RegionName": "us-east-1"}]}
            c.get_paginator.side_effect = lambda op: _pag_empty(
                {
                    "describe_instances": "Reservations",
                    "describe_security_groups": "SecurityGroups",
                    "describe_vpcs": "Vpcs",
                    "describe_internet_gateways": "InternetGateways",
                    "describe_nat_gateways": "NatGateways",
                    "describe_volumes": "Volumes",
                    "describe_snapshots": "Snapshots",
                }[op]
            )
            c.describe_addresses.return_value = {"Addresses": []}
        elif service_name == "iam":
            c.get_paginator.side_effect = lambda op: _pag_empty(
                {
                    "list_roles": "Roles",
                    "list_users": "Users",
                    "list_role_policies": "PolicyNames",
                    "list_attached_role_policies": "AttachedPolicies",
                    "list_mfa_devices": "MFADevices",
                    "list_access_keys": "AccessKeyMetadata",
                    "list_attached_user_policies": "AttachedPolicies",
                    "list_user_policies": "PolicyNames",
                }[op]
            )
        elif service_name == "lambda":
            c.get_paginator.side_effect = lambda op: _pag_empty("Functions")
        elif service_name == "rds":
            c.get_paginator.side_effect = lambda op: _pag_empty("DBInstances")
        elif service_name == "dynamodb":
            c.get_paginator.side_effect = lambda op: _pag_empty("TableNames")
        elif service_name == "cloudwatch":
            c.get_paginator.side_effect = lambda op: _pag_empty("MetricAlarms")
        elif service_name == "logs":
            c.get_paginator.side_effect = lambda op: _pag_empty("logGroups")
        elif service_name == "cloudtrail":
            c.describe_trails.return_value = {"trailList": []}
        elif service_name == "s3":
            c.list_buckets.return_value = {"Buckets": []}
        return c

    session.client.side_effect = _client
    return session


class TestF07FailureAttributionAndRequiredPermission(unittest.TestCase):
    """F-07: Only explicit authorization denials produce MISSING + required_permission; throttling/5xx/timeouts must be UNAVAILABLE + null."""

    def test_throttling_on_rds_is_unavailable_with_null_required_permission(self):
        def _rds_throttle(_region):
            c = MagicMock()
            p = MagicMock()
            p.paginate.side_effect = _client_error("ThrottlingException", "Rate exceeded", "DescribeDBInstances")
            c.get_paginator.return_value = p
            return c

        sess = _make_clean_local_session({"rds": _rds_throttle})
        report = local_engine.run_local_scan(sess, regions=["us-east-1"], include_s3_checks=False)
        self.assertEqual(report["coverage"]["status"], "INCOMPLETE")
        self.assertFalse(report["summary"]["health_score_available"])
        self.assertEqual(report["permission_checks"]["RDS"]["status"], "UNAVAILABLE")
        rds_failures = [f for f in report["coverage"]["failures"] if f["service"] == "RDS"]
        self.assertTrue(rds_failures)
        for fl in rds_failures:
            self.assertIsNone(fl["required_permission"])

    def test_http_5xx_on_lambda_is_unavailable_with_null_required_permission(self):
        def _lam_5xx(_region):
            c = MagicMock()
            p = MagicMock()
            p.paginate.side_effect = _client_error("ServiceUnavailable", "HTTP 503 Service Unavailable", "ListFunctions")
            c.get_paginator.return_value = p
            return c

        sess = _make_clean_local_session({"lambda": _lam_5xx})
        report = local_engine.run_local_scan(sess, regions=["us-east-1"], include_s3_checks=False)
        self.assertEqual(report["coverage"]["status"], "INCOMPLETE")
        self.assertFalse(report["summary"]["health_score_available"])
        self.assertEqual(report["permission_checks"]["Lambda"]["status"], "UNAVAILABLE")
        lam_failures = [f for f in report["coverage"]["failures"] if f["service"] == "Lambda"]
        self.assertTrue(lam_failures)
        for fl in lam_failures:
            self.assertIsNone(fl["required_permission"])

    def test_scan_budget_timeout_is_unavailable_with_null_required_permission(self):
        import time

        def _slow_lambda(_region):
            c = MagicMock()
            p = MagicMock()

            def _slow_paginate():
                time.sleep(2.0)
                return [{"Functions": []}]

            p.paginate.side_effect = _slow_paginate
            c.get_paginator.return_value = p
            return c

        sess = _make_clean_local_session({"lambda": _slow_lambda})
        report = local_engine.run_local_scan(sess, regions=["us-east-1"], include_s3_checks=False, deadline_s=1.0)
        self.assertEqual(report["coverage"]["status"], "INCOMPLETE")
        self.assertFalse(report["summary"]["health_score_available"])
        self.assertEqual(report["permission_checks"]["Lambda"]["status"], "UNAVAILABLE")
        lam_failures = [f for f in report["coverage"]["failures"] if f["service"] == "Lambda"]
        self.assertTrue(lam_failures)
        for fl in lam_failures:
            self.assertIsNone(fl["required_permission"])
        timed_out_statuses = [
            s for s in report["coverage"]["scanner_statuses"]
            if s["key"] == "lambda_functions" and s["status"] == "TIMED_OUT"
        ]
        self.assertTrue(timed_out_statuses)
        self.assertIsNone(timed_out_statuses[0]["required_permission"])

    def test_real_access_denied_still_reports_missing_with_required_permission(self):
        def _rds_denied(_region):
            c = MagicMock()
            p = MagicMock()
            p.paginate.side_effect = _client_error(
                "AccessDeniedException",
                "User is not authorized to perform: rds:DescribeDBInstances",
                "DescribeDBInstances",
            )
            c.get_paginator.return_value = p
            return c

        sess = _make_clean_local_session({"rds": _rds_denied})
        report = local_engine.run_local_scan(sess, regions=["us-east-1"], include_s3_checks=False)
        self.assertEqual(report["coverage"]["status"], "INCOMPLETE")
        self.assertFalse(report["summary"]["health_score_available"])
        self.assertEqual(report["permission_checks"]["RDS"]["status"], "MISSING")
        rds_failures = [f for f in report["coverage"]["failures"] if f["service"] == "RDS"]
        self.assertTrue(rds_failures)
        self.assertEqual(rds_failures[0]["required_permission"], "rds:DescribeDBInstances")


class TestF08IamGetLoginProfileAndMfa(unittest.TestCase):
    """F-08: IAM-009 must call iam:GetLoginProfile to detect console passwords regardless of PasswordLastUsed."""

    def _run_single_user_scan(
        self,
        *,
        user_name: str = "alice",
        password_last_used=None,
        mfa_devices=None,
        access_keys=None,
        attached_policies=None,
        login_profile_behavior="present",
    ):
        """Run a full run_local_scan() with a single IAM user and controlled GetLoginProfile behavior."""
        mfa_devices = mfa_devices if mfa_devices is not None else []
        access_keys = access_keys if access_keys is not None else []
        attached_policies = attached_policies if attached_policies is not None else []

        def _iam_client(_region):
            c = MagicMock()
            user_obj = {
                "UserName": user_name,
                "UserId": f"AIDA-{user_name.upper()}",
                "Arn": f"arn:aws:iam::123456789012:user/{user_name}",
                "Path": "/",
                "CreateDate": datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
            }
            if password_last_used is not None:
                user_obj["PasswordLastUsed"] = password_last_used

            def _pag(op):
                p = MagicMock()
                if op == "list_roles":
                    p.paginate.return_value = [{"Roles": []}]
                elif op == "list_users":
                    p.paginate.return_value = [{"Users": [user_obj]}]
                elif op == "list_mfa_devices":
                    p.paginate.return_value = [{"MFADevices": mfa_devices}]
                elif op == "list_access_keys":
                    p.paginate.return_value = [{"AccessKeyMetadata": access_keys}]
                elif op == "list_attached_user_policies":
                    p.paginate.return_value = [{"AttachedPolicies": attached_policies}]
                elif op == "list_user_policies":
                    p.paginate.return_value = [{"PolicyNames": []}]
                return p

            c.get_paginator.side_effect = _pag

            if login_profile_behavior == "present":
                c.get_login_profile.return_value = {
                    "LoginProfile": {
                        "UserName": user_name,
                        "CreateDate": datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
                    }
                }
            elif login_profile_behavior == "no_such_entity":
                c.get_login_profile.side_effect = _client_error(
                    "NoSuchEntity",
                    f"Login Profile for User {user_name} cannot be found.",
                    "GetLoginProfile",
                )
            elif login_profile_behavior == "access_denied":
                c.get_login_profile.side_effect = _client_error(
                    "AccessDenied",
                    "User is not authorized to perform: iam:GetLoginProfile",
                    "GetLoginProfile",
                )
            elif login_profile_behavior == "throttling":
                c.get_login_profile.side_effect = _client_error(
                    "ThrottlingException",
                    "Rate exceeded",
                    "GetLoginProfile",
                )
            elif login_profile_behavior == "timeout":
                c.get_login_profile.side_effect = ReadTimeoutError(
                    endpoint_url="https://iam.amazonaws.com/"
                )
            return c

        sess = _make_clean_local_session({"iam": _iam_client})
        return local_engine.run_local_scan(sess, regions=["us-east-1"], include_s3_checks=False)

    def test_a_console_password_zero_mfa_never_signed_in_is_critical(self):
        report = self._run_single_user_scan(
            user_name="never-signed-in",
            password_last_used=None,
            mfa_devices=[],
            login_profile_behavior="present",
        )
        user = report["resources"]["iam_users"][0]
        self.assertEqual(user["status"], "CRITICAL")
        self.assertIn("IAM-009", {i["rule_id"] for i in user["issues"]})
        self.assertEqual(report["coverage"]["status"], "COMPLETE")
        self.assertTrue(report["summary"]["health_score_available"])

    def test_b_console_password_zero_mfa_signed_in_recently_is_critical(self):
        report = self._run_single_user_scan(
            user_name="recent-signin",
            password_last_used=datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=2),
            mfa_devices=[],
            login_profile_behavior="present",
        )
        user = report["resources"]["iam_users"][0]
        self.assertEqual(user["status"], "CRITICAL")
        self.assertIn("IAM-009", {i["rule_id"] for i in user["issues"]})
        self.assertEqual(report["coverage"]["status"], "COMPLETE")

    def test_c_console_password_with_mfa_enabled_passes(self):
        report = self._run_single_user_scan(
            user_name="mfa-enabled",
            password_last_used=None,
            mfa_devices=[{"SerialNumber": "arn:aws:iam::123456789012:mfa/mfa-enabled"}],
            login_profile_behavior="present",
        )
        user = report["resources"]["iam_users"][0]
        self.assertEqual(user["status"], "HEALTHY")
        self.assertNotIn("IAM-009", {i["rule_id"] for i in user["issues"]})
        check_map = {c["rule_id"]: c["status"] for c in user["assessment"]["checks"]}
        self.assertEqual(check_map["IAM-009"], "PASSED")

    def test_d_no_console_password_access_key_only_passes_without_error(self):
        report = self._run_single_user_scan(
            user_name="ci-bot",
            password_last_used=None,
            mfa_devices=[],
            access_keys=[
                {
                    "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",
                    "Status": "Active",
                    "CreateDate": datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=10),
                }
            ],
            login_profile_behavior="no_such_entity",
        )
        user = report["resources"]["iam_users"][0]
        self.assertEqual(user["status"], "HEALTHY")
        self.assertEqual(user["issues"], [])
        self.assertEqual(user["raw"]["has_login_profile"], False)
        check_map = {c["rule_id"]: c["status"] for c in user["assessment"]["checks"]}
        self.assertEqual(check_map["IAM-009"], "PASSED")
        self.assertEqual(report["coverage"]["status"], "COMPLETE")
        self.assertTrue(report["summary"]["health_score_available"])

    def test_e_access_denied_on_get_login_profile_is_incomplete_and_missing_permission(self):
        report = self._run_single_user_scan(
            user_name="denied-profile",
            password_last_used=None,
            mfa_devices=[],
            login_profile_behavior="access_denied",
        )
        user = report["resources"]["iam_users"][0]
        self.assertEqual(user["status"], "INCOMPLETE")
        self.assertNotEqual(user["status"], "HEALTHY")
        check_map = {c["rule_id"]: c["status"] for c in user["assessment"]["checks"]}
        self.assertEqual(check_map["IAM-009"], "CHECK_FAILED")
        self.assertEqual(report["coverage"]["status"], "INCOMPLETE")
        self.assertFalse(report["summary"]["health_score_available"])
        self.assertEqual(report["permission_checks"]["IAM"]["status"], "MISSING")
        iam_failures = [f for f in report["coverage"]["failures"] if f["service"] == "IAM"]
        self.assertTrue(any("iam:GetLoginProfile" in str(f.get("required_permission") or "") for f in iam_failures))

    def test_f_throttling_on_get_login_profile_is_incomplete_and_not_missing_permission(self):
        report = self._run_single_user_scan(
            user_name="throttled-profile",
            password_last_used=None,
            mfa_devices=[],
            login_profile_behavior="throttling",
        )
        user = report["resources"]["iam_users"][0]
        self.assertEqual(user["status"], "INCOMPLETE")
        self.assertNotEqual(user["status"], "HEALTHY")
        check_map = {c["rule_id"]: c["status"] for c in user["assessment"]["checks"]}
        self.assertEqual(check_map["IAM-009"], "CHECK_FAILED")
        self.assertEqual(report["coverage"]["status"], "INCOMPLETE")
        self.assertFalse(report["summary"]["health_score_available"])
        self.assertEqual(report["permission_checks"]["IAM"]["status"], "UNAVAILABLE")
        iam_failures = [f for f in report["coverage"]["failures"] if f["service"] == "IAM"]
        self.assertTrue(iam_failures)
        for fl in iam_failures:
            self.assertIsNone(fl["required_permission"])

    def test_g_timeout_on_get_login_profile_is_incomplete_and_not_missing_permission(self):
        report = self._run_single_user_scan(
            user_name="timeout-profile",
            password_last_used=None,
            mfa_devices=[],
            login_profile_behavior="timeout",
        )
        user = report["resources"]["iam_users"][0]
        self.assertEqual(user["status"], "INCOMPLETE")
        self.assertNotEqual(user["status"], "HEALTHY")
        check_map = {c["rule_id"]: c["status"] for c in user["assessment"]["checks"]}
        self.assertEqual(check_map["IAM-009"], "CHECK_FAILED")
        self.assertEqual(report["coverage"]["status"], "INCOMPLETE")
        self.assertFalse(report["summary"]["health_score_available"])
        self.assertEqual(report["permission_checks"]["IAM"]["status"], "UNAVAILABLE")
        iam_failures = [f for f in report["coverage"]["failures"] if f["service"] == "IAM"]
        self.assertTrue(iam_failures)
        for fl in iam_failures:
            self.assertIsNone(fl["required_permission"])

    def test_allowlist_has_29_default_and_35_total_actions_including_get_login_profile(self):
        default_actions = api_guard.get_allowed_iam_actions(include_s3=False)
        all_actions = api_guard.get_allowed_iam_actions(include_s3=True)
        self.assertEqual(len(default_actions), 29)
        self.assertEqual(len(all_actions), 35)
        self.assertIn("iam:GetLoginProfile", default_actions)
        self.assertIn("iam:GetLoginProfile", all_actions)

    def test_doctor_probes_get_login_profile_treats_no_such_entity_as_passed_and_access_denied_as_missing(self):
        for behavior, expected_status in (
            ("no_such_entity", "PASSED"),
            ("access_denied", "MISSING"),
        ):
            with self.subTest(behavior=behavior):
                def _iam_client(_region):
                    c = MagicMock()
                    c.list_roles.return_value = {"Roles": []}
                    c.list_users.return_value = {"Users": [{"UserName": "alice"}]}
                    c.list_mfa_devices.return_value = {"MFADevices": []}
                    c.list_access_keys.return_value = {"AccessKeyMetadata": []}
                    c.list_attached_user_policies.return_value = {"AttachedPolicies": []}
                    c.list_user_policies.return_value = {"PolicyNames": []}
                    if behavior == "no_such_entity":
                        c.get_login_profile.side_effect = _client_error(
                            "NoSuchEntity", "Login profile not found", "GetLoginProfile"
                        )
                    else:
                        c.get_login_profile.side_effect = _client_error(
                            "AccessDenied", "Not authorized for iam:GetLoginProfile", "GetLoginProfile"
                        )
                    return c

                sess = _make_clean_local_session({"iam": _iam_client})
                doc = local_engine.run_doctor(sess, include_s3_checks=False)
                act = next(a for a in doc["action_checks"] if a["action"] == "iam:GetLoginProfile")
                self.assertEqual(act["status"], expected_status)
                if behavior == "access_denied":
                    self.assertIn("iam:GetLoginProfile", doc["missing_actions"])
                    self.assertEqual(doc["permission_checks"]["IAM"]["status"], "MISSING")


class TestF05CliPolicyDefaultsAndDocs(unittest.TestCase):
    """F-05: Align `aws-clarity policy` default with scan/doctor, update IAM-009/010 verify copy, and fix doc mismatches."""

    def test_policy_default_matches_scan_and_doctor_29_actions_and_opt_in_s3_is_35(self):
        import io
        import json
        from contextlib import redirect_stdout
        import aws_clarity_cli

        out_default, out_zero, out_s3 = io.StringIO(), io.StringIO(), io.StringIO()
        with redirect_stdout(out_default):
            self.assertEqual(aws_clarity_cli.main(["policy"]), 0)
        with redirect_stdout(out_zero):
            self.assertEqual(aws_clarity_cli.main(["policy", "--zero-cost-only"]), 0)
        with redirect_stdout(out_s3):
            self.assertEqual(aws_clarity_cli.main(["policy", "--include-s3-checks"]), 0)

        acts_default = json.loads(out_default.getvalue())["Statement"][0]["Action"]
        acts_zero = json.loads(out_zero.getvalue())["Statement"][0]["Action"]
        acts_s3 = json.loads(out_s3.getvalue())["Statement"][0]["Action"]
        self.assertEqual(len(acts_default), 29)
        self.assertEqual(acts_default, acts_zero)
        self.assertEqual(len(acts_s3), 35)
        self.assertTrue(any(a.startswith("s3:") for a in acts_s3))
        self.assertFalse(any(a.startswith("s3:") for a in acts_default))

    def test_iam_009_and_iam_010_verify_text_uses_local_cli_wording(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        user = {
            "id": "AIDA-TEST",
            "name": "alice",
            "type": "iam_user",
            "service": "IAM",
            "region": "global",
            "raw": {
                "user_name": "alice",
                "has_login_profile": True,
                "mfa_devices_count": 0,
                "attached_managed_policies": [],
                "inline_policies": {},
                "access_keys": [
                    {
                        "access_key_id": "AKIA************TEST",
                        "status": "Active",
                        "create_date": now - datetime.timedelta(days=120),
                    }
                ],
            },
        }
        evaluated = misconfig.evaluate(None, {"iam_users": [user]})["iam_users"][0]
        by_rule = {i["rule_id"]: i for i in evaluated["issues"]}
        for rid in ("IAM-009", "IAM-010"):
            self.assertNotIn("re-scan in aws clarity", by_rule[rid]["verify"].lower())
            self.assertIn("aws-clarity scan", by_rule[rid]["verify"])

    def test_docs_and_release_workflow_checksum_and_copy_fixes(self):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        def _read(*parts):
            with open(os.path.join(repo_root, *parts), encoding="utf-8") as fh:
                return fh.read()
        self.assertIn("shasum -a 256 -c SHA256SUMS.txt --ignore-missing", _read("SECURITY.md"))
        self.assertIn("shasum -a 256 -c SHA256SUMS.txt --ignore-missing", _read(".github", "workflows", "ci-release.yml"))
        readme = _read("README.md")
        self.assertIn("./docs/AUDIT.md", readme)
        self.assertIn("Explore the demo, no AWS needed", readme)
        self.assertNotIn("v1.0.0 Hardening", _read("docs", "THREAT_MODEL.md"))
        imp = _read("frontend", "src", "utils", "reportImporter.js")
        self.assertNotIn("Explore Live Demo", imp)
        self.assertIn("Explore the demo, no AWS needed", imp)


class TestF12UnicodeBidiSanitization(unittest.TestCase):
    """F-12: Strip Unicode bidirectional override/isolate characters from untrusted metadata."""

    def test_sanitize_metadata_text_strips_all_bidi_control_chars(self):
        import utils

        bidi_chars = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f"
        raw = f"prod-sg-{bidi_chars}-us-east-1"
        cleaned = utils.sanitize_metadata_text(raw)
        self.assertEqual(cleaned, "prod-sg--us-east-1")
        for ch in bidi_chars:
            self.assertNotIn(ch, cleaned)


class TestF09SecurityGroupAndIamTrustRuleInteractions(unittest.TestCase):
    """F-09: SG-001 must not mark SG-002..004 as PASSED; IAM-005 must not short-circuit IAM-008."""

    def test_sg_001_all_traffic_does_not_mark_sg_002_to_004_as_passed(self):
        sg = {
            "id": "sg-wideopen",
            "name": "wide-open",
            "type": "security_group",
            "service": "EC2",
            "region": "us-east-1",
            "raw": {
                "group_id": "sg-wideopen",
                "ip_permissions": [
                    {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
                ],
            },
        }
        evaluated = misconfig.evaluate(None, {"security_groups": [sg]})["security_groups"][0]
        check_map = {c["rule_id"]: c["status"] for c in evaluated["assessment"]["checks"]}
        self.assertEqual(check_map["SG-001"], "VIOLATED")
        for rid in ("SG-002", "SG-003", "SG-004"):
            self.assertNotEqual(
                check_map[rid],
                "PASSED",
                f"{rid} must NOT appear as PASSED when SG-001 (IpProtocol '-1') is violated",
            )
        self.assertEqual(evaluated["assessment"]["status"], "COMPLETE")

    def test_iam_005_does_not_short_circuit_iam_008_on_subsequent_statement(self):
        role = {
            "id": "AROA-DUALTRUST",
            "name": "dual-trust-role",
            "type": "iam_role",
            "service": "IAM",
            "region": "global",
            "raw": {
                "role_name": "dual-trust-role",
                "arn": "arn:aws:iam::123456789012:role/dual-trust-role",
                "path": "/",
                "is_service_linked": False,
                "inline_policies": {},
                "attached_managed_policies": [],
                "trust_policy": {
                    "Statement": [
                        {"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"},
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                            "Action": "sts:AssumeRole",
                        },
                    ]
                },
            },
        }
        evaluated = misconfig.evaluate(
            None, {"iam_roles": [role]}, account_id="123456789012"
        )["iam_roles"][0]
        issue_ids = {i["rule_id"] for i in evaluated["issues"]}
        self.assertIn("IAM-005", issue_ids)
        self.assertIn("IAM-008", issue_ids)


class TestF17CloudWatchCostFootnote(unittest.TestCase):
    """F-17: COST_TRANSPARENCY.md must disclose CloudWatch's 1M/month Always-Free API request pool nuance."""

    def test_cost_transparency_includes_cloudwatch_free_pool_footnote(self):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        with open(os.path.join(repo_root, "docs", "COST_TRANSPARENCY.md"), encoding="utf-8") as fh:
            doc = fh.read()
        self.assertIn("1,000,000", doc)
        self.assertIn("DescribeAlarms", doc)
        self.assertIn("https://aws.amazon.com/cloudwatch/pricing/", doc)


class TestF14ReadmeShallowClone(unittest.TestCase):
    """F-14: README Option B should recommend `git clone --depth 1` to avoid historical binary bloat."""

    def test_readme_option_b_recommends_shallow_clone(self):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        with open(os.path.join(repo_root, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        self.assertIn("git clone --depth 1 https://github.com/DavidDanso/aws-clarity.git", readme)


class TestF16DeterministicOutputSorting(unittest.TestCase):
    """F-16: resources[*] sorted by (region, id) and scanner_statuses sorted by (service, key, region)."""

    def test_resources_and_scanner_statuses_are_deterministically_sorted_across_concurrent_regions(self):
        import time

        def _make_session(delay_map):
            def _ec2(region):
                c = MagicMock()
                c.describe_regions.return_value = {
                    "Regions": [{"RegionName": "us-west-2"}, {"RegionName": "eu-west-1"}]
                }

                def _pag(op):
                    p = MagicMock()
                    if op == "describe_vpcs":
                        def _vpcs():
                            time.sleep(delay_map.get(region, 0.0))
                            return [
                                {
                                    "Vpcs": [
                                        {"VpcId": f"vpc-z-{region}", "CidrBlock": "10.0.0.0/16", "IsDefault": False, "State": "available"},
                                        {"VpcId": f"vpc-a-{region}", "CidrBlock": "10.1.0.0/16", "IsDefault": False, "State": "available"},
                                    ]
                                }
                            ]
                        p.paginate.side_effect = _vpcs
                    else:
                        key = {
                            "describe_instances": "Reservations",
                            "describe_security_groups": "SecurityGroups",
                            "describe_internet_gateways": "InternetGateways",
                            "describe_nat_gateways": "NatGateways",
                            "describe_volumes": "Volumes",
                            "describe_snapshots": "Snapshots",
                        }[op]
                        p.paginate.return_value = [{key: []}]
                    return p

                c.get_paginator.side_effect = _pag
                c.describe_addresses.return_value = {"Addresses": []}
                return c

            return _make_clean_local_session({"ec2": _ec2})

        r1 = local_engine.run_local_scan(
            _make_session({"eu-west-1": 0.05, "us-west-2": 0.0}),
            regions=["us-west-2", "eu-west-1"],
            include_s3_checks=False,
        )
        r2 = local_engine.run_local_scan(
            _make_session({"eu-west-1": 0.0, "us-west-2": 0.05}),
            regions=["us-west-2", "eu-west-1"],
            include_s3_checks=False,
        )

        vpc_keys_1 = [(v["region"], v["id"]) for v in r1["resources"]["vpcs"]]
        vpc_keys_2 = [(v["region"], v["id"]) for v in r2["resources"]["vpcs"]]
        expected_vpcs = [
            ("eu-west-1", "vpc-a-eu-west-1"),
            ("eu-west-1", "vpc-z-eu-west-1"),
            ("us-west-2", "vpc-a-us-west-2"),
            ("us-west-2", "vpc-z-us-west-2"),
        ]
        self.assertEqual(vpc_keys_1, expected_vpcs)
        self.assertEqual(vpc_keys_1, vpc_keys_2)

        ss_keys_1 = [(s["service"], s["key"], s["region"]) for s in r1["coverage"]["scanner_statuses"]]
        ss_keys_2 = [(s["service"], s["key"], s["region"]) for s in r2["coverage"]["scanner_statuses"]]
        self.assertEqual(ss_keys_1, sorted(ss_keys_1))
        self.assertEqual(ss_keys_1, ss_keys_2)









