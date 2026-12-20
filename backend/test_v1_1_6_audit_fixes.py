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

