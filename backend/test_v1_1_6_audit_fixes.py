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
