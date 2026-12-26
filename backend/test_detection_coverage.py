import datetime
import json
import os
import sys
import unittest
from contextlib import ExitStack
from unittest.mock import MagicMock, patch
from botocore.exceptions import ClientError

sys.path.insert(0, os.path.dirname(__file__))

import lambda_handler
from exceptions import InvalidRoleARNError, ScannerError
from scanner import cloudtrail, cloudwatch, ec2, iam, s3
from scanner.misconfig import (
    CHECKS_BY_RESOURCE,
    RULE_METADATA,
    SERVICE_COVERAGE_MATRIX,
    evaluate,
    get_rules_catalog,
)
from utils import (
    generate_scan_token,
    sanitize_metadata_text,
    validate_external_id,
    validate_role_arn,
    verify_scan_token,
)


class TestScopeAndMatrixIntegrity(unittest.TestCase):
    def test_exactly_ten_supported_services(self):
        expected = [
            "EC2", "VPC", "S3", "IAM", "Lambda",
            "RDS", "DynamoDB", "EBS", "CloudWatch", "CloudTrail",
        ]
        self.assertEqual([s["service"] for s in SERVICE_COVERAGE_MATRIX], expected)
        self.assertEqual(set(lambda_handler.CORE_PERMISSIONS.keys()), set(expected))

    def test_matrix_scanners_rules_are_completely_aligned(self):
        matrix_keys = {
            rt["key"]
            for svc in SERVICE_COVERAGE_MATRIX
            for rt in svc["resource_types"]
        }
        matrix_rules = {rid for svc in SERVICE_COVERAGE_MATRIX for rid in svc["checks"]}
        all_check_ids = {rid for ids in CHECKS_BY_RESOURCE.values() for rid in ids}
        catalog_ids = {c["id"] for c in get_rules_catalog()}

        self.assertEqual(matrix_keys, set(lambda_handler.SCANNER_METADATA.keys()))
        self.assertEqual(matrix_keys, set(CHECKS_BY_RESOURCE.keys()))
        self.assertEqual(matrix_rules, all_check_ids)
        self.assertEqual(catalog_ids, all_check_ids)
        self.assertEqual(set(RULE_METADATA.keys()), all_check_ids)


class TestSecurityAndTenantIsolation(unittest.TestCase):
    def test_role_arn_and_external_id_validation(self):
        self.assertEqual(
            validate_role_arn("arn:aws:iam::123456789012:role/service-role/ClarityRole"),
            "arn:aws:iam::123456789012:role/service-role/ClarityRole",
        )
        with self.assertRaises(InvalidRoleARNError):
            validate_role_arn("arn:aws:iam::123456789012:user/NotARole")

        self.assertEqual(validate_external_id("clarity-tenant-9a8b"), "clarity-tenant-9a8b")
        with self.assertRaises(InvalidRoleARNError):
            validate_external_id("bad spaces")

    def test_scan_token_tenant_isolation(self):
        token, token_hash = generate_scan_token()
        self.assertTrue(verify_scan_token(token, token_hash))
        self.assertFalse(verify_scan_token("wrong-token", token_hash))
        self.assertFalse(verify_scan_token(None, token_hash))

        valid_scan_id = "11111111-2222-4333-8444-555555555555"
        fake_table = MagicMock()
        fake_table.get_item.return_value = {
            "Item": {
                "scan_id": valid_scan_id,
                "token_hash": token_hash,
                "status": "COMPLETE",
                "result_gz": lambda_handler._encode_result({"account_id": "123456789012", "resources": {}}),
            }
        }
        with patch("lambda_handler._get_table", return_value=fake_table):
            # Non-UUID / internal guard key must be rejected with 400 BEFORE querying DynamoDB
            resp_guard = lambda_handler.handle_status({
                "pathParameters": {"scan_id": "guard#active_scans"},
                "headers": {},
            })
            self.assertEqual(resp_guard["statusCode"], 400)
            fake_table.get_item.assert_not_called()

            # Missing token -> 403
            resp_missing = lambda_handler.handle_status({
                "pathParameters": {"scan_id": valid_scan_id},
                "headers": {},
            })
            self.assertEqual(resp_missing["statusCode"], 403)

            # Wrong token -> 403
            resp_wrong = lambda_handler.handle_status({
                "pathParameters": {"scan_id": valid_scan_id},
                "headers": {"X-Scan-Token": "forged-token"},
            })
            self.assertEqual(resp_wrong["statusCode"], 403)

            # Valid token (case-insensitive header) -> 200
            resp_ok = lambda_handler.handle_status({
                "pathParameters": {"scan_id": valid_scan_id},
                "headers": {"x-scan-token": token},
            })
            self.assertEqual(resp_ok["statusCode"], 200)
            body = json.loads(resp_ok["body"])
            self.assertEqual(body["account_id"], "123456789012")

            # Item without token_hash must fail closed with 403
            fake_table.get_item.return_value = {
                "Item": {"scan_id": valid_scan_id, "status": "RUNNING"}
            }
            resp_no_hash = lambda_handler.handle_status({
                "pathParameters": {"scan_id": valid_scan_id},
                "headers": {"x-scan-token": token},
            })
            self.assertEqual(resp_no_hash["statusCode"], 403)

    def test_trigger_never_persists_role_arn_or_external_id_to_dynamodb(self):
        fake_table = MagicMock()
        fake_lambda = MagicMock()
        ctx = MagicMock(invoked_function_arn="arn:aws:lambda:us-east-1:111122223333:function:clarity")
        with patch("lambda_handler._get_table", return_value=fake_table), \
             patch("lambda_handler._get_lambda_client", return_value=fake_lambda):
            resp = lambda_handler.handle_trigger({
                "body": json.dumps({
                    "role_arn": "arn:aws:iam::123456789012:role/AWSClarityReadOnly",
                    "external_id": "unique-secret-ext-id",
                })
            }, ctx)
        self.assertEqual(resp["statusCode"], 202)
        payload = json.loads(resp["body"])
        self.assertIn("scan_id", payload)
        self.assertIn("scan_token", payload)

        stored_item = fake_table.put_item.call_args.kwargs["Item"]
        self.assertNotIn("role_arn", stored_item)
        self.assertNotIn("external_id", stored_item)
        self.assertIn("token_hash", stored_item)
        self.assertNotEqual(stored_item["token_hash"], payload["scan_token"])

    def test_metadata_sanitization(self):
        self.assertEqual(sanitize_metadata_text("prod-db\x00\x07\x1b"), "prod-db")


class TestCollectorsAndPagination(unittest.TestCase):
    def test_ec2_multi_page_pagination(self):
        session = MagicMock()
        client = session.client.return_value
        client.get_paginator.return_value.paginate.return_value = [
            {"Reservations": [{"Instances": [{"InstanceId": "i-1", "State": {"Name": "running"}, "MetadataOptions": {"HttpTokens": "required"}}]}]},
            {"Reservations": [{"Instances": [{"InstanceId": "i-2", "State": {"Name": "stopped"}, "MetadataOptions": {"HttpTokens": "optional"}}]}]},
        ]
        items = ec2.scan(session, "us-east-1")
        self.assertEqual([i["id"] for i in items], ["i-1", "i-2"])
        self.assertEqual(items[0]["service"], "EC2")

    def test_cloudwatch_alarms_and_log_groups_pagination(self):
        session = MagicMock()
        cw = MagicMock()
        logs = MagicMock()
        session.client.side_effect = lambda svc, **kw: cw if svc == "cloudwatch" else logs

        cw.get_paginator.return_value.paginate.return_value = [
            {"MetricAlarms": [{"AlarmName": "cpu-1", "AlarmArn": "arn:a1", "StateValue": "OK", "ActionsEnabled": True}]},
            {"MetricAlarms": [{"AlarmName": "cpu-2", "AlarmArn": "arn:a2", "StateValue": "INSUFFICIENT_DATA", "ActionsEnabled": False}]},
        ]
        logs.get_paginator.return_value.paginate.return_value = [
            {"logGroups": [{"logGroupName": "/aws/lambda/fn1", "arn": "arn:lg1", "retentionInDays": 14, "storedBytes": 1024}]},
            {"logGroups": [{"logGroupName": "/aws/lambda/fn2", "arn": "arn:lg2", "storedBytes": 2048000}]},
        ]

        alarms = cloudwatch.scan_alarms(session, "us-east-1")
        lgs = cloudwatch.scan_log_groups(session, "us-east-1")
        self.assertEqual(len(alarms), 2)
        self.assertEqual(len(lgs), 2)
        self.assertEqual(lgs[1]["raw"]["retention_in_days"], None)

    def test_cloudtrail_home_region_deduplication_and_status(self):
        session = MagicMock()
        ct = session.client.return_value
        ct.describe_trails.return_value = {
            "trailList": [
                {
                    "Name": "org-trail",
                    "TrailARN": "arn:aws:cloudtrail:us-east-1:123456789012:trail/org-trail",
                    "HomeRegion": "us-east-1",
                    "IsMultiRegionTrail": True,
                    "LogFileValidationEnabled": True,
                },
                {
                    "Name": "shadow-trail",
                    "TrailARN": "arn:aws:cloudtrail:eu-west-1:123456789012:trail/shadow-trail",
                    "HomeRegion": "eu-west-1",
                    "IsMultiRegionTrail": True,
                    "LogFileValidationEnabled": True,
                },
            ]
        }
        ct.get_trail_status.return_value = {"IsLogging": True}

        trails = cloudtrail.scan(session, "us-east-1")
        self.assertEqual(len(trails), 2)
        by_name = {t["name"]: t for t in trails}
        self.assertFalse(by_name["org-trail"]["raw"]["discovered_via_shadow"])
        self.assertIs(by_name["org-trail"]["raw"]["is_logging"], True)
        self.assertTrue(by_name["shadow-trail"]["raw"]["discovered_via_shadow"])
        self.assertIsNone(by_name["shadow-trail"]["raw"]["is_logging"])
        ct.describe_trails.assert_called_once_with(includeShadowTrails=True)
        # GetTrailStatus must ONLY be called for the HomeRegion trail, never the shadow replica
        ct.get_trail_status.assert_called_once_with(
            Name="arn:aws:cloudtrail:us-east-1:123456789012:trail/org-trail"
        )

    def test_iam_users_and_roles_pagination(self):
        session = MagicMock()
        client = session.client.return_value

        def mock_paginator(op):
            p = MagicMock()
            if op == "list_users":
                p.paginate.return_value = [
                    {"Users": [{"UserName": "alice", "UserId": "AIDA1", "Arn": "arn:aws:iam::111122223333:user/alice", "PasswordLastUsed": datetime.datetime.now(datetime.timezone.utc)}]}
                ]
            elif op == "list_mfa_devices":
                p.paginate.return_value = [{"MFADevices": []}]
            elif op == "list_access_keys":
                old_date = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=120)
                p.paginate.return_value = [{"AccessKeyMetadata": [{"AccessKeyId": "AKIAOLD", "Status": "Active", "CreateDate": old_date}]}]
            elif op == "list_attached_user_policies":
                p.paginate.return_value = [{"AttachedPolicies": [{"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]}]
            elif op == "list_user_policies":
                p.paginate.return_value = [{"PolicyNames": []}]
            return p

        client.get_paginator.side_effect = mock_paginator
        users = iam.scan_users(session)
        self.assertEqual(len(users), 1)
        evaluated = evaluate(None, {"iam_users": users})["iam_users"][0]
        self.assertEqual(evaluated["status"], "CRITICAL")
        self.assertEqual({i["rule_id"] for i in evaluated["issues"]}, {"IAM-009", "IAM-010", "IAM-011"})
        for issue in evaluated["issues"]:
            self.assertTrue(issue.get("verify"), "Every finding must include verification guidance")

    def test_s3_global_pagination(self):
        session = MagicMock()
        client = session.client.return_value
        client.list_buckets.side_effect = [
            {"Buckets": [{"Name": "b1"}], "ContinuationToken": "tok-2"},
            {"Buckets": [{"Name": "b2"}]},
        ]
        client.get_bucket_location.side_effect = (
            lambda Bucket: {"LocationConstraint": None if Bucket == "b1" else "eu-west-1"}
        )
        client.get_bucket_versioning.return_value = {"Status": "Enabled"}

        buckets = s3.scan(session, selected_regions=None)
        self.assertEqual({(b["id"], b["region"]) for b in buckets}, {("b1", "us-east-1"), ("b2", "eu-west-1")})
        client.list_objects_v2.assert_not_called()


class TestContextAwareAccuracy(unittest.TestCase):
    def test_empty_default_vpc_is_healthy_and_exposed_default_vpc_is_warning(self):
        # Empty default VPC -> HEALTHY (no false positive!)
        empty_res = evaluate(None, {
            "vpcs": [{"id": "vpc-default", "name": "default", "type": "vpc", "service": "VPC", "region": "us-east-1", "raw": {"is_default": True, "cidr_block": "172.31.0.0/16"}}],
            "ec2_instances": [],
            "rds_instances": [],
        })
        self.assertEqual(empty_res["vpcs"][0]["status"], "HEALTHY")
        self.assertEqual(empty_res["vpcs"][0]["issues"], [])

        # Default VPC hosting a public EC2 instance -> WARNING (VPC-001)
        exposed_res = evaluate(None, {
            "vpcs": [{"id": "vpc-default", "name": "default", "type": "vpc", "service": "VPC", "region": "us-east-1", "raw": {"is_default": True, "cidr_block": "172.31.0.0/16"}}],
            "ec2_instances": [{"id": "i-pub", "name": "web", "type": "ec2_instance", "service": "EC2", "region": "us-east-1", "raw": {"state": "running", "http_tokens": "required", "vpc_id": "vpc-default", "public_ip": "1.2.3.4"}}],
            "rds_instances": [],
        })
        self.assertEqual(exposed_res["vpcs"][0]["status"], "WARNING")
        self.assertEqual(exposed_res["vpcs"][0]["issues"][0]["rule_id"], "VPC-001")

    def test_iam_context_aware_read_only_vs_write_and_conditions(self):
        resources = {
            "iam_roles": [
                {
                    # Read-only role with Describe*/List*/Get* on Resource: * -> HEALTHY (no false positive!)
                    "id": "AROA-RO",
                    "name": "AWSClarityReadOnly",
                    "type": "iam_role",
                    "service": "IAM",
                    "region": "global",
                    "raw": {
                        "role_name": "AWSClarityReadOnly",
                        "arn": "arn:aws:iam::111122223333:role/AWSClarityReadOnly",
                        "is_service_linked": False,
                        "inline_policies": {
                            "ReadOnly": {
                                "Statement": [{
                                    "Effect": "Allow",
                                    "Action": ["ec2:DescribeInstances", "s3:ListAllMyBuckets", "rds:DescribeDBInstances"],
                                    "Resource": "*",
                                }]
                            }
                        },
                        "attached_managed_policies": [],
                        "trust_policy": {
                            "Statement": [{
                                "Effect": "Allow",
                                "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                                "Action": "sts:AssumeRole",
                                "Condition": {"StringEquals": {"sts:ExternalId": "unique-id-123"}},
                            }]
                        },
                    },
                },
                {
                    # Write actions on Resource: * without conditions -> WARNING (IAM-002)
                    "id": "AROA-WR",
                    "name": "BroadWriter",
                    "type": "iam_role",
                    "service": "IAM",
                    "region": "global",
                    "raw": {
                        "role_name": "BroadWriter",
                        "arn": "arn:aws:iam::111122223333:role/BroadWriter",
                        "is_service_linked": False,
                        "inline_policies": {
                            "WriteAll": {
                                "Statement": [{
                                    "Effect": "Allow",
                                    "Action": ["ec2:TerminateInstances", "s3:DeleteObject"],
                                    "Resource": "*",
                                }]
                            }
                        },
                        "attached_managed_policies": [],
                        "trust_policy": {"Statement": []},
                    },
                },
                {
                    # AWS service-linked role -> HEALTHY (not falsely flagged)
                    "id": "AROA-SLR",
                    "name": "AWSServiceRoleForSupport",
                    "type": "iam_role",
                    "service": "IAM",
                    "region": "global",
                    "raw": {
                        "role_name": "AWSServiceRoleForSupport",
                        "arn": "arn:aws:iam::111122223333:role/aws-service-role/support.amazonaws.com/AWSServiceRoleForSupport",
                        "is_service_linked": True,
                        "inline_policies": {},
                        "attached_managed_policies": [{"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}],
                        "trust_policy": {"Statement": []},
                    },
                },
            ]
        }
        roles = evaluate(None, resources, account_id="111122223333")["iam_roles"]
        self.assertEqual(roles[0]["status"], "HEALTHY")
        self.assertEqual(roles[1]["status"], "WARNING")
        self.assertEqual(roles[1]["issues"][0]["rule_id"], "IAM-002")
        self.assertEqual(roles[2]["status"], "HEALTHY")

    def test_cloudwatch_and_cloudtrail_rules(self):
        resources = {
            "cloudwatch_alarms": [
                {"id": "a1", "name": "a1", "type": "cloudwatch_alarm", "service": "CloudWatch", "region": "us-east-1", "raw": {"actions_enabled": False, "state_value": "INSUFFICIENT_DATA"}}
            ],
            "cloudwatch_log_groups": [
                {"id": "/aws/app", "name": "/aws/app", "type": "cloudwatch_log_group", "service": "CloudWatch", "region": "us-east-1", "raw": {"retention_in_days": None, "stored_bytes": 5_000_000}},
                {"id": "/aws/bounded", "name": "/aws/bounded", "type": "cloudwatch_log_group", "service": "CloudWatch", "region": "us-east-1", "raw": {"retention_in_days": 30, "stored_bytes": 5_000_000}},
            ],
            "cloudtrail_trails": [
                {"id": "arn:t1", "name": "main-trail", "type": "cloudtrail_trail", "service": "CloudTrail", "region": "us-east-1", "raw": {"is_logging": False, "is_multi_region_trail": False, "log_file_validation_enabled": False, "home_region": "us-east-1"}}
            ],
        }
        res = evaluate(None, resources)
        self.assertEqual({i["rule_id"] for i in res["cloudwatch_alarms"][0]["issues"]}, {"CW-001", "CW-002"})
        self.assertEqual(res["cloudwatch_log_groups"][0]["issues"][0]["rule_id"], "CW-003")
        self.assertEqual(res["cloudwatch_log_groups"][1]["status"], "HEALTHY")
        self.assertEqual(res["cloudtrail_trails"][0]["status"], "CRITICAL")
        self.assertEqual({i["rule_id"] for i in res["cloudtrail_trails"][0]["issues"]}, {"CT-001", "CT-002", "CT-003"})

    def test_manual_fix_then_rescan_clears_finding(self):
        # Scan 1: SSH open to 0.0.0.0/0 -> CRITICAL (SG-002)
        sg_before = evaluate(None, {
            "security_groups": [{
                "id": "sg-1", "name": "web", "type": "security_group", "service": "EC2", "region": "us-east-1",
                "raw": {"ip_permissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]},
            }]
        })["security_groups"][0]
        self.assertEqual(sg_before["status"], "CRITICAL")
        self.assertEqual(sg_before["issues"][0]["rule_id"], "SG-002")

        # Scan 2: User restricted SSH to office CIDR -> HEALTHY, 0 issues
        sg_after = evaluate(None, {
            "security_groups": [{
                "id": "sg-1", "name": "web", "type": "security_group", "service": "EC2", "region": "us-east-1",
                "raw": {"ip_permissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "203.0.113.10/32"}]}]},
            }]
        })["security_groups"][0]
        self.assertEqual(sg_after["status"], "HEALTHY")
        self.assertEqual(sg_after["issues"], [])


class TestAllRegionsAndIncompleteCoverage(unittest.TestCase):
    def test_all_enabled_regions_and_incomplete_permission_disclosure(self):
        session = MagicMock()
        sts_mock = MagicMock()
        sts_mock.get_caller_identity.return_value = {"Account": "123456789012", "Arn": "arn:aws:sts::123456789012:assumed-role/ReadOnly/AWSClarityScan"}
        ec2_regions_mock = MagicMock()
        ec2_regions_mock.describe_regions.return_value = {"Regions": [{"RegionName": "us-east-1"}, {"RegionName": "eu-west-1"}]}

        session.client.side_effect = lambda svc, **kw: sts_mock if svc == "sts" else ec2_regions_mock

        regional_patches = [
            ("ec2", "scan"), ("elastic_ip", "scan"), ("security_group", "scan"),
            ("vpcs", "scan"), ("internet_gateways", "scan"), ("nat_gateways", "scan"),
            ("lambda_functions", "scan"), ("rds", "scan"), ("dynamodb_tables", "scan"),
            ("ebs", "scan"), ("snapshots", "scan"),
            ("cloudwatch", "scan_alarms"), ("cloudwatch", "scan_log_groups"),
            ("cloudtrail", "scan"),
        ]

        discovered_ec2 = {
            "id": "i-1", "name": "web", "type": "ec2_instance", "service": "EC2", "region": "us-east-1",
            "raw": {"state": "running", "http_tokens": "required"},
        }
        denied = ScannerError("AccessDenied in eu-west-1", [])

        with ExitStack() as stack:
            stack.enter_context(patch("lambda_handler.assume_role", return_value=session))
            stack.enter_context(patch("lambda_handler.validate_permissions", return_value={}))
            for mod_name, fn_name in regional_patches:
                mod = getattr(lambda_handler, mod_name)
                m = stack.enter_context(patch.object(mod, fn_name, return_value=[]))
                if mod_name == "ec2":
                    m.side_effect = lambda sess, reg: [discovered_ec2] if reg == "us-east-1" else (_ for _ in ()).throw(denied)
            stack.enter_context(patch.object(lambda_handler.iam, "scan_roles", return_value=[]))
            stack.enter_context(patch.object(lambda_handler.iam, "scan_users", return_value=[]))
            stack.enter_context(patch.object(lambda_handler.s3, "scan", return_value=[]))

            result = lambda_handler.run_scan("arn:aws:iam::123456789012:role/ReadOnly", regions="all")

        self.assertEqual(result["regions"], ["eu-west-1", "us-east-1"])
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertEqual(result["coverage"]["status"], "INCOMPLETE")
        self.assertTrue(any(f["service"] == "EC2" and f["region"] == "eu-west-1" for f in result["coverage"]["failures"]))
        self.assertEqual(result["resources"]["ec2_instances"][0]["status"], "HEALTHY")
        # Account advisory raised because CloudTrail succeeded with 0 trails
        self.assertEqual(result["account_advisories"][0]["rule_id"], "CT-000")
        # Ensure NOT_ASSESSED never appears anywhere in the serialized payload
        self.assertNotIn("NOT_ASSESSED", json.dumps(result, default=str))
        self.assertIsInstance(result.get("scan_duration_ms"), int)

    def test_unreachable_region_fast_fails_without_stalling_scan(self):
        from decimal import Decimal
        import boto3

        real_like_session = boto3.Session(
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
            region_name="us-east-1",
        )
        real_like_session._aws_clarity_account_id = "123456789012"
        real_like_session._aws_clarity_caller_arn = "arn:aws:sts::123456789012:assumed-role/ReadOnly/AWSClarityScan"

        regional_patches = [
            ("ec2", "scan"), ("elastic_ip", "scan"), ("security_group", "scan"),
            ("vpcs", "scan"), ("internet_gateways", "scan"), ("nat_gateways", "scan"),
            ("lambda_functions", "scan"), ("rds", "scan"), ("dynamodb_tables", "scan"),
            ("ebs", "scan"), ("snapshots", "scan"),
            ("cloudwatch", "scan_alarms"), ("cloudwatch", "scan_log_groups"),
            ("cloudtrail", "scan"),
        ]

        progress_events = []
        called_regions = []

        with ExitStack() as stack:
            stack.enter_context(patch("lambda_handler.assume_role", return_value=real_like_session))
            stack.enter_context(
                patch(
                    "lambda_handler.discover_enabled_regions",
                    return_value=(["me-south-1", "us-east-1"], {"mode": "auto_discovered", "status": "COMPLETE", "count": 2}),
                )
            )
            stack.enter_context(
                patch(
                    "lambda_handler._probe_region_endpoint",
                    side_effect=lambda reg, timeout=1.2: (False, "connect timed out") if reg == "me-south-1" else (True, None),
                )
            )
            stack.enter_context(
                patch(
                    "lambda_handler._probe_service_endpoint",
                    side_effect=lambda prefix, reg, timeout=1.2: (False, f"AWS regional endpoint {prefix}.{reg}.amazonaws.com unreachable (connect timed out)")
                    if reg == "me-south-1"
                    else (True, None),
                )
            )
            for mod_name, fn_name in regional_patches:
                mod = getattr(lambda_handler, mod_name)
                m = stack.enter_context(patch.object(mod, fn_name, return_value=[]))
                if mod_name == "ec2":
                    m.side_effect = lambda sess, reg: (called_regions.append(reg) or [])
            stack.enter_context(patch.object(lambda_handler.iam, "scan_roles", return_value=[]))
            stack.enter_context(patch.object(lambda_handler.iam, "scan_users", return_value=[]))
            stack.enter_context(patch.object(lambda_handler.s3, "scan", return_value=[]))

            result = lambda_handler.run_scan(
                "arn:aws:iam::123456789012:role/ReadOnly",
                regions="all",
                progress_callback=progress_events.append,
            )

        # Dead region was never passed to ec2.scan, yet all 14 regional collectors reported honest FAILED coverage
        self.assertEqual(called_regions, ["us-east-1"])
        me_failures = [f for f in result["coverage"]["failures"] if f["region"] == "me-south-1"]
        self.assertEqual(len(me_failures), 14)
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertTrue(len(progress_events) >= 2)

        # Verify Decimal progress normalization for handle_status JSON responses
        norm = lambda_handler._normalize_progress({"stage": "SCANNING", "regions_done": Decimal("12"), "regions_total": Decimal("32")})
        self.assertEqual(norm, {"stage": "SCANNING", "regions_done": 12, "regions_total": 32})

    def test_reclassified_info_rules_and_three_categories(self):
        # Every rule in RULE_METADATA must strictly use one of the 3 standardized categories
        allowed_categories = {"Security Risk", "Operational Concern", "Potential Cost Waste"}
        for rule_id, meta in RULE_METADATA.items():
            self.assertIn(meta["category"], allowed_categories, f"{rule_id} has non-standard category {meta['category']}")

        # Snapshot without original volume, >90d Lambda, INSUFFICIENT_DATA alarm,
        # and active NAT Gateway should produce INFO review notes without marking resources unhealthy.
        # Clean S3 buckets have 0 issues (S3-001 empty-bucket listing was removed to avoid S3 LIST charges).
        old_ts = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=150)).isoformat()
        mock_s3_client = MagicMock()
        mock_s3_client.get_bucket_policy_status.return_value = {"PolicyStatus": {"IsPublic": False}}
        mock_s3_client.get_bucket_acl.return_value = {"Grants": []}
        mock_s3_client.get_bucket_encryption.return_value = {"ServerSideEncryptionConfiguration": {}}
        mock_s3_client.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        }
        mock_session = MagicMock()
        mock_session.client.return_value = mock_s3_client

        evaluated = evaluate(mock_session, {
            "s3_buckets": [{"id": "clean-b", "name": "clean-b", "type": "s3_bucket", "service": "S3", "region": "us-east-1", "raw": {"name": "clean-b"}}],
            "ec2_instances": [{"id": "i-stopped", "name": "dev-box", "type": "ec2_instance", "service": "EC2", "region": "us-east-1", "raw": {"state": "stopped", "http_tokens": "required", "ebs_volumes": ["vol-1"]}}],
            "dynamodb_tables": [{"id": "empty-tbl", "name": "empty-tbl", "type": "dynamodb_table", "service": "DynamoDB", "region": "us-east-1", "raw": {"billing_mode": "PROVISIONED", "item_count": 0, "sse_description": {"Status": "ENABLED"}}}],
            "ebs_volumes": [],
            "snapshots": [{"id": "snap-1", "name": "backup", "type": "ebs_snapshot", "service": "EBS", "region": "us-east-1", "raw": {"volume_id": "vol-deleted", "volume_size": 50}}],
            "lambda_functions": [{"id": "fn-1", "name": "stable-fn", "type": "lambda_function", "service": "Lambda", "region": "us-east-1", "raw": {"last_modified": old_ts, "runtime": "python3.12"}}],
            "cloudwatch_alarms": [{"id": "al-1", "name": "sparse-alarm", "type": "cloudwatch_alarm", "service": "CloudWatch", "region": "us-east-1", "raw": {"actions_enabled": True, "state_value": "INSUFFICIENT_DATA"}}],
            "nat_gateways": [{"id": "nat-1", "name": "prod-nat", "type": "nat_gateway", "service": "VPC", "region": "us-east-1", "raw": {"state": "available", "subnet_id": "subnet-1"}}],
        })

        self.assertEqual(evaluated["s3_buckets"][0]["status"], "HEALTHY")
        self.assertEqual(evaluated["s3_buckets"][0]["issues"], [])
        self.assertEqual(RULE_METADATA["S3-004"]["severity"], "INFO")
        self.assertNotIn("S3-001", RULE_METADATA)

        for key in ("ec2_instances", "dynamodb_tables", "snapshots", "lambda_functions", "cloudwatch_alarms", "nat_gateways"):
            res = evaluated[key][0]
            self.assertEqual(res["status"], "HEALTHY", f"{key} with INFO-only observation must remain HEALTHY")
            self.assertTrue(any(i["severity"] == "INFO" for i in res["issues"]), f"{key} should retain INFO review note")

    def test_usage_safeguards_kill_switch_cooldown_and_concurrency(self):
        ctx = MagicMock(invoked_function_arn="arn:aws:lambda:us-east-1:111122223333:function:clarity")
        body = json.dumps({
            "role_arn": "arn:aws:iam::123456789012:role/AWSClarityReadOnly",
            "external_id": "stable-ext-id-123",
            "sync": True,
        })
        cond_failed = ClientError(
            {"Error": {"Code": "ConditionalCheckFailedException", "Message": "Condition not met"}},
            "PutItem",
        )

        # 1. Kill-switch disables scans cleanly with 503
        with patch.dict(os.environ, {"SCANS_ENABLED": "false"}):
            resp = lambda_handler.handle_trigger({"body": body}, ctx)
        self.assertEqual(resp["statusCode"], 503)
        self.assertEqual(json.loads(resp["body"])["error_code"], "SCANS_PAUSED")

        # 2. Repeated-scan atomic cooldown returns 429 and never stores raw Role ARN
        now_ts = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
        fake_table = MagicMock()
        fake_table.put_item.side_effect = cond_failed
        fake_table.get_item.return_value = {"Item": {"last_scan_at": now_ts - 2}}
        with patch.dict(os.environ, {"SCANS_ENABLED": "true", "SCAN_COOLDOWN_SECONDS": "15"}), \
             patch("lambda_handler._get_table", return_value=fake_table):
            resp = lambda_handler.handle_trigger({"body": body}, ctx)
        self.assertEqual(resp["statusCode"], 429)
        self.assertEqual(json.loads(resp["body"])["error_code"], "RATE_LIMITED")
        # Ensure lookup key is a hash, not the raw Role ARN
        put_key = fake_table.put_item.call_args.kwargs["Item"]["scan_id"]
        self.assertTrue(put_key.startswith("ratelimit#"))
        self.assertNotIn("AWSClarityReadOnly", put_key)

        # 3. Precheck endpoint enforces its own lightweight cooldown (429)
        precheck_body = json.dumps({
            "role_arn": "arn:aws:iam::123456789012:role/AWSClarityReadOnly",
            "external_id": "stable-ext-id-123",
            "action": "precheck",
        })
        fake_table_precheck = MagicMock()
        fake_table_precheck.put_item.side_effect = cond_failed
        fake_table_precheck.get_item.return_value = {"Item": {"last_scan_at": now_ts - 1}}
        with patch.dict(os.environ, {"SCANS_ENABLED": "true", "PRECHECK_COOLDOWN_SECONDS": "3"}), \
             patch("lambda_handler._get_table", return_value=fake_table_precheck):
            resp_pre = lambda_handler.handle_trigger({"body": precheck_body}, ctx)
        self.assertEqual(resp_pre["statusCode"], 429)
        self.assertTrue(fake_table_precheck.put_item.call_args.kwargs["Item"]["scan_id"].startswith("precheck#"))

        # 4. Atomic max concurrent scans returns 429 when both increment and stale-reset fail
        fake_table2 = MagicMock()
        fake_table2.update_item.side_effect = cond_failed
        with patch.dict(os.environ, {"SCANS_ENABLED": "true", "SCAN_COOLDOWN_SECONDS": "0", "MAX_CONCURRENT_SCANS": "3"}), \
             patch("lambda_handler._get_table", return_value=fake_table2):
            resp = lambda_handler.handle_trigger({"body": body}, ctx)
        self.assertEqual(resp["statusCode"], 429)
        self.assertEqual(json.loads(resp["body"])["error_code"], "TOO_MANY_CONCURRENT_SCANS")

    def test_iam_policy_matches_local_cli_and_is_strictly_read_only(self):
        import re
        import local_engine

        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        cli_actions = local_engine.build_policy_document(include_s3=True)["Statement"][0]["Action"]

        with open(os.path.join(repo_root, "frontend", "src", "utils", "constants.js"), encoding="utf-8") as fh:
            const_js = fh.read()
        js_block = const_js.split("IAM_POLICY_ACTIONS = [")[1].split("];")[0]
        js_actions = re.findall(r'"([a-z0-9]+:[A-Za-z0-9]+)"', js_block)

        self.assertEqual(len(cli_actions), 35)
        self.assertEqual(cli_actions, js_actions)
        self.assertNotIn("s3:ListBucket", cli_actions)
        self.assertNotIn("s3:GetBucketVersioning", cli_actions)
        # Ensure zero write/delete/data-read/paid billing actions
        forbidden_prefixes = ("create", "delete", "put", "update", "modify", "terminate", "stop", "start", "attach", "detach")
        for action in cli_actions:
            svc, op = action.split(":", 1)
            self.assertNotIn(svc, ("ce", "guardduty", "config", "securityhub"))
            self.assertNotEqual(action, "s3:GetObject")
            self.assertFalse(op.lower().startswith(forbidden_prefixes), f"Forbidden write action in policy: {action}")

    def test_partition_regions_and_sync_fast_path(self):
        batches = lambda_handler._partition_regions([f"r-{i}" for i in range(32)], max_batches=8)
        self.assertEqual(len(batches), 8)
        self.assertEqual(sum(len(b) for b in batches), 32)
        self.assertEqual(len({r for b in batches for r in b}), 32)

        fake_result = {"status": "COMPLETE", "partial": False, "account_id": "123456789012", "resources": {}}
        ctx = MagicMock(invoked_function_arn="arn:aws:lambda:us-east-1:111122223333:function:clarity")
        with patch.dict(os.environ, {"SCAN_COOLDOWN_SECONDS": "0", "MAX_CONCURRENT_SCANS": "0"}), \
             patch("lambda_handler.run_scan", return_value=fake_result) as mock_run:
            resp = lambda_handler.handle_trigger({
                "body": json.dumps({
                    "role_arn": "arn:aws:iam::123456789012:role/AWSClarityReadOnly",
                    "external_id": "unique-ext-id",
                    "sync": True,
                })
            }, ctx)
        self.assertEqual(resp["statusCode"], 200)
        body = json.loads(resp["body"])
        self.assertEqual(body["scan_state"], "COMPLETE")
        self.assertEqual(mock_run.call_args.kwargs["fanout_function_arn"], ctx.invoked_function_arn)


if __name__ == "__main__":
    unittest.main()
