"""Regression tests for regional connectivity reliability, failure classification, and doctor scope.

Covers:
1. Transient TCP timeout followed by successful connection (bounded retry).
2. IPv6 unreachable while IPv4 is reachable (including multiple broken IPv6 records ahead of IPv4).
3. Both IPv4 and IPv6 unreachable.
4. Bounded retry behavior (max 2 attempts on timeout; zero retries on hard DNS/non-timeout errors).
5. Strict total timeout budget enforcement.
6. Multi-wave (32-region) fair probe opportunity without premature worker starvation.
7. Regional connectivity failure accurately classified and NOT reported as missing IAM permissions.
8. Other successful regions remain assessed; zero false security findings created; INCOMPLETE preserved; S3 stays SKIPPED_OPTIONAL.
9. Doctor output clearly distinguishes probe_region + global IAM from all discovered enabled regions.
"""

import io
import os
import socket
import sys
import threading
import time
import unittest
from contextlib import ExitStack, redirect_stdout
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import aws_clarity_cli
import lambda_handler
import local_engine


class TestDualStackBoundedRetryAndBudget(unittest.TestCase):
    def test_transient_tcp_timeout_recovers_on_bounded_retry(self):
        """Scenario 1 & 4: A single transient TCP timeout recovers on attempt 2 without stalling."""
        attempts = []

        def fake_socket(_af, _socktype, _proto):
            sock = MagicMock()

            def connect(_sa):
                attempts.append(len(attempts) + 1)
                if len(attempts) == 1:
                    raise socket.timeout("simulated transient timeout")
                return None

            sock.connect.side_effect = connect
            return sock

        fake_infos = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("203.0.113.50", 443)),
        ]
        with patch.dict(os.environ, {"HTTPS_PROXY": "", "https_proxy": "", "ALL_PROXY": "", "all_proxy": ""}, clear=False), \
             patch("lambda_handler.socket.getaddrinfo", return_value=fake_infos), \
             patch("lambda_handler.socket.socket", side_effect=fake_socket):
            ok, reason = lambda_handler._probe_region_endpoint("me-south-1", timeout=1.0)

        self.assertTrue(ok, f"Expected retry recovery, got: {reason}")
        self.assertIsNone(reason)
        self.assertEqual(len(attempts), 2)

    def test_ipv6_unreachable_falls_back_to_reachable_ipv4_even_with_multiple_v6_records(self):
        """Scenario 2: Multiple unreachable IPv6 records ahead of IPv4 do not starve reachable IPv4."""
        tried_families = []

        def fake_socket(af, _socktype, _proto):
            sock = MagicMock()

            def connect(_sa):
                tried_families.append(af)
                if af == socket.AF_INET6:
                    raise socket.timeout("IPv6 blackholed")
                return None

            sock.connect.side_effect = connect
            return sock

        # 3 IPv6 addresses returned ahead of 1 IPv4 address
        fake_infos = [
            (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("2001:db8::1", 443, 0, 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("2001:db8::2", 443, 0, 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("2001:db8::3", 443, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("203.0.113.77", 443)),
        ]
        with patch.dict(os.environ, {"HTTPS_PROXY": "", "https_proxy": "", "ALL_PROXY": "", "all_proxy": ""}, clear=False), \
             patch("lambda_handler.socket.getaddrinfo", return_value=fake_infos), \
             patch("lambda_handler.socket.socket", side_effect=fake_socket):
            ok, reason = lambda_handler._probe_region_endpoint("me-south-1", timeout=1.2)

        self.assertTrue(ok, f"Expected IPv4 fallback to succeed, got: {reason}")
        self.assertIsNone(reason)
        # Interleaving tries 1 IPv6 then immediately tries IPv4 (never stuck behind 3 IPv6 records)
        self.assertEqual(tried_families, [socket.AF_INET6, socket.AF_INET])

    def test_both_address_families_unreachable_fails_cleanly_within_bounded_retries(self):
        """Scenario 3 & 4: When both IPv6 and IPv4 time out, retries stay bounded at 2 attempts."""
        connect_calls = []

        def fake_socket(af, _socktype, _proto):
            sock = MagicMock()

            def connect(_sa):
                connect_calls.append(af)
                raise socket.timeout("timed out")

            sock.connect.side_effect = connect
            return sock

        fake_infos = [
            (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("2001:db8::99", 443, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("203.0.113.99", 443)),
        ]
        with patch.dict(os.environ, {"HTTPS_PROXY": "", "https_proxy": "", "ALL_PROXY": "", "all_proxy": ""}, clear=False), \
             patch("lambda_handler.socket.getaddrinfo", return_value=fake_infos), \
             patch("lambda_handler.socket.socket", side_effect=fake_socket):
            ok, reason = lambda_handler._probe_region_endpoint("me-south-1", timeout=1.0)

        self.assertFalse(ok)
        self.assertIn("connect timed out", reason)
        self.assertIn("2 attempts", reason)
        # 2 candidates x 2 bounded attempts = exactly 4 connect attempts max
        self.assertEqual(len(connect_calls), 4)

    def test_immediate_non_timeout_oserror_does_not_retry(self):
        """Scenario 4: Hard immediate OSError (e.g. ECONNREFUSED) is not retried."""
        connect_calls = []

        def fake_socket(af, _socktype, _proto):
            sock = MagicMock()

            def connect(_sa):
                connect_calls.append(af)
                raise OSError("Connection refused")

            sock.connect.side_effect = connect
            return sock

        fake_infos = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("203.0.113.88", 443)),
        ]
        with patch.dict(os.environ, {"HTTPS_PROXY": "", "https_proxy": "", "ALL_PROXY": "", "all_proxy": ""}, clear=False), \
             patch("lambda_handler.socket.getaddrinfo", return_value=fake_infos), \
             patch("lambda_handler.socket.socket", side_effect=fake_socket):
            ok, reason = lambda_handler._probe_region_endpoint("me-south-1", timeout=1.0)

        self.assertFalse(ok)
        self.assertIn("Connection refused", reason)
        self.assertEqual(len(connect_calls), 1)

    def test_total_timeout_budget_is_strictly_bounded(self):
        """Scenario 5: Elapsed wall time stays strictly bounded by the total timeout budget."""

        def fake_socket(_af, _socktype, _proto):
            sock = MagicMock()
            timeout_holder = [0.2]

            def settimeout(t):
                timeout_holder[0] = t

            def connect(_sa):
                time.sleep(min(timeout_holder[0], 0.15))
                raise socket.timeout("slow timeout")

            sock.settimeout.side_effect = settimeout
            sock.connect.side_effect = connect
            return sock

        fake_infos = [
            (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("2001:db8::5", 443, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("203.0.113.5", 443)),
        ]
        started = time.monotonic()
        with patch.dict(os.environ, {"HTTPS_PROXY": "", "https_proxy": "", "ALL_PROXY": "", "all_proxy": ""}, clear=False), \
             patch("lambda_handler.socket.getaddrinfo", return_value=fake_infos), \
             patch("lambda_handler.socket.socket", side_effect=fake_socket):
            ok, reason = lambda_handler._probe_region_endpoint("me-south-1", timeout=0.45)
        elapsed = time.monotonic() - started

        self.assertFalse(ok)
        self.assertIn("connect timed out", reason)
        self.assertLess(elapsed, 0.9, f"Probe exceeded bounded timeout budget: {elapsed:.2f}s")


class TestMultiRegionFairProbingAndFailureClassification(unittest.TestCase):
    def test_32_regions_receive_fair_probe_opportunity_and_classify_failure_accurately(self):
        """Scenarios 6-11 & 13: 32 regions probe fairly across waves; 1 unreachable region is not an IAM error."""
        regions_32 = [f"reg-{i:02d}" for i in range(31)] + ["me-south-1"]
        probed_regions = []
        scanned_ec2_regions = []

        def fake_probe(region, timeout=1.2):
            probed_regions.append(region)
            if region == "me-south-1":
                return False, f"AWS regional endpoint ec2.{region}.amazonaws.com unreachable (connect timed out after {timeout:.1f}s across 2 attempts)"
            # Simulate modest wave-1 latency to ensure wave-2 regions still get probed fairly
            time.sleep(0.01)
            return True, None

        fake_session = MagicMock()
        fake_session.client.return_value = MagicMock()
        regional_patches = [
            ("ec2", "scan"),
            ("elastic_ip", "scan"),
            ("security_group", "scan"),
            ("vpcs", "scan"),
            ("internet_gateways", "scan"),
            ("nat_gateways", "scan"),
            ("lambda_functions", "scan"),
            ("rds", "scan"),
            ("dynamodb_tables", "scan"),
            ("ebs", "scan"),
            ("snapshots", "scan"),
            ("cloudwatch", "scan_alarms"),
            ("cloudwatch", "scan_log_groups"),
            ("cloudtrail", "scan"),
        ]

        with ExitStack() as stack:
            stack.enter_context(patch("lambda_handler._probe_region_endpoint", side_effect=fake_probe))
            stack.enter_context(
                patch(
                    "lambda_handler._probe_service_endpoint",
                    side_effect=lambda prefix, reg, timeout=2.5: (
                        False,
                        f"AWS regional endpoint {prefix}.{reg}.amazonaws.com unreachable (connect timed out after {timeout:.1f}s across 2 attempts)",
                    )
                    if reg == "me-south-1"
                    else (True, None),
                )
            )
            for mod_name, fn_name in regional_patches:
                mod = getattr(lambda_handler, mod_name)
                m = stack.enter_context(patch.object(mod, fn_name, return_value=[]))
                if mod_name == "ec2":
                    m.side_effect = lambda _sess, reg: (scanned_ec2_regions.append(reg) or [])

            _res, statuses, failures = lambda_handler._scan_region_batch_local(
                fake_session,
                regions_32,
                is_real_boto_session=True,
                deadline_s=20.0,
                probe_timeout_s=0.5,
                max_workers_cap=24,
            )

        # Every single one of the 32 regions (including wave-2 me-south-1) was probed
        self.assertEqual(set(probed_regions), set(regions_32))
        # All 31 reachable regions were scanned
        self.assertEqual(len(scanned_ec2_regions), 31)
        self.assertNotIn("me-south-1", scanned_ec2_regions)

        # All 14 me-south-1 failure records clearly identify connectivity, NOT missing IAM permissions
        self.assertEqual(len(failures), 14)
        for f in failures:
            self.assertEqual(f["region"], "me-south-1")
            self.assertIsNone(f["required_permission"], "Connectivity timeout must not set required_permission")
            self.assertIn("endpoint connectivity could not be established", f["reason"])
            self.assertIn("not a missing IAM permission", f["reason"])
            self.assertNotIn("AccessDenied", f["reason"])

        completed_count = sum(1 for s in statuses if s["status"] == "COMPLETED")
        failed_count = sum(1 for s in statuses if s["status"] == "FAILED")
        self.assertEqual(completed_count, 31 * 14)
        self.assertEqual(failed_count, 14)

    def test_single_unreachable_region_keeps_scan_incomplete_without_false_findings_or_s3_confusion(self):
        """Scenarios 9-11 & 13: Full local scan preserves INCOMPLETE, 0 false findings, and SKIPPED_OPTIONAL S3."""
        fake_session = MagicMock(spec=local_engine.boto3.Session)
        fake_session.client.return_value = MagicMock()

        regional_patches = [
            ("ec2", "scan"),
            ("elastic_ip", "scan"),
            ("security_group", "scan"),
            ("vpcs", "scan"),
            ("internet_gateways", "scan"),
            ("nat_gateways", "scan"),
            ("lambda_functions", "scan"),
            ("rds", "scan"),
            ("dynamodb_tables", "scan"),
            ("ebs", "scan"),
            ("snapshots", "scan"),
            ("cloudwatch", "scan_alarms"),
            ("cloudwatch", "scan_log_groups"),
            ("cloudtrail", "scan"),
        ]

        with ExitStack() as stack:
            stack.enter_context(
                patch(
                    "local_engine.verify_identity",
                    return_value={"account_id": "123456789012", "caller_arn": "arn:aws:iam::123456789012:user/tester"},
                )
            )
            stack.enter_context(
                patch(
                    "local_engine.discover_enabled_regions",
                    return_value=(["us-east-1", "me-south-1"], {"mode": "auto_discovered", "status": "COMPLETE", "count": 2}),
                )
            )
            stack.enter_context(
                patch(
                    "lambda_handler._probe_region_endpoint",
                    side_effect=lambda reg, timeout=4.0: (False, "connect timed out after 4.0s across 2 attempts")
                    if reg == "me-south-1"
                    else (True, None),
                )
            )
            stack.enter_context(
                patch(
                    "lambda_handler._probe_service_endpoint",
                    side_effect=lambda prefix, reg, timeout=2.5: (
                        False,
                        f"AWS regional endpoint {prefix}.{reg}.amazonaws.com unreachable (connect timed out after {timeout:.1f}s)",
                    )
                    if reg == "me-south-1"
                    else (True, None),
                )
            )
            for mod_name, fn_name in regional_patches:
                mod = getattr(lambda_handler, mod_name)
                stack.enter_context(patch.object(mod, fn_name, return_value=[]))
            stack.enter_context(patch.object(local_engine.iam, "scan_roles", return_value=[]))
            stack.enter_context(patch.object(local_engine.iam, "scan_users", return_value=[]))

            report = local_engine.run_local_scan(fake_session, regions="all", include_s3_checks=False)

        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertFalse(report["summary"]["health_score_available"])
        self.assertEqual(report["coverage"]["findings_detected"], 0)
        self.assertEqual(report["coverage"]["regions_succeeded"], ["us-east-1"])
        self.assertEqual(report["coverage"]["regions_failed"], ["me-south-1"])
        self.assertEqual(report["coverage"]["services_skipped_optional"], ["S3"])
        self.assertTrue(
            all(f["required_permission"] is None for f in report["coverage"]["failures"]),
            "Regional connectivity failures must not claim missing IAM permissions",
        )


class TestServiceAwareRegionalFallback(unittest.TestCase):
    """Controlled tests proving service-aware regional fallback behavior."""

    ALL_REGIONAL_PATCHES = [
        ("ec2", "scan"),
        ("elastic_ip", "scan"),
        ("security_group", "scan"),
        ("vpcs", "scan"),
        ("internet_gateways", "scan"),
        ("nat_gateways", "scan"),
        ("lambda_functions", "scan"),
        ("rds", "scan"),
        ("dynamodb_tables", "scan"),
        ("ebs", "scan"),
        ("snapshots", "scan"),
        ("cloudwatch", "scan_alarms"),
        ("cloudwatch", "scan_log_groups"),
        ("cloudtrail", "scan"),
    ]

    def test_ec2_unavailable_while_lambda_rds_and_dynamodb_are_reachable(self):
        """EC2/VPC/EBS fail connectivity; reachable Lambda, RDS, and DynamoDB still run and report findings."""
        fake_session = MagicMock(spec=local_engine.boto3.Session)
        fake_session.client.return_value = MagicMock()
        called_services = []
        probed_fallback_prefixes = []

        def fake_service_probe(prefix, region, timeout=2.5):
            probed_fallback_prefixes.append((prefix, region))
            if prefix in ("lambda", "rds", "dynamodb"):
                return True, None
            return False, f"AWS regional endpoint {prefix}.{region}.amazonaws.com unreachable (connect timed out)"

        public_rds = [{
            "id": "db-public-bahrain",
            "name": "db-public-bahrain",
            "type": "rds_instance",
            "service": "RDS",
            "region": "me-south-1",
            "raw": {
                "engine": "postgres",
                "publicly_accessible": True,
                "storage_encrypted": True,
                "deletion_protection": True,
                "backup_retention_period": 7,
            },
        }]
        sample_lambda = [{
            "id": "fn-bahrain",
            "name": "fn-bahrain",
            "type": "lambda_function",
            "service": "Lambda",
            "region": "me-south-1",
            "raw": {"runtime": "python3.12", "last_modified": "2026-12-01T00:00:00.000+0000"},
        }]
        sample_ddb = [{
            "id": "tbl-bahrain",
            "name": "tbl-bahrain",
            "type": "dynamodb_table",
            "service": "DynamoDB",
            "region": "me-south-1",
            "raw": {"billing_mode": "PAY_PER_REQUEST", "item_count": 5, "sse_description": {"Status": "ENABLED"}},
        }]

        with ExitStack() as stack:
            stack.enter_context(
                patch(
                    "local_engine.verify_identity",
                    return_value={"account_id": "123456789012", "caller_arn": "arn:aws:iam::123456789012:user/tester"},
                )
            )
            stack.enter_context(
                patch(
                    "local_engine.discover_enabled_regions",
                    return_value=(["me-south-1"], {"mode": "auto_discovered", "status": "COMPLETE", "count": 1}),
                )
            )
            stack.enter_context(
                patch(
                    "lambda_handler._probe_region_endpoint",
                    return_value=(False, "AWS regional endpoint ec2.me-south-1.amazonaws.com unreachable (connect timed out)"),
                )
            )
            stack.enter_context(patch("lambda_handler._probe_service_endpoint", side_effect=fake_service_probe))
            for mod_name, fn_name in self.ALL_REGIONAL_PATCHES:
                mod = getattr(lambda_handler, mod_name)
                if mod_name == "rds":
                    stack.enter_context(patch.object(mod, fn_name, side_effect=lambda _s, r: (called_services.append(("rds", r)) or public_rds)))
                elif mod_name == "lambda_functions":
                    stack.enter_context(patch.object(mod, fn_name, side_effect=lambda _s, r: (called_services.append(("lambda", r)) or sample_lambda)))
                elif mod_name == "dynamodb_tables":
                    stack.enter_context(patch.object(mod, fn_name, side_effect=lambda _s, r: (called_services.append(("dynamodb", r)) or sample_ddb)))
                else:
                    stack.enter_context(patch.object(mod, fn_name, side_effect=lambda _s, r, m=mod_name: (called_services.append((m, r)) or [])))
            stack.enter_context(patch.object(local_engine.iam, "scan_roles", return_value=[]))
            stack.enter_context(patch.object(local_engine.iam, "scan_users", return_value=[]))

            report = local_engine.run_local_scan(fake_session, regions="all", include_s3_checks=False)

        # Fallback probed all 6 distinct non-EC2 regional service endpoints (including monitoring & logs)
        self.assertEqual(
            {p for p, _ in probed_fallback_prefixes},
            {"lambda", "rds", "dynamodb", "monitoring", "logs", "cloudtrail"},
        )
        # Only reachable non-EC2 collectors executed (never EC2/VPC/EBS/CloudWatch/CloudTrail)
        self.assertEqual(set(called_services), {("rds", "me-south-1"), ("lambda", "me-south-1"), ("dynamodb", "me-south-1")})
        # Real RDS-001 CRITICAL finding was discovered instead of silently skipped
        rds_items = report["resources"]["rds_instances"]
        self.assertEqual(len(rds_items), 1)
        self.assertTrue(any(i["rule_id"] == "RDS-001" for i in rds_items[0]["issues"]))
        # Service-level coverage accurately distinguishes COMPLETE vs INCOMPLETE
        svc_status = {row["service"]: row["status"] for row in report["coverage"]["service_summary"]}
        self.assertEqual(svc_status["RDS"], "COMPLETE")
        self.assertEqual(svc_status["Lambda"], "COMPLETE")
        self.assertEqual(svc_status["DynamoDB"], "COMPLETE")
        self.assertEqual(svc_status["IAM"], "COMPLETE")
        self.assertEqual(svc_status["EC2"], "INCOMPLETE")
        self.assertEqual(svc_status["VPC"], "INCOMPLETE")
        self.assertEqual(svc_status["EBS"], "INCOMPLETE")
        self.assertEqual(svc_status["CloudWatch"], "INCOMPLETE")
        self.assertEqual(svc_status["CloudTrail"], "INCOMPLETE")
        self.assertEqual(svc_status["S3"], "SKIPPED_OPTIONAL")
        # Overall assessment remains INCOMPLETE with health score withheld
        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertFalse(report["summary"]["health_score_available"])
        self.assertTrue(all(f["required_permission"] is None for f in report["coverage"]["failures"]))

    def test_ec2_and_rds_unavailable_while_lambda_is_reachable(self):
        """EC2 and RDS fail citing their own endpoints while Lambda still runs and completes."""
        fake_session = MagicMock()
        fake_session.client.return_value = MagicMock()
        called = []

        def fake_service_probe(prefix, region, timeout=2.5):
            if prefix == "lambda":
                return True, None
            return False, f"AWS regional endpoint {prefix}.{region}.amazonaws.com unreachable (connect timed out)"

        with ExitStack() as stack:
            stack.enter_context(
                patch(
                    "lambda_handler._probe_region_endpoint",
                    return_value=(False, "AWS regional endpoint ec2.me-south-1.amazonaws.com unreachable (connect timed out)"),
                )
            )
            stack.enter_context(patch("lambda_handler._probe_service_endpoint", side_effect=fake_service_probe))
            for mod_name, fn_name in self.ALL_REGIONAL_PATCHES:
                mod = getattr(lambda_handler, mod_name)
                stack.enter_context(
                    patch.object(mod, fn_name, side_effect=lambda _s, r, m=mod_name: (called.append((m, r)) or []))
                )
            _res, statuses, failures = lambda_handler._scan_region_batch_local(
                fake_session, ["me-south-1"], is_real_boto_session=True, deadline_s=10.0, probe_timeout_s=0.5, max_workers_cap=24
            )

        self.assertEqual(called, [("lambda_functions", "me-south-1")])
        lambda_status = next(s for s in statuses if s["key"] == "lambda_functions")
        self.assertEqual(lambda_status["status"], "COMPLETED")
        rds_failure = next(f for f in failures if f["service"] == "RDS")
        self.assertIn("rds.me-south-1.amazonaws.com", rds_failure["reason"])
        self.assertIsNone(rds_failure["required_permission"])
        ec2_failure = next(f for f in failures if f["service"] == "EC2")
        self.assertIn("ec2.me-south-1.amazonaws.com", ec2_failure["reason"])
        self.assertIsNone(ec2_failure["required_permission"])
        self.assertFalse(any(f["service"] == "Lambda" for f in failures))

    def test_ec2_available_while_one_non_ec2_service_endpoint_is_unavailable(self):
        """Fast path runs with 0 fallback probes; a direct RDS endpoint error is classified as connectivity, not IAM."""
        fake_session = MagicMock()
        fake_session.client.return_value = MagicMock()
        fallback_calls = []

        def rds_network_fail(_session, _region):
            raise lambda_handler.ScannerError(
                "Could not connect to the endpoint URL: \"https://rds.me-south-1.amazonaws.com/\""
            )

        with ExitStack() as stack:
            stack.enter_context(patch("lambda_handler._probe_region_endpoint", return_value=(True, None)))
            stack.enter_context(
                patch(
                    "lambda_handler._probe_service_endpoint",
                    side_effect=lambda *args, **kwargs: (fallback_calls.append(args) or (True, None)),
                )
            )
            for mod_name, fn_name in self.ALL_REGIONAL_PATCHES:
                mod = getattr(lambda_handler, mod_name)
                if mod_name == "rds":
                    stack.enter_context(patch.object(mod, fn_name, side_effect=rds_network_fail))
                else:
                    stack.enter_context(patch.object(mod, fn_name, return_value=[]))

            _res, statuses, failures = lambda_handler._scan_region_batch_local(
                fake_session, ["me-south-1"], is_real_boto_session=True, deadline_s=10.0, probe_timeout_s=0.5, max_workers_cap=24
            )

        # Zero unnecessary fallback probes on normal fast path
        self.assertEqual(fallback_calls, [])
        # 13 of 14 regional collectors succeeded; only RDS failed with connectivity classification (no IAM permission)
        completed = [s for s in statuses if s["status"] == "COMPLETED"]
        self.assertEqual(len(completed), 13)
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["service"], "RDS")
        self.assertIsNone(failures[0]["required_permission"])
        self.assertIn("not a missing IAM permission", failures[0]["reason"])
        self.assertIn("rds.me-south-1.amazonaws.com", failures[0]["reason"])

    def test_no_fallback_probes_when_normal_ec2_probe_succeeds(self):
        """Happy path never invokes non-EC2 fallback probes."""
        fake_session = MagicMock()
        fake_session.client.return_value = MagicMock()
        fallback_calls = []

        with ExitStack() as stack:
            stack.enter_context(patch("lambda_handler._probe_region_endpoint", return_value=(True, None)))
            stack.enter_context(
                patch(
                    "lambda_handler._probe_service_endpoint",
                    side_effect=lambda *args, **kwargs: (fallback_calls.append(args) or (True, None)),
                )
            )
            for mod_name, fn_name in self.ALL_REGIONAL_PATCHES:
                stack.enter_context(patch.object(getattr(lambda_handler, mod_name), fn_name, return_value=[]))

            _res, statuses, failures = lambda_handler._scan_region_batch_local(
                fake_session, ["us-east-1", "eu-west-1"], is_real_boto_session=True, deadline_s=10.0, probe_timeout_s=0.5, max_workers_cap=24
            )

        self.assertEqual(fallback_calls, [])
        self.assertEqual(failures, [])
        self.assertEqual(len(statuses), 28)

    def test_all_regional_endpoints_unavailable_reports_each_service_host_honestly(self):
        """When EC2 and all 6 non-EC2 endpoints fail, all 14 collectors fail with their own endpoint hosts and no IAM error."""
        fake_session = MagicMock()
        fake_session.client.return_value = MagicMock()

        with ExitStack() as stack:
            stack.enter_context(
                patch(
                    "lambda_handler._probe_region_endpoint",
                    return_value=(False, "AWS regional endpoint ec2.me-south-1.amazonaws.com unreachable (connect timed out)"),
                )
            )
            stack.enter_context(
                patch(
                    "lambda_handler._probe_service_endpoint",
                    side_effect=lambda prefix, reg, timeout=2.5: (
                        False,
                        f"AWS regional endpoint {prefix}.{reg}.amazonaws.com unreachable (connect timed out)",
                    ),
                )
            )
            for mod_name, fn_name in self.ALL_REGIONAL_PATCHES:
                stack.enter_context(patch.object(getattr(lambda_handler, mod_name), fn_name, return_value=[]))

            _res, statuses, failures = lambda_handler._scan_region_batch_local(
                fake_session, ["me-south-1"], is_real_boto_session=True, deadline_s=10.0, probe_timeout_s=0.5, max_workers_cap=24
            )

        self.assertEqual(len(failures), 14)
        self.assertEqual(len(statuses), 14)
        self.assertTrue(all(f["required_permission"] is None for f in failures))
        cw_alarm_f = next(f for f in failures if f["label"] == "CloudWatch Alarms")
        cw_logs_f = next(f for f in failures if f["label"] == "CloudWatch Log Groups")
        self.assertIn("monitoring.me-south-1.amazonaws.com", cw_alarm_f["reason"])
        self.assertIn("logs.me-south-1.amazonaws.com", cw_logs_f["reason"])


class TestBotocoreEndpointTimeoutClassification(unittest.TestCase):
    """Regression coverage for Botocore endpoint timeout wording (e.g., me-central-1 Internet Gateways)."""

    def test_connectivity_classifier_recognizes_botocore_timeouts_and_excludes_iam_and_throttling(self):
        positive_cases = [
            'Connect timeout on endpoint URL: "https://ec2.me-central-1.amazonaws.com/"',
            'CONNECT TIMEOUT ON ENDPOINT URL: "https://ec2.me-central-1.amazonaws.com/"',
            'Read timeout on endpoint URL: "https://rds.me-central-1.amazonaws.com/"',
            'READ TIMEOUT ON ENDPOINT URL: "https://ec2.me-central-1.amazonaws.com/"',
            "connect timed out",
            "read timed out",
            "ConnectTimeoutError on endpoint",
            "EndpointConnectionError: Could not connect to the endpoint URL",
        ]
        for msg in positive_cases:
            self.assertTrue(
                lambda_handler._is_connectivity_error_message(msg),
                f"Expected connectivity classification for: {msg}",
            )

        negative_cases = [
            "An error occurred (AccessDenied) when calling DescribeInternetGateways",
            "An error occurred (UnauthorizedOperation) when calling DescribeInternetGateways: You are not authorized",
            "User is not authorized to perform: ec2:DescribeInternetGateways with an explicit deny",
            "An error occurred (AuthFailure) when calling DescribeRegions",
            "An error occurred (ThrottlingException) when calling DescribeInternetGateways: Rate exceeded",
            "An error occurred (RequestLimitExceeded) when calling DescribeInternetGateways",
            "An error occurred (TooManyRequestsException) when calling ListFunctions",
            # Even if a denial/throttling message mentions a connectivity word, never misclassify as network timeout
            "AccessDenied: explicit deny on unreachable endpoint policy",
            "ThrottlingException: endpoint connect timed out due to rate limit",
        ]
        for msg in negative_cases:
            self.assertFalse(
                lambda_handler._is_connectivity_error_message(msg),
                f"Must NOT classify IAM/throttling error as connectivity: {msg}",
            )

    def test_me_central_1_connect_timeout_on_endpoint_url_is_not_missing_iam_and_keeps_scan_incomplete(self):
        """Exact observed v1.1.3 bug: VPC Internet Gateways Botocore connect timeout in me-central-1."""
        fake_session = MagicMock(spec=local_engine.boto3.Session)
        fake_sts = MagicMock()
        fake_sts.get_caller_identity.return_value = {
            "Account": "123456789012",
            "Arn": "arn:aws:iam::123456789012:user/tester",
        }
        fake_session.client.return_value = fake_sts

        exact_err = 'Connect timeout on endpoint URL: "https://ec2.me-central-1.amazonaws.com/"'

        def igw_timeout(_session, reg):
            if reg == "me-central-1":
                raise lambda_handler.ScannerError(exact_err)
            return []

        with ExitStack() as stack:
            stack.enter_context(
                patch(
                    "local_engine.verify_identity",
                    return_value={"account_id": "123456789012", "caller_arn": "arn:aws:iam::123456789012:user/tester"},
                )
            )
            stack.enter_context(
                patch(
                    "local_engine.discover_enabled_regions",
                    return_value=(["us-east-1", "me-central-1"], {"mode": "auto_discovered", "status": "COMPLETE", "count": 2}),
                )
            )
            stack.enter_context(patch("lambda_handler._probe_region_endpoint", return_value=(True, None)))
            stack.enter_context(patch("lambda_handler._probe_service_endpoint", return_value=(True, None)))
            for mod_name, fn_name in TestServiceAwareRegionalFallback.ALL_REGIONAL_PATCHES:
                mod = getattr(lambda_handler, mod_name)
                if mod_name == "internet_gateways":
                    stack.enter_context(patch.object(mod, fn_name, side_effect=igw_timeout))
                else:
                    stack.enter_context(patch.object(mod, fn_name, return_value=[]))
            stack.enter_context(patch.object(local_engine.iam, "scan_roles", return_value=[]))
            stack.enter_context(patch.object(local_engine.iam, "scan_users", return_value=[]))

            report = local_engine.run_local_scan(
                fake_session,
                regions="all",
                include_s3_checks=False,
            )

        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertEqual(report["coverage"]["status"], "INCOMPLETE")
        self.assertTrue(report["coverage"]["is_partial"])
        self.assertFalse(report["summary"]["health_score_available"], "Health score must remain withheld")
        self.assertIn("me-central-1", report["coverage"]["regions_failed"])

        failures = report["coverage"]["failures"]
        self.assertEqual(len(failures), 1)
        f = failures[0]
        self.assertEqual(f["region"], "me-central-1")
        self.assertEqual(f["service"], "VPC")
        self.assertEqual(f["label"], "Internet Gateways")
        self.assertIsNone(f["required_permission"], "Network timeout must never carry required_permission")
        self.assertIn("Connect timeout on endpoint URL", f["reason"])
        self.assertIn("not a missing IAM permission", f["reason"])

        # Must NOT be marked as MISSING IAM permission
        self.assertEqual(report["permission_checks"]["VPC"]["status"], "UNAVAILABLE")
        self.assertNotEqual(report["permission_checks"]["VPC"]["status"], "MISSING")
        self.assertEqual(report["permission_checks"]["S3"]["status"], "SKIPPED_OPTIONAL")

    def test_generic_exception_read_timeout_and_genuine_access_denied_remain_distinct(self):
        """Generic Exception path classifies Read timeout on endpoint URL as connectivity, while AccessDenied stays IAM."""
        fake_session = MagicMock()
        fake_session.client.return_value = MagicMock()

        def rds_read_timeout(_session, _region):
            raise RuntimeError('Read timeout on endpoint URL: "https://rds.me-central-1.amazonaws.com/"')

        def igw_access_denied(_session, _region):
            raise lambda_handler.ScannerError(
                "An error occurred (UnauthorizedOperation) when calling DescribeInternetGateways: You are not authorized"
            )

        with ExitStack() as stack:
            stack.enter_context(patch("lambda_handler._probe_region_endpoint", return_value=(True, None)))
            stack.enter_context(patch("lambda_handler._probe_service_endpoint", return_value=(True, None)))
            for mod_name, fn_name in TestServiceAwareRegionalFallback.ALL_REGIONAL_PATCHES:
                mod = getattr(lambda_handler, mod_name)
                if mod_name == "rds":
                    stack.enter_context(patch.object(mod, fn_name, side_effect=rds_read_timeout))
                elif mod_name == "internet_gateways":
                    stack.enter_context(patch.object(mod, fn_name, side_effect=igw_access_denied))
                else:
                    stack.enter_context(patch.object(mod, fn_name, return_value=[]))

            _res, _statuses, failures = lambda_handler._scan_region_batch_local(
                fake_session, ["me-central-1"], is_real_boto_session=True, deadline_s=10.0, probe_timeout_s=0.5, max_workers_cap=24
            )

        self.assertEqual(len(failures), 2)
        rds_f = next(f for f in failures if f["service"] == "RDS")
        vpc_f = next(f for f in failures if f["service"] == "VPC")

        self.assertIsNone(rds_f["required_permission"])
        self.assertIn("Read timeout on endpoint URL", rds_f["reason"])
        self.assertIn("not a missing IAM permission", rds_f["reason"])

        self.assertEqual(vpc_f["required_permission"], "ec2:DescribeInternetGateways")
        self.assertIn("UnauthorizedOperation", vpc_f["reason"])
        self.assertNotIn("not a missing IAM permission", vpc_f["reason"])


class TestVpc001CrossServiceDependencyClassification(unittest.TestCase):
    """Regression tests for VPC-001 cross-service dependency classification (Scenarios A-G)."""

    @staticmethod
    def _default_vpc(region: str, vpc_id: str = "vpc-0default12345678") -> dict:
        return {
            "id": vpc_id,
            "name": vpc_id,
            "service": "VPC",
            "type": "VPC",
            "region": region,
            "raw": {
                "vpc_id": vpc_id,
                "is_default": True,
                "cidr_block": "172.31.0.0/16",
                "state": "available",
            },
        }

    @staticmethod
    def _public_ec2(region: str, vpc_id: str = "vpc-0default12345678", inst_id: str = "i-0public12345678") -> dict:
        return {
            "id": inst_id,
            "name": "web-public",
            "service": "EC2",
            "type": "EC2 Instance",
            "region": region,
            "raw": {
                "instance_id": inst_id,
                "state": "running",
                "public_ip": "198.51.100.10",
                "vpc_id": vpc_id,
                "http_tokens": "required",
                "instance_type": "t3.micro",
            },
        }

    def _run_scan(self, regions: list[str], overrides: dict, deadline_s: float = 90.0) -> dict:
        fake_session = MagicMock()
        fake_session.client.return_value = MagicMock()
        with ExitStack() as stack:
            stack.enter_context(patch("lambda_handler._probe_region_endpoint", return_value=(True, None)))
            stack.enter_context(patch("lambda_handler._probe_service_endpoint", return_value=(True, None)))
            stack.enter_context(
                patch(
                    "local_engine.verify_identity",
                    return_value={"account_id": "123456789012", "caller_arn": "arn:aws:iam::123456789012:user/test"},
                )
            )
            stack.enter_context(patch("local_engine.iam.scan_roles", return_value=[]))
            stack.enter_context(patch("local_engine.iam.scan_users", return_value=[]))
            for mod_name, fn_name in TestServiceAwareRegionalFallback.ALL_REGIONAL_PATCHES:
                mod = getattr(lambda_handler, mod_name)
                if mod_name in overrides:
                    stack.enter_context(patch.object(mod, fn_name, side_effect=overrides[mod_name]))
                else:
                    stack.enter_context(patch.object(mod, fn_name, return_value=[]))

            return local_engine.run_local_scan(
                fake_session,
                regions=regions,
                include_s3_checks=False,
                deadline_s=deadline_s,
            )

    def test_scenario_a_connectivity_dependency_failure_sets_null_permission_and_unavailable_vpc(self):
        """Scenario A: EC2/VPC succeed in ap-southeast-6 while RDS times out -> VPC-001 has required_permission=None and VPC is UNAVAILABLE."""
        def vpcs_ok(_session, region):
            return [self._default_vpc(region, "vpc-0ap6default0001")]

        def rds_timeout(_session, region):
            raise lambda_handler.ScannerError(
                f'Connect timeout on endpoint URL: "https://rds.{region}.amazonaws.com/"'
            )

        report = self._run_scan(["ap-southeast-6"], {"vpcs": vpcs_ok, "rds": rds_timeout})

        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertFalse(report["summary"]["health_score_available"])
        self.assertIn("ap-southeast-6", report["coverage"]["regions_failed"])

        failures = report["coverage"]["failures"]
        vpc_failures = [f for f in failures if f["service"] == "VPC"]
        rds_failures = [f for f in failures if f["service"] == "RDS"]
        self.assertEqual(len(rds_failures), 1)
        self.assertEqual(len(vpc_failures), 1)

        vpc_f = vpc_failures[0]
        self.assertEqual(vpc_f["region"], "ap-southeast-6")
        self.assertIn("VPC-001", vpc_f["label"])
        self.assertIsNone(vpc_f["required_permission"], "Connectivity-blocked VPC-001 must have required_permission=None")
        self.assertIn("RDS discovery failed", vpc_f["reason"])
        self.assertIn("Connect timeout on endpoint URL", vpc_f["reason"])
        self.assertIn("not a missing IAM permission", vpc_f["reason"])
        self.assertNotIn("ec2:DescribeVpcs", str(vpc_f["required_permission"]))

        self.assertEqual(report["permission_checks"]["EC2"]["status"], "PASSED")
        self.assertEqual(report["permission_checks"]["RDS"]["status"], "UNAVAILABLE")
        self.assertEqual(report["permission_checks"]["VPC"]["status"], "UNAVAILABLE")
        self.assertNotEqual(report["permission_checks"]["VPC"]["status"], "MISSING")

    def test_scenario_b_genuine_ec2_permission_failures_retain_accurate_ec2_actions(self):
        """Scenario B: Genuine EC2 VPC and EC2 Instance AccessDenied/UnauthorizedOperation retain exact EC2 actions."""
        # B1: Direct ec2:DescribeVpcs UnauthorizedOperation
        def vpcs_denied(_session, _region):
            raise lambda_handler.ScannerError(
                "An error occurred (UnauthorizedOperation) when calling DescribeVpcs: You are not authorized"
            )

        report_b1 = self._run_scan(["us-east-1"], {"vpcs": vpcs_denied})
        self.assertEqual(report_b1["status"], "INCOMPLETE")
        vpc_f1 = next(f for f in report_b1["coverage"]["failures"] if f["service"] == "VPC")
        self.assertEqual(vpc_f1["required_permission"], "ec2:DescribeVpcs")
        self.assertIn("UnauthorizedOperation", vpc_f1["reason"])
        self.assertEqual(report_b1["permission_checks"]["VPC"]["status"], "MISSING")

        # B2: ec2:DescribeVpcs succeeds, ec2:DescribeInstances fails with AccessDenied
        def vpcs_ok(_session, region):
            return [self._default_vpc(region, "vpc-0use1default001")]

        def ec2_denied(_session, _region):
            raise lambda_handler.ScannerError(
                "An error occurred (AccessDenied) when calling DescribeInstances: User is not authorized"
            )

        report_b2 = self._run_scan(["us-east-1"], {"vpcs": vpcs_ok, "ec2": ec2_denied})
        self.assertEqual(report_b2["status"], "INCOMPLETE")
        ec2_f2 = next(f for f in report_b2["coverage"]["failures"] if f["service"] == "EC2")
        vpc_f2 = next(f for f in report_b2["coverage"]["failures"] if f["service"] == "VPC")
        self.assertEqual(ec2_f2["required_permission"], "ec2:DescribeInstances")
        self.assertEqual(vpc_f2["required_permission"], "ec2:DescribeInstances")
        self.assertNotEqual(vpc_f2["required_permission"], "ec2:DescribeVpcs")
        self.assertIn("EC2 discovery failed", vpc_f2["reason"])
        self.assertIn("AccessDenied", vpc_f2["reason"])
        self.assertEqual(report_b2["permission_checks"]["EC2"]["status"], "MISSING")
        self.assertEqual(report_b2["permission_checks"]["VPC"]["status"], "UNAVAILABLE")

    def test_scenario_c_genuine_rds_permission_failure_reports_rds_action_not_describe_vpcs(self):
        """Scenario C: EC2/VPC succeed while RDS fails with AccessDenied -> VPC-001 identifies rds:DescribeDBInstances, never ec2:DescribeVpcs."""
        def vpcs_ok(_session, region):
            return [self._default_vpc(region, "vpc-0ap6default0002")]

        def rds_denied(_session, _region):
            raise lambda_handler.ScannerError(
                "An error occurred (AccessDenied) when calling DescribeDBInstances: User is not authorized"
            )

        report = self._run_scan(["ap-southeast-6"], {"vpcs": vpcs_ok, "rds": rds_denied})

        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertFalse(report["summary"]["health_score_available"])
        rds_f = next(f for f in report["coverage"]["failures"] if f["service"] == "RDS")
        vpc_f = next(f for f in report["coverage"]["failures"] if f["service"] == "VPC")

        self.assertEqual(rds_f["required_permission"], "rds:DescribeDBInstances")
        self.assertEqual(vpc_f["required_permission"], "rds:DescribeDBInstances")
        self.assertNotEqual(vpc_f["required_permission"], "ec2:DescribeVpcs")
        self.assertIn("RDS discovery failed", vpc_f["reason"])
        self.assertIn("AccessDenied", vpc_f["reason"])
        self.assertEqual(report["permission_checks"]["RDS"]["status"], "MISSING")
        self.assertEqual(report["permission_checks"]["EC2"]["status"], "PASSED")
        self.assertEqual(report["permission_checks"]["VPC"]["status"], "UNAVAILABLE")

    def test_scenario_d_scanner_time_budget_failure_does_not_invent_iam_permission(self):
        """Scenario D: RDS exceeding scanner time budget leaves VPC-001 required_permission=None and VPC UNAVAILABLE."""
        release_rds = threading.Event()

        def vpcs_ok(_session, region):
            return [self._default_vpc(region, "vpc-0ap6budget0001")]

        def rds_exceeds_budget(_session, _region):
            release_rds.wait(timeout=3.0)
            return []

        try:
            report = self._run_scan(
                ["ap-southeast-6"],
                {"vpcs": vpcs_ok, "rds": rds_exceeds_budget},
                deadline_s=0.1,
            )
        finally:
            release_rds.set()

        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertFalse(report["summary"]["health_score_available"])
        vpc_f = next(f for f in report["coverage"]["failures"] if f["service"] == "VPC")
        self.assertEqual(vpc_f["region"], "ap-southeast-6")
        self.assertIn("VPC-001", vpc_f["label"])
        self.assertIsNone(
            vpc_f["required_permission"],
            "Time-budget exhaustion must not attach rds:DescribeDBInstances or any IAM action to VPC-001",
        )
        self.assertIn("RDS discovery failed", vpc_f["reason"])
        self.assertIn("Collector exceeded scan time budget", vpc_f["reason"])
        self.assertEqual(report["permission_checks"]["EC2"]["status"], "PASSED")
        self.assertEqual(report["permission_checks"]["VPC"]["status"], "UNAVAILABLE")

    def test_scenario_e_throttling_and_service_errors_do_not_invent_iam_permission(self):
        """Scenario E: ThrottlingException, RequestLimitExceeded, and unexpected service errors leave VPC-001 required_permission=None."""
        def vpcs_ok(_session, region):
            return [self._default_vpc(region, f"vpc-0{region.replace('-', '')}throt")]

        non_auth_errors = [
            "An error occurred (ThrottlingException) when calling DescribeDBInstances: Rate exceeded",
            "An error occurred (RequestLimitExceeded) when calling DescribeDBInstances: Request limit exceeded",
            "An error occurred (ServiceUnavailable) when calling DescribeDBInstances: Service is temporarily unavailable",
            "Unexpected upstream collector failure: internal error 500",
        ]
        for err_msg in non_auth_errors:
            with self.subTest(error=err_msg):
                def rds_non_auth(_session, _region, msg=err_msg):
                    raise lambda_handler.ScannerError(msg)

                report = self._run_scan(["ap-southeast-6"], {"vpcs": vpcs_ok, "rds": rds_non_auth})
                self.assertEqual(report["status"], "INCOMPLETE")
                vpc_f = next(f for f in report["coverage"]["failures"] if f["service"] == "VPC")
                self.assertIsNone(
                    vpc_f["required_permission"],
                    f"Non-authorization error {err_msg!r} must not invent an IAM permission on VPC-001",
                )
                self.assertIn("RDS discovery failed", vpc_f["reason"])
                self.assertIn(err_msg, vpc_f["reason"])
                self.assertEqual(report["permission_checks"]["EC2"]["status"], "PASSED")
                self.assertEqual(report["permission_checks"]["VPC"]["status"], "UNAVAILABLE")

    def test_scenario_f_mixed_auth_and_non_auth_failures_preserve_only_genuine_denied_action(self):
        """Scenario F: Mixed AccessDenied + connectivity/throttling/time-budget failures attribute only genuine denied actions."""
        def vpcs_both(_session, region):
            return [self._default_vpc(region, f"vpc-0{region.replace('-', '')}")]

        def rds_mixed(_session, region):
            if region == "ap-southeast-6":
                raise lambda_handler.ScannerError(
                    'Connect timeout on endpoint URL: "https://rds.ap-southeast-6.amazonaws.com/"'
                )
            raise lambda_handler.ScannerError(
                "An error occurred (AccessDenied) when calling DescribeDBInstances: Explicit deny"
            )

        # F1: Cross-region mixed (ap-southeast-6 RDS timeout + us-east-1 RDS AccessDenied)
        report_cross = self._run_scan(["ap-southeast-6", "us-east-1"], {"vpcs": vpcs_both, "rds": rds_mixed})
        self.assertEqual(report_cross["status"], "INCOMPLETE")
        vpc_ap6 = next(f for f in report_cross["coverage"]["failures"] if f["service"] == "VPC" and f["region"] == "ap-southeast-6")
        vpc_use1 = next(f for f in report_cross["coverage"]["failures"] if f["service"] == "VPC" and f["region"] == "us-east-1")
        self.assertIsNone(vpc_ap6["required_permission"], "Connectivity-only region must keep required_permission=None")
        self.assertIn("Connect timeout on endpoint URL", vpc_ap6["reason"])
        self.assertEqual(vpc_use1["required_permission"], "rds:DescribeDBInstances")
        self.assertIn("AccessDenied", vpc_use1["reason"])
        self.assertEqual(report_cross["permission_checks"]["RDS"]["status"], "MISSING")
        self.assertIn("AccessDenied", report_cross["permission_checks"]["RDS"]["message"])
        self.assertEqual(report_cross["permission_checks"]["VPC"]["status"], "UNAVAILABLE")

        # F2: Same-region mixed (ap-southeast-6 RDS timeout + EC2 AccessDenied)
        def ec2_denied_ap6(_session, _region):
            raise lambda_handler.ScannerError(
                "An error occurred (AccessDenied) when calling DescribeInstances: Not authorized"
            )

        report_same_conn = self._run_scan(
            ["ap-southeast-6"],
            {"vpcs": vpcs_both, "rds": rds_mixed, "ec2": ec2_denied_ap6},
        )
        vpc_same_conn = next(f for f in report_same_conn["coverage"]["failures"] if f["service"] == "VPC")
        self.assertEqual(vpc_same_conn["required_permission"], "ec2:DescribeInstances")
        self.assertNotIn("rds:DescribeDBInstances", vpc_same_conn["required_permission"])
        self.assertNotIn("ec2:DescribeVpcs", vpc_same_conn["required_permission"])
        self.assertIn("EC2:", vpc_same_conn["reason"])
        self.assertIn("AccessDenied", vpc_same_conn["reason"])
        self.assertIn("RDS:", vpc_same_conn["reason"])
        self.assertIn("Connect timeout on endpoint URL", vpc_same_conn["reason"])
        self.assertEqual(report_same_conn["permission_checks"]["EC2"]["status"], "MISSING")
        self.assertEqual(report_same_conn["permission_checks"]["RDS"]["status"], "UNAVAILABLE")
        self.assertEqual(report_same_conn["permission_checks"]["VPC"]["status"], "UNAVAILABLE")

        # F3: Same-region mixed (EC2 AccessDenied + RDS ThrottlingException)
        def rds_throttled(_session, _region):
            raise lambda_handler.ScannerError(
                "An error occurred (ThrottlingException) when calling DescribeDBInstances: Rate exceeded"
            )

        report_same_throttle = self._run_scan(
            ["ap-southeast-6"],
            {"vpcs": vpcs_both, "rds": rds_throttled, "ec2": ec2_denied_ap6},
        )
        vpc_same_throttle = next(f for f in report_same_throttle["coverage"]["failures"] if f["service"] == "VPC")
        self.assertEqual(vpc_same_throttle["required_permission"], "ec2:DescribeInstances")
        self.assertNotIn("rds:DescribeDBInstances", vpc_same_throttle["required_permission"])
        self.assertIn("EC2:", vpc_same_throttle["reason"])
        self.assertIn("AccessDenied", vpc_same_throttle["reason"])
        self.assertIn("RDS:", vpc_same_throttle["reason"])
        self.assertIn("ThrottlingException", vpc_same_throttle["reason"])
        self.assertEqual(report_same_throttle["permission_checks"]["EC2"]["status"], "MISSING")
        self.assertEqual(report_same_throttle["permission_checks"]["VPC"]["status"], "UNAVAILABLE")

        # F4: Own VPC AccessDenied in us-east-1 + VPC-001 connectivity timeout in ap-southeast-6 -> VPC stays MISSING
        def vpcs_mixed(_session, region):
            if region == "us-east-1":
                raise lambda_handler.ScannerError(
                    "An error occurred (AccessDenied) when calling DescribeVpcs: Denied by SCP"
                )
            return [self._default_vpc(region, "vpc-0ap6mixed0001")]

        def rds_timeout_ap6(_session, region):
            if region == "ap-southeast-6":
                raise lambda_handler.ScannerError(
                    'Connect timeout on endpoint URL: "https://rds.ap-southeast-6.amazonaws.com/"'
                )
            return []

        report_own = self._run_scan(["ap-southeast-6", "us-east-1"], {"vpcs": vpcs_mixed, "rds": rds_timeout_ap6})
        self.assertEqual(report_own["permission_checks"]["VPC"]["status"], "MISSING")
        self.assertIn("AccessDenied", report_own["permission_checks"]["VPC"]["message"])

    def test_scenario_g_both_dependencies_succeed_evaluates_vpc001_normally(self):
        """Scenario G: When EC2 and RDS succeed, VPC-001 passes on empty default VPC and flags exposed workloads."""
        # Empty default VPC -> PASSED
        report_clean = self._run_scan(
            ["us-east-1"],
            {"vpcs": lambda _s, r: [self._default_vpc(r, "vpc-0clean12345678")]},
        )
        self.assertEqual(report_clean["status"], "COMPLETE")
        self.assertTrue(report_clean["summary"]["health_score_available"])
        self.assertEqual(report_clean["coverage"]["failures"], [])
        vpc_res = report_clean["resources"]["vpcs"][0]
        self.assertEqual(vpc_res["status"], "HEALTHY")
        self.assertEqual(vpc_res["assessment"]["checks"][0]["status"], "PASSED")

        # Default VPC hosting a public EC2 instance -> WARNING (VPC-001 VIOLATED)
        report_exposed = self._run_scan(
            ["us-east-1"],
            {
                "vpcs": lambda _s, r: [self._default_vpc(r, "vpc-0exposed123456")],
                "ec2": lambda _s, r: [self._public_ec2(r, "vpc-0exposed123456")],
            },
        )
        self.assertEqual(report_exposed["status"], "COMPLETE")
        self.assertTrue(report_exposed["summary"]["health_score_available"])
        vpc_exp = report_exposed["resources"]["vpcs"][0]
        self.assertEqual(vpc_exp["status"], "WARNING")
        self.assertEqual(vpc_exp["issues"][0]["rule_id"], "VPC-001")

    def test_resolve_check_failure_permission_requires_explicit_auth_denial_patterns(self):
        """Direct unit check: _resolve_check_failure_permission propagates IAM actions only for explicit auth denials."""
        auth_messages = [
            "An error occurred (AccessDenied) when calling DescribeDBInstances",
            "An error occurred (AccessDeniedException) when calling DescribeDBInstances",
            "An error occurred (UnauthorizedOperation) when calling DescribeInstances",
            "An error occurred (UnauthorizedException) when calling DescribeDBInstances",
            "User is not authorized to perform: rds:DescribeDBInstances",
            "Denied with an explicit deny in an identity-based policy",
            "An error occurred (AuthFailure) when calling DescribeInstances",
            "Access denied for rds:DescribeDBInstances",
        ]
        for msg in auth_messages:
            with self.subTest(auth_message=msg):
                perm = lambda_handler._resolve_check_failure_permission(
                    "VPC-001",
                    "vpcs",
                    "us-east-1",
                    f"Could not verify public workloads in default VPC because RDS discovery failed in us-east-1: {msg}",
                    scanner_statuses=[
                        {"key": "rds_instances", "region": "us-east-1", "status": "FAILED", "reason": msg}
                    ],
                    coverage_failures=[
                        {
                            "service": "RDS",
                            "label": "RDS Databases",
                            "region": "us-east-1",
                            "reason": msg,
                            "required_permission": "rds:DescribeDBInstances",
                        }
                    ],
                )
                self.assertEqual(perm, "rds:DescribeDBInstances")

        non_auth_messages = [
            "Collector exceeded scan time budget",
            "An error occurred (ThrottlingException) when calling DescribeDBInstances: Rate exceeded",
            "An error occurred (RequestLimitExceeded) when calling DescribeInstances",
            "An error occurred (ServiceUnavailable) when calling DescribeDBInstances",
            "An error occurred (InternalError) when calling DescribeDBInstances",
            "Unexpected runtime error",
            "",
        ]
        for msg in non_auth_messages:
            with self.subTest(non_auth_message=msg):
                perm_from_failures = lambda_handler._resolve_check_failure_permission(
                    "VPC-001",
                    "vpcs",
                    "us-east-1",
                    f"Could not verify public workloads in default VPC because RDS discovery failed in us-east-1: {msg}",
                    scanner_statuses=[
                        {"key": "rds_instances", "region": "us-east-1", "status": "FAILED", "reason": msg}
                    ],
                    coverage_failures=[
                        {
                            "service": "RDS",
                            "label": "RDS Databases",
                            "region": "us-east-1",
                            "reason": msg,
                            "required_permission": "rds:DescribeDBInstances",
                        }
                    ],
                )
                self.assertIsNone(perm_from_failures)

                # Also verify scanner_statuses-only path (no coverage_failures entry) never invents IAM permission
                perm_from_statuses = lambda_handler._resolve_check_failure_permission(
                    "VPC-001",
                    "vpcs",
                    "us-east-1",
                    f"Could not verify public workloads in default VPC because RDS discovery failed in us-east-1: {msg}",
                    scanner_statuses=[
                        {"key": "rds_instances", "region": "us-east-1", "status": "TIMED_OUT", "reason": msg}
                    ],
                    coverage_failures=[],
                )
                self.assertIsNone(perm_from_statuses)


class TestDoctorScopeExplanation(unittest.TestCase):
    def test_doctor_output_distinguishes_probe_region_from_full_enabled_regions(self):
        """Scenario 14: Doctor CLI output explicitly explains single probe region vs all enabled regions."""
        fake_result = {
            "status": "OK",
            "account_id": "123456789012",
            "caller_arn": "arn:aws:iam::123456789012:user/tester",
            "admin_name_heuristic": False,
            "probe_region": "us-east-1",
            "enabled_regions": [f"region-{i}" for i in range(32)],
            "region_discovery": {"mode": "auto_discovered", "status": "COMPLETE", "count": 32},
            "include_s3_checks": False,
            "permission_checks": {
                "EC2": {"status": "PASSED", "passed_count": 4, "total_actions": 4, "actions": []},
                "IAM": {"status": "PASSED", "passed_count": 7, "total_actions": 7, "actions": []},
            },
            "missing_services": [],
            "unavailable_services": [],
            "untested_actions": [],
            "summary": {
                "total_actions": 35,
                "passed": 29,
                "missing": 0,
                "unavailable": 0,
                "not_tested": 0,
                "skipped_optional": 6,
            },
        }
        args = SimpleNamespace(
            profile=None,
            role_arn=None,
            external_id=None,
            include_s3_checks=False,
            confirm_s3_request_costs=False,
            allow_root=False,
            json=False,
        )
        buf = io.StringIO()
        with patch("aws_clarity_cli.create_local_session", return_value=MagicMock()), \
             patch("aws_clarity_cli.run_doctor", return_value=fake_result), \
             redirect_stdout(buf):
            rc = aws_clarity_cli.cmd_doctor(args)

        out = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("Permissions were probed in us-east-1 (plus global IAM)", out)
        self.assertIn("all 32 enabled regions", out)
        self.assertIn("regional endpoint availability", out)


if __name__ == "__main__":
    unittest.main()
