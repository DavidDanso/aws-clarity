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
                "total_actions": 34,
                "passed": 28,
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
