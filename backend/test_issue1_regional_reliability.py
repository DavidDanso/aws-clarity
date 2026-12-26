"""Regression tests for Issue 1 — Regional Scan Reliability.

Verifies the four approved maintenance changes:
A. Regional and probe worker concurrency cap reduced from 24 to 12.
B. Fair round-robin interleaving of regional collector tasks across regions.
C. Deterministic region-scaled scan deadline: max(90, min(180, 30 + 4.5 * N)).
D. Separate classification and reporting of timeout/failure categories
   (time-budget expiration, endpoint connect timeout, preflight connectivity,
   permission denial, AWS throttling, and other collection errors).
"""

import concurrent.futures
import os
import sys
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from botocore.exceptions import ClientError

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import lambda_handler
import local_engine


def _pag(pages):
    p = MagicMock()
    p.paginate.return_value = pages
    return p


def _make_mock_session(regions=("us-east-1", "eu-west-1")):
    sess = MagicMock()
    ec2 = MagicMock()
    ec2.describe_regions.return_value = {
        "Regions": [{"RegionName": r} for r in regions]
    }
    ec2.get_paginator.side_effect = lambda _op: _pag([])

    iam = MagicMock()
    iam.get_paginator.side_effect = lambda _op: _pag([])

    sts = MagicMock()
    sts.get_caller_identity.return_value = {
        "Account": "123456789012",
        "Arn": "arn:aws:sts::123456789012:assumed-role/ReadOnly/test",
        "UserId": "AROA123:test",
    }

    generic = MagicMock()
    generic.get_paginator.side_effect = lambda _op: _pag([])
    generic.list_tables.return_value = {"TableNames": []}
    generic.describe_trails.return_value = {"trailList": []}

    clients = {"ec2": ec2, "iam": iam, "sts": sts}

    def _client(service_name, region_name=None, config=None, **kwargs):
        return clients.get(service_name, generic)

    sess.client.side_effect = _client
    return sess


class TestIssue1RegionalScanReliability(unittest.TestCase):
    def test_a_local_regional_worker_cap_is_12(self):
        """Local scan must pass max_workers_cap=12 (reduced from 24) to regional batch runner."""
        self.assertEqual(getattr(local_engine, "LOCAL_REGIONAL_MAX_WORKERS", None), 12)

        sess = _make_mock_session(regions=("us-east-1", "eu-west-1"))
        captured_kwargs = {}
        orig_batch = local_engine._scan_region_batch_local

        def _spy_batch(*args, **kwargs):
            captured_kwargs.update(kwargs)
            return orig_batch(*args, **kwargs)

        with patch("local_engine._scan_region_batch_local", side_effect=_spy_batch):
            local_engine.run_local_scan(sess, regions="all", include_s3_checks=False)

        self.assertEqual(captured_kwargs.get("max_workers_cap"), 12)

    def test_a_probe_and_collector_executors_respect_cap_12(self):
        """Both probe and collector ThreadPoolExecutors in run_local_scan must never exceed 12 workers."""
        import boto3

        real_sess = boto3.Session(
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
            region_name="us-east-1",
        )
        regions = [f"us-test-{i}" for i in range(20)]
        observed_max_workers = []
        orig_tpe = concurrent.futures.ThreadPoolExecutor

        def _recording_tpe(*args, **kwargs):
            mw = kwargs.get("max_workers") if "max_workers" in kwargs else (args[0] if args else None)
            observed_max_workers.append(mw)
            return orig_tpe(*args, **kwargs)

        with patch("local_engine.verify_identity", return_value={
                 "account_id": "123456789012",
                 "caller_arn": "arn:aws:sts::123456789012:assumed-role/RO/t",
                 "user_id": "A:t",
             }), \
             patch("local_engine.discover_enabled_regions", return_value=(
                 regions, {"mode": "auto_discovered", "status": "COMPLETE", "count": len(regions)}
             )), \
             patch("lambda_handler.concurrent.futures.ThreadPoolExecutor", side_effect=_recording_tpe), \
             patch("lambda_handler._probe_region_endpoint", return_value=(True, None)), \
             patch("scanner.iam.scan_roles", return_value=[]), \
             patch("scanner.iam.scan_users", return_value=[]), \
             patch("lambda_handler._get_regional_scanners", return_value={
                 "ec2_instances": lambda _s, _r: [],
                 "vpcs": lambda _s, _r: [],
             }):
            local_engine.run_local_scan(real_sess, regions="all", include_s3_checks=False)

        self.assertTrue(observed_max_workers, "Expected ThreadPoolExecutor invocations")
        self.assertTrue(
            all(mw is not None and mw <= 12 for mw in observed_max_workers),
            f"Observed max_workers exceeded 12: {observed_max_workers}",
        )

    def test_b_regional_tasks_are_interleaved_round_robin(self):
        """Tasks must be submitted round-robin across regions instead of 14-at-a-time per region."""
        submission_order = []
        orig_submit = concurrent.futures.ThreadPoolExecutor.submit

        def _spy_submit(self_exec, fn, *args, **kwargs):
            if len(args) >= 2 and isinstance(args[1], str):
                submission_order.append((args[1], getattr(fn, "__name__", str(fn))))
            return orig_submit(self_exec, fn, *args, **kwargs)

        def col_a(_s, _r):
            return []

        def col_b(_s, _r):
            return []

        def col_c(_s, _r):
            return []

        sess = MagicMock()
        regions = ["reg-1", "reg-2", "reg-3"]
        with patch.object(concurrent.futures.ThreadPoolExecutor, "submit", _spy_submit), \
             patch("lambda_handler._get_regional_scanners", return_value={
                 "ec2_instances": col_a,
                 "vpcs": col_b,
                 "rds_instances": col_c,
             }):
            lambda_handler._scan_region_batch_local(
                sess, regions, is_real_boto_session=False, deadline_s=10.0, max_workers_cap=12
            )

        # First 3 submitted tasks must cover all 3 distinct regions (round 0 of round-robin)
        self.assertEqual(len(submission_order), 9)
        first_round_regions = [reg for reg, _ in submission_order[:3]]
        self.assertEqual(first_round_regions, ["reg-1", "reg-2", "reg-3"])

    def test_b_slow_region_does_not_monopolize_workers(self):
        """A slow region with many collectors must not prevent fast regions from completing."""
        release_slow = threading.Event()
        fast_completed = threading.Event()
        fast_done_count = 0
        lock = threading.Lock()

        def make_collector(name):
            def _run(_sess, region):
                nonlocal fast_done_count
                if region == "slow-region":
                    release_slow.wait(timeout=3.0)
                    return []
                with lock:
                    fast_done_count += 1
                    if fast_done_count == 6:
                        fast_completed.set()
                return []
            _run.__name__ = name
            return _run

        scanners = {
            k: make_collector(k)
            for k in (
                "ec2_instances",
                "elastic_ips",
                "security_groups",
                "vpcs",
                "internet_gateways",
                "nat_gateways",
            )
        }
        # Cap workers at 4 with 2 regions (6 tasks each = 12 tasks).
        # Under old sequential per-region submission, slow-region grabs all 4 workers and
        # fast-region finishes 0 tasks until slow-region unblocks.
        # Under round-robin, fast-region immediately gets workers and finishes all 6 tasks
        # while slow-region is still blocked!
        sess = MagicMock()
        finished_while_slow_blocked = {"value": False}

        def _watcher():
            finished_while_slow_blocked["value"] = fast_completed.wait(timeout=1.0)
            release_slow.set()

        t = threading.Thread(target=_watcher, daemon=True)
        t.start()

        with patch("lambda_handler._get_regional_scanners", return_value=scanners):
            lambda_handler._scan_region_batch_local(
                sess,
                ["slow-region", "fast-region"],
                is_real_boto_session=False,
                deadline_s=5.0,
                max_workers_cap=4,
            )

        t.join(timeout=2.0)
        self.assertTrue(
            finished_while_slow_blocked["value"],
            "Fast region was starved by slow-region monopolizing worker threads",
        )

    def test_c_region_scaled_deadline_formula_and_bounds(self):
        """Deadline must follow max(90, min(180, 30 + 4.5 * N)) deterministically."""
        fn = getattr(local_engine, "compute_local_scan_deadline", None)
        self.assertIsNotNone(fn, "local_engine.compute_local_scan_deadline must exist")

        # Lower bound cases
        self.assertEqual(fn(0), 90.0)
        self.assertEqual(fn(1), 90.0)
        self.assertEqual(fn(13), 90.0)
        # Linear region-scaled cases
        self.assertEqual(fn(14), 93.0)
        self.assertEqual(fn(15), 97.5)
        self.assertEqual(fn(20), 120.0)
        self.assertEqual(fn(32), 174.0)
        # Upper bound cases
        self.assertEqual(fn(34), 180.0)
        self.assertEqual(fn(50), 180.0)

        # Invariant across range
        for n in range(0, 60):
            val = fn(n)
            self.assertGreaterEqual(val, 90.0)
            self.assertLessEqual(val, 180.0)
            self.assertEqual(val, fn(n), "Deadline calculation must be deterministic")

    def test_c_run_local_scan_uses_scaled_deadline_for_selected_regions(self):
        """run_local_scan() must compute deadline from actual region count when deadline_s is omitted."""
        regions_32 = [f"us-reg-{i}" for i in range(32)]
        sess_32 = _make_mock_session(regions=regions_32)
        captured_32 = {}
        orig_batch = local_engine._scan_region_batch_local

        def _spy_32(*args, **kwargs):
            captured_32.update(kwargs)
            return orig_batch(*args, **kwargs)

        with patch("local_engine._scan_region_batch_local", side_effect=_spy_32), \
             patch("lambda_handler._get_regional_scanners", return_value={"vpcs": lambda _s, _r: []}):
            local_engine.run_local_scan(sess_32, regions="all", include_s3_checks=False)

        self.assertEqual(captured_32.get("deadline_s"), 174.0)

        sess_1 = _make_mock_session(regions=("us-east-1",))
        captured_1 = {}

        def _spy_1(*args, **kwargs):
            captured_1.update(kwargs)
            return orig_batch(*args, **kwargs)

        with patch("local_engine._scan_region_batch_local", side_effect=_spy_1), \
             patch("lambda_handler._get_regional_scanners", return_value={"vpcs": lambda _s, _r: []}):
            local_engine.run_local_scan(sess_1, regions=["us-east-1"], include_s3_checks=False)

        self.assertEqual(captured_1.get("deadline_s"), 90.0)

    def test_d_failure_categories_reported_separately_and_accurately(self):
        """Timeout, endpoint timeout, preflight unreachable, permission denial, throttling, and other errors must be distinct."""
        classify = getattr(lambda_handler, "classify_coverage_failure", None)
        self.assertIsNotNone(classify, "lambda_handler.classify_coverage_failure must exist")

        self.assertEqual(
            classify("Collector exceeded scan time budget", status="TIMED_OUT"),
            "TIME_BUDGET_EXCEEDED",
        )
        self.assertEqual(
            classify(
                'Region us-west-1: endpoint connectivity could not be established (Connect timeout on endpoint URL: "https://ec2.us-west-1.amazonaws.com/"; not a missing IAM permission)'
            ),
            "ENDPOINT_CONNECT_TIMEOUT",
        )
        self.assertEqual(
            classify(
                "Region me-south-1: endpoint connectivity could not be established (AWS regional endpoint ec2.me-south-1.amazonaws.com unreachable (connect timed out after 4.0s across 2 attempts); not a missing IAM permission)"
            ),
            "PREFLIGHT_UNREACHABLE",
        )
        self.assertEqual(
            classify("An error occurred (AccessDenied) when calling DescribeDBInstances: Not authorized"),
            "PERMISSION_DENIED",
        )
        self.assertEqual(
            classify("An error occurred (ThrottlingException) when calling DescribeDBInstances: Rate exceeded"),
            "THROTTLING",
        )
        self.assertEqual(
            classify("An error occurred (InternalError) when calling ListFunctions: HTTP 500"),
            "COLLECTION_ERROR",
        )

    def test_d_mixed_failures_in_scan_preserve_schema_and_separate_categories(self):
        """A scan with time-budget, connect-timeout, permission, and throttling failures separates all categories cleanly."""
        sess = _make_mock_session(regions=("us-east-1", "us-west-1", "eu-west-1", "ap-south-1"))
        release_budget = threading.Event()

        def _vpc_scanner(_s, region):
            if region == "us-east-1":
                raise ClientError(
                    {"Error": {"Code": "AccessDenied", "Message": "User is not authorized"}},
                    "DescribeVpcs",
                )
            if region == "us-west-1":
                raise RuntimeError('Connect timeout on endpoint URL: "https://ec2.us-west-1.amazonaws.com/"')
            if region == "eu-west-1":
                raise ClientError(
                    {"Error": {"Code": "ThrottlingException", "Message": "Rate exceeded"}},
                    "DescribeVpcs",
                )
            if region == "ap-south-1":
                release_budget.wait(timeout=3.0)
                return []
            return []

        try:
            with patch("lambda_handler._get_regional_scanners", return_value={"vpcs": _vpc_scanner}):
                report = local_engine.run_local_scan(
                    sess, regions="all", include_s3_checks=False, deadline_s=0.35
                )
        finally:
            release_budget.set()

        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertFalse(report["summary"]["health_score_available"])
        self.assertEqual(report["schema_version"], "aws-clarity-report/v1")

        by_region = {f["region"]: f for f in report["coverage"]["failures"] if f["service"] == "VPC"}
        self.assertEqual(by_region["us-east-1"].get("category"), "PERMISSION_DENIED")
        self.assertIsNotNone(by_region["us-east-1"]["required_permission"])

        self.assertEqual(by_region["us-west-1"].get("category"), "ENDPOINT_CONNECT_TIMEOUT")
        self.assertIsNone(by_region["us-west-1"]["required_permission"])

        self.assertEqual(by_region["eu-west-1"].get("category"), "THROTTLING")
        self.assertIsNone(by_region["eu-west-1"]["required_permission"])

        self.assertEqual(by_region["ap-south-1"].get("category"), "TIME_BUDGET_EXCEEDED")
        self.assertIsNone(by_region["ap-south-1"]["required_permission"])

        failure_summary = report["coverage"].get("failure_summary")
        self.assertIsInstance(failure_summary, dict)
        counts = failure_summary.get("counts_by_category", {})
        self.assertEqual(counts.get("PERMISSION_DENIED"), 1)
        self.assertEqual(counts.get("ENDPOINT_CONNECT_TIMEOUT"), 1)
        self.assertEqual(counts.get("THROTTLING"), 1)
        self.assertEqual(counts.get("TIME_BUDGET_EXCEEDED"), 1)
        self.assertEqual(failure_summary.get("regions_timed_out"), ["ap-south-1"])

        # Unavailable/failed regions stay in regions_failed (never healthy)
        self.assertEqual(
            set(report["coverage"]["regions_failed"]),
            {"us-east-1", "us-west-1", "eu-west-1", "ap-south-1"},
        )

    def test_e_expired_deadline_before_dispatch_submits_zero_collectors(self):
        """If preflight already exhausted deadline_s, zero AWS collector tasks may be submitted
        and all unsubmitted collectors must be accounted for as TIMED_OUT / TIME_BUDGET_EXCEEDED."""
        import boto3

        real_sess = boto3.Session(
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
            region_name="us-east-1",
        )
        collector_calls = []

        def _slow_probe(_reg, _timeout=1.0):
            time.sleep(0.15)
            return True, None

        def _spy_collector(_s, reg):
            collector_calls.append(reg)
            return []

        with patch("lambda_handler._probe_region_endpoint", side_effect=_slow_probe), \
             patch("lambda_handler._get_regional_scanners", return_value={
                 "ec2_instances": _spy_collector,
                 "vpcs": _spy_collector,
             }):
            _res, statuses, failures = lambda_handler._scan_region_batch_local(
                real_sess,
                ["us-east-1", "eu-west-1"],
                is_real_boto_session=True,
                deadline_s=0.05,
                probe_timeout_s=0.5,
                max_workers_cap=12,
            )

        self.assertEqual(
            collector_calls,
            [],
            f"Must not submit new AWS collector work after deadline expired; submitted: {collector_calls}",
        )
        self.assertEqual(len(statuses), 4)
        self.assertTrue(all(s["status"] == "TIMED_OUT" for s in statuses))
        self.assertEqual(len(failures), 4)
        self.assertTrue(all(f["category"] == "TIME_BUDGET_EXCEEDED" for f in failures))

    def test_e_keyboard_interrupt_cancels_futures_non_blocking(self):
        """Ctrl-C (KeyboardInterrupt) inside regional wait must call shutdown(wait=False, cancel_futures=True)."""
        shutdown_calls = []
        orig_shutdown = concurrent.futures.ThreadPoolExecutor.shutdown

        def _spy_shutdown(self_exec, wait=True, *, cancel_futures=False):
            shutdown_calls.append((wait, cancel_futures))
            return orig_shutdown(self_exec, wait=False, cancel_futures=True)

        sess = MagicMock()
        with patch.object(concurrent.futures.ThreadPoolExecutor, "shutdown", _spy_shutdown), \
             patch("lambda_handler.concurrent.futures.wait", side_effect=KeyboardInterrupt("Ctrl-C")), \
             patch("lambda_handler._get_regional_scanners", return_value={"vpcs": lambda _s, _r: []}):
            with self.assertRaises(KeyboardInterrupt):
                lambda_handler._scan_region_batch_local(
                    sess, ["us-east-1"], is_real_boto_session=False, deadline_s=10.0, max_workers_cap=4
                )

        self.assertTrue(shutdown_calls, "Expected executor.shutdown() to be called")
        self.assertEqual(
            shutdown_calls[-1],
            (False, True),
            f"KeyboardInterrupt must use non-blocking cancel shutdown, got {shutdown_calls}",
        )

    def test_e_unexpected_exception_in_regional_batch_cancels_global_executor_non_blocking(self):
        """Unexpected exception during regional scan must shut down global_executor with wait=False, cancel_futures=True."""
        shutdown_calls = []
        orig_shutdown = concurrent.futures.ThreadPoolExecutor.shutdown

        def _spy_shutdown(self_exec, wait=True, *, cancel_futures=False):
            shutdown_calls.append((wait, cancel_futures))
            return orig_shutdown(self_exec, wait=False, cancel_futures=True)

        sess = _make_mock_session(regions=("us-east-1",))
        with patch.object(concurrent.futures.ThreadPoolExecutor, "shutdown", _spy_shutdown), \
             patch("local_engine._scan_region_batch_local", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                local_engine.run_local_scan(sess, regions=["us-east-1"], include_s3_checks=False)

        self.assertTrue(shutdown_calls, "Expected global_executor.shutdown() to be called")
        self.assertEqual(
            shutdown_calls[-1],
            (False, True),
            f"Unexpected exception must cancel global futures non-blocking, got {shutdown_calls}",
        )


if __name__ == "__main__":
    unittest.main()
