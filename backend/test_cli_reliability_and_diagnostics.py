"""Stage 4B.2 (PR #8) Regression Tests: CLI Network Reliability, Doctor Audit Matrix,
MFA AssumeRole Diagnostics, and Botocore Retry Behavior.
"""

import io
import json
import os
import socket
import sys
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from botocore.exceptions import (
    ClientError,
    ConnectTimeoutError,
    EndpointConnectionError,
    NoCredentialsError,
    ProxyConnectionError,
    ReadTimeoutError,
    SSLError as BotocoreSSLError,
    TokenRetrievalError,
)
from botocore.retries.standard import RetryContext, StandardRetryConditions
import botocore.session

BACKEND_DIR = Path(__file__).resolve().parent
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import api_guard  # noqa: E402
import aws_clarity_cli  # noqa: E402
import lambda_handler  # noqa: E402
import local_engine  # noqa: E402
import utils  # noqa: E402
from exceptions import AssumeRoleError  # noqa: E402


def _make_full_mock_session(
    *,
    with_resources: bool = True,
    deny_ops: dict[tuple[str, str], str] | None = None,
    benign_s3_not_configured: bool = False,
):
    """Build a deterministic mock boto3 session covering all 10 services and 35 actions."""
    deny_ops = deny_ops or {}
    call_log: list[tuple[str, str, dict]] = []

    def _maybe_raise(svc: str, method: str, kwargs: dict):
        call_log.append((svc, method, dict(kwargs)))
        spec = deny_ops.get((svc, method))
        if spec:
            if isinstance(spec, Exception):
                raise spec
            raise ClientError(
                {"Error": {"Code": spec, "Message": f"Simulated {spec} on {svc}.{method}"}},
                method,
            )

    sts = MagicMock()
    sts.get_caller_identity.side_effect = lambda **kw: (
        _maybe_raise("sts", "get_caller_identity", kw)
        or {
            "Account": "123456789012",
            "Arn": "arn:aws:sts::123456789012:assumed-role/AWSClarityLocalReadOnlyRole/tester",
            "UserId": "AROAEXAMPLE:tester",
        }
    )

    ec2 = MagicMock()
    ec2.describe_regions.side_effect = lambda **kw: (
        _maybe_raise("ec2", "describe_regions", kw)
        or {"Regions": [{"RegionName": "us-east-1"}]}
    )
    ec2.describe_instances.side_effect = lambda **kw: (
        _maybe_raise("ec2", "describe_instances", kw) or {"Reservations": []}
    )
    ec2.describe_addresses.side_effect = lambda **kw: (
        _maybe_raise("ec2", "describe_addresses", kw) or {"Addresses": []}
    )
    ec2.describe_security_groups.side_effect = lambda **kw: (
        _maybe_raise("ec2", "describe_security_groups", kw) or {"SecurityGroups": []}
    )
    ec2.describe_vpcs.side_effect = lambda **kw: (
        _maybe_raise("ec2", "describe_vpcs", kw) or {"Vpcs": []}
    )
    ec2.describe_internet_gateways.side_effect = lambda **kw: (
        _maybe_raise("ec2", "describe_internet_gateways", kw) or {"InternetGateways": []}
    )
    ec2.describe_nat_gateways.side_effect = lambda **kw: (
        _maybe_raise("ec2", "describe_nat_gateways", kw) or {"NatGateways": []}
    )
    ec2.describe_volumes.side_effect = lambda **kw: (
        _maybe_raise("ec2", "describe_volumes", kw) or {"Volumes": []}
    )
    ec2.describe_snapshots.side_effect = lambda **kw: (
        _maybe_raise("ec2", "describe_snapshots", kw) or {"Snapshots": []}
    )

    iam = MagicMock()
    iam.list_roles.side_effect = lambda **kw: (
        _maybe_raise("iam", "list_roles", kw)
        or {"Roles": [{"RoleName": "RealDiscoveredRole"}] if with_resources else []}
    )
    iam.list_role_policies.side_effect = lambda **kw: (
        _maybe_raise("iam", "list_role_policies", kw)
        or {"PolicyNames": ["RealInlineRolePolicy"] if with_resources else []}
    )
    iam.get_role_policy.side_effect = lambda **kw: (
        _maybe_raise("iam", "get_role_policy", kw) or {"PolicyDocument": {}}
    )
    iam.list_attached_role_policies.side_effect = lambda **kw: (
        _maybe_raise("iam", "list_attached_role_policies", kw) or {"AttachedPolicies": []}
    )
    iam.list_users.side_effect = lambda **kw: (
        _maybe_raise("iam", "list_users", kw)
        or {"Users": [{"UserName": "RealDiscoveredUser"}] if with_resources else []}
    )
    iam.get_login_profile.side_effect = lambda **kw: (
        _maybe_raise("iam", "get_login_profile", kw) or {"LoginProfile": {"UserName": kw.get("UserName")}}
    )
    iam.list_mfa_devices.side_effect = lambda **kw: (
        _maybe_raise("iam", "list_mfa_devices", kw) or {"MFADevices": []}
    )
    iam.list_access_keys.side_effect = lambda **kw: (
        _maybe_raise("iam", "list_access_keys", kw) or {"AccessKeyMetadata": []}
    )
    iam.list_attached_user_policies.side_effect = lambda **kw: (
        _maybe_raise("iam", "list_attached_user_policies", kw) or {"AttachedPolicies": []}
    )
    iam.list_user_policies.side_effect = lambda **kw: (
        _maybe_raise("iam", "list_user_policies", kw)
        or {"PolicyNames": ["RealInlineUserPolicy"] if with_resources else []}
    )
    iam.get_user_policy.side_effect = lambda **kw: (
        _maybe_raise("iam", "get_user_policy", kw) or {"PolicyDocument": {}}
    )

    lam = MagicMock()
    lam.list_functions.side_effect = lambda **kw: (
        _maybe_raise("lambda", "list_functions", kw) or {"Functions": []}
    )

    rds = MagicMock()
    rds.describe_db_instances.side_effect = lambda **kw: (
        _maybe_raise("rds", "describe_db_instances", kw) or {"DBInstances": []}
    )

    ddb = MagicMock()
    ddb.list_tables.side_effect = lambda **kw: (
        _maybe_raise("dynamodb", "list_tables", kw)
        or {"TableNames": ["real-discovered-table"] if with_resources else []}
    )
    ddb.describe_table.side_effect = lambda **kw: (
        _maybe_raise("dynamodb", "describe_table", kw) or {"Table": {"TableName": kw.get("TableName")}}
    )

    cw = MagicMock()
    cw.describe_alarms.side_effect = lambda **kw: (
        _maybe_raise("cloudwatch", "describe_alarms", kw) or {"MetricAlarms": []}
    )

    logs = MagicMock()
    logs.describe_log_groups.side_effect = lambda **kw: (
        _maybe_raise("logs", "describe_log_groups", kw) or {"logGroups": []}
    )

    ct = MagicMock()
    ct.describe_trails.side_effect = lambda **kw: (
        _maybe_raise("cloudtrail", "describe_trails", kw)
        or {
            "trailList": (
                [{"Name": "real-audit-trail", "TrailARN": "arn:aws:cloudtrail:us-east-1:123456789012:trail/real-audit-trail", "HomeRegion": "us-east-1"}]
                if with_resources
                else []
            )
        }
    )
    ct.get_trail_status.side_effect = lambda **kw: (
        _maybe_raise("cloudtrail", "get_trail_status", kw) or {"IsLogging": True}
    )

    s3 = MagicMock()
    s3.list_buckets.side_effect = lambda **kw: (
        _maybe_raise("s3", "list_buckets", kw)
        or {"Buckets": [{"Name": "real-discovered-bucket"}] if with_resources else []}
    )
    s3.get_bucket_location.side_effect = lambda **kw: (
        _maybe_raise("s3", "get_bucket_location", kw) or {"LocationConstraint": None}
    )

    def _s3_policy_status(**kw):
        _maybe_raise("s3", "get_bucket_policy_status", kw)
        if benign_s3_not_configured:
            raise ClientError(
                {"Error": {"Code": "NoSuchBucketPolicy", "Message": "The bucket policy does not exist"}},
                "GetBucketPolicyStatus",
            )
        return {"PolicyStatus": {"IsPublic": False}}

    def _s3_encryption(**kw):
        _maybe_raise("s3", "get_bucket_encryption", kw)
        if benign_s3_not_configured:
            raise ClientError(
                {"Error": {"Code": "ServerSideEncryptionConfigurationNotFoundError", "Message": "Not configured"}},
                "GetBucketEncryption",
            )
        return {"ServerSideEncryptionConfiguration": {}}

    def _s3_pab(**kw):
        _maybe_raise("s3", "get_public_access_block", kw)
        if benign_s3_not_configured:
            raise ClientError(
                {"Error": {"Code": "NoSuchPublicAccessBlockConfiguration", "Message": "Not configured"}},
                "GetPublicAccessBlock",
            )
        return {"PublicAccessBlockConfiguration": {}}

    s3.get_bucket_policy_status.side_effect = _s3_policy_status
    s3.get_bucket_acl.side_effect = lambda **kw: (
        _maybe_raise("s3", "get_bucket_acl", kw) or {"Grants": []}
    )
    s3.get_bucket_encryption.side_effect = _s3_encryption
    s3.get_public_access_block.side_effect = _s3_pab

    clients = {
        "sts": sts,
        "ec2": ec2,
        "iam": iam,
        "lambda": lam,
        "rds": rds,
        "dynamodb": ddb,
        "cloudwatch": cw,
        "logs": logs,
        "cloudtrail": ct,
        "s3": s3,
    }
    session = MagicMock()
    session.region_name = "us-east-1"
    session.client.side_effect = lambda svc, **kw: clients[svc]
    return session, call_log


class TestProxyAndDualStackRegionProbe(unittest.TestCase):
    def test_no_proxy_matching_handles_wildcards_domains_ports_and_rejects_partial_suffix(self):
        self.assertTrue(lambda_handler._host_matches_no_proxy("ec2.us-east-1.amazonaws.com", 443, "*"))
        self.assertTrue(
            lambda_handler._host_matches_no_proxy("ec2.us-east-1.amazonaws.com", 443, "ec2.us-east-1.amazonaws.com")
        )
        self.assertTrue(
            lambda_handler._host_matches_no_proxy("ec2.us-east-1.amazonaws.com", 443, ".amazonaws.com")
        )
        self.assertTrue(
            lambda_handler._host_matches_no_proxy("ec2.us-east-1.amazonaws.com", 443, "amazonaws.com:443")
        )
        self.assertFalse(
            lambda_handler._host_matches_no_proxy("ec2.us-east-1.amazonaws.com", 443, "amazonaws.com:8443")
        )
        self.assertFalse(
            lambda_handler._host_matches_no_proxy("ec2.us-east-1.notamazonaws.com", 443, "amazonaws.com")
        )
        self.assertTrue(lambda_handler._host_matches_no_proxy("127.0.0.1", 443, "127.0.0.0/8"))
        self.assertTrue(lambda_handler._host_matches_no_proxy("::1", 443, "::1/128"))

    def test_https_proxy_used_when_configured_and_honors_no_proxy(self):
        proxy_url = "http://alice:SuperSecretProxyPass99!@proxy.corp.internal:8080"
        probed_targets = []
        fake_sock = MagicMock()
        fake_sock.connect.return_value = None

        def fake_getaddrinfo_ok(h, p, family, socktype):
            probed_targets.append((h, p, family))
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.0.0.10", p))]

        with patch.dict(
            os.environ,
            {"HTTPS_PROXY": proxy_url, "NO_PROXY": ""},
            clear=False,
        ), patch("lambda_handler.socket.getaddrinfo", side_effect=fake_getaddrinfo_ok), \
           patch("lambda_handler.socket.socket", return_value=fake_sock):
            # Direct ec2 endpoint is NOT contacted when proxy applies; proxy host:port is probed
            ok, reason = lambda_handler._probe_region_endpoint("us-east-1", timeout=1.5)
            self.assertTrue(ok, f"Expected proxy probe success, got: {reason}")
            self.assertIsNone(reason)
            self.assertEqual(probed_targets, [("proxy.corp.internal", 8080, socket.AF_UNSPEC)])

        # When NO_PROXY matches .amazonaws.com, proxy is bypassed and direct host is probed
        seen_hosts = []

        def fake_getaddrinfo_bypass(h, p, family, socktype):
            seen_hosts.append((h, p, family))
            raise socket.gaierror(8, "Simulated DNS failure")

        with patch.dict(
            os.environ,
            {"HTTPS_PROXY": proxy_url, "NO_PROXY": ".amazonaws.com"},
            clear=False,
        ), patch("lambda_handler.socket.getaddrinfo", side_effect=fake_getaddrinfo_bypass):
            ok2, reason2 = lambda_handler._probe_region_endpoint("us-east-1", timeout=1.0)
        self.assertFalse(ok2)
        self.assertEqual(seen_hosts[0][0], "ec2.us-east-1.amazonaws.com")
        self.assertEqual(seen_hosts[0][1], 443)
        self.assertEqual(seen_hosts[0][2], socket.AF_UNSPEC)
        self.assertIn("DNS resolution failed", reason2)

    def test_proxy_credentials_are_never_leaked_in_probe_errors_or_redactor(self):
        secret_user = "proxyuser_audit"
        secret_pass = "VerySecretProxyPass!42"
        proxy_url = f"http://{secret_user}:{secret_pass}@proxy.internal.example:8443"

        with patch.dict(os.environ, {"HTTPS_PROXY": proxy_url, "NO_PROXY": ""}, clear=False), \
             patch("lambda_handler.socket.getaddrinfo", side_effect=socket.gaierror(8, f"Failed {proxy_url}")):
            ok, reason = lambda_handler._probe_region_endpoint("us-east-1", timeout=0.5)

        self.assertFalse(ok)
        self.assertIsNotNone(reason)
        self.assertIn("proxy.internal.example:8443", reason)
        self.assertNotIn(secret_user, reason)
        self.assertNotIn(secret_pass, reason)

        redacted = utils.redact_credential_strings(f"ProxyError via {proxy_url} TokenCode=123456")
        self.assertNotIn(secret_user, redacted)
        self.assertNotIn(secret_pass, redacted)
        self.assertNotIn("123456", redacted)
        self.assertIn("http://[REDACTED]@proxy.internal.example:8443", redacted)

    def test_ipv4_and_ipv6_dual_stack_fallback_succeeds_when_ipv4_fails(self):
        fake_sock_v4 = MagicMock()
        fake_sock_v4.connect.side_effect = OSError("Network is unreachable (IPv4 disabled)")
        fake_sock_v6 = MagicMock()
        fake_sock_v6.connect.return_value = None

        created_families = []

        def fake_socket(af, socktype, proto):
            created_families.append(af)
            return fake_sock_v4 if af == socket.AF_INET else fake_sock_v6

        fake_infos = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("203.0.113.10", 443)),
            (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("2001:db8::10", 443, 0, 0)),
        ]

        with patch.dict(os.environ, {"HTTPS_PROXY": "", "https_proxy": "", "ALL_PROXY": "", "all_proxy": ""}, clear=False), \
             patch("lambda_handler.socket.getaddrinfo", return_value=fake_infos) as mock_gai, \
             patch("lambda_handler.socket.socket", side_effect=fake_socket):
            ok, reason = lambda_handler._probe_region_endpoint("eu-west-1", timeout=1.2)

        self.assertTrue(ok, f"Expected IPv6 fallback to succeed, got: {reason}")
        self.assertIsNone(reason)
        mock_gai.assert_called_once_with("ec2.eu-west-1.amazonaws.com", 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
        self.assertEqual(created_families, [socket.AF_INET, socket.AF_INET6])

    def test_ipv6_only_environment_succeeds(self):
        fake_sock_v6 = MagicMock()
        fake_sock_v6.connect.return_value = None
        fake_infos = [
            (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("2001:db8::42", 443, 0, 0)),
        ]
        with patch.dict(os.environ, {"HTTPS_PROXY": "", "https_proxy": "", "ALL_PROXY": "", "all_proxy": ""}, clear=False), \
             patch("lambda_handler.socket.getaddrinfo", return_value=fake_infos), \
             patch("lambda_handler.socket.socket", return_value=fake_sock_v6):
            ok, reason = lambda_handler._probe_region_endpoint("us-west-2", timeout=1.0)
        self.assertTrue(ok)
        self.assertIsNone(reason)

    def test_dns_failure_and_connection_timeout_report_clear_reasons(self):
        with patch.dict(os.environ, {"HTTPS_PROXY": "", "https_proxy": "", "ALL_PROXY": "", "all_proxy": ""}, clear=False), \
             patch("lambda_handler.socket.getaddrinfo", side_effect=socket.gaierror(-2, "Name or service not known")):
            ok_dns, reason_dns = lambda_handler._probe_region_endpoint("ap-south-1", timeout=0.8)
        self.assertFalse(ok_dns)
        self.assertIn("DNS resolution failed", reason_dns)

        timeout_sock = MagicMock()
        timeout_sock.connect.side_effect = socket.timeout("timed out")
        fake_infos = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("203.0.113.99", 443)),
        ]
        with patch.dict(os.environ, {"HTTPS_PROXY": "", "https_proxy": "", "ALL_PROXY": "", "all_proxy": ""}, clear=False), \
             patch("lambda_handler.socket.getaddrinfo", return_value=fake_infos), \
             patch("lambda_handler.socket.socket", return_value=timeout_sock):
            ok_to, reason_to = lambda_handler._probe_region_endpoint("me-south-1", timeout=0.8)
        self.assertFalse(ok_to)
        self.assertIn("connect timed out", reason_to)

    def test_stalled_dns_resolution_is_bounded_by_probe_timeout(self):
        release_dns = threading.Event()

        def stalled_getaddrinfo(*_args, **_kwargs):
            release_dns.wait(timeout=5.0)
            return []

        started = time.monotonic()
        try:
            with patch.dict(os.environ, {"HTTPS_PROXY": "", "https_proxy": "", "ALL_PROXY": "", "all_proxy": ""}, clear=False), \
                 patch("lambda_handler.socket.getaddrinfo", side_effect=stalled_getaddrinfo):
                ok, reason = lambda_handler._probe_region_endpoint("us-east-1", timeout=0.2)
            elapsed = time.monotonic() - started
        finally:
            release_dns.set()

        self.assertFalse(ok)
        self.assertIn("DNS resolution timed out", reason)
        self.assertLess(elapsed, 1.0, f"DNS timeout should bound probe promptly, took {elapsed:.2f}s")


class TestDoctorActionAuditAndConsent(unittest.TestCase):
    def test_doctor_action_matrix_has_exact_34_action_parity_with_api_guard(self):
        session, call_log = _make_full_mock_session(with_resources=True)
        res = local_engine.run_doctor(
            session,
            include_s3_checks=True,
            confirm_s3_request_costs=True,
        )

        expected_actions = [op.iam_action for op in api_guard.ALLOWED_AWS_OPERATIONS]
        actual_actions = [entry["action"] for entry in res["action_checks"]]
        self.assertEqual(len(expected_actions), 35)
        self.assertEqual(actual_actions, expected_actions)
        self.assertEqual(res["status"], "OK")
        self.assertEqual(res["summary"]["passed"], 35)
        self.assertEqual(res["summary"]["missing"], 0)
        self.assertEqual(res["summary"]["not_tested"], 0)
        self.assertEqual(res["summary"]["skipped_optional"], 0)

        # Verify resource-dependent probes reused discovered identifiers (never invented names)
        ddb_desc_calls = [kw for svc, m, kw in call_log if svc == "dynamodb" and m == "describe_table"]
        self.assertEqual(ddb_desc_calls, [{"TableName": "real-discovered-table"}])
        iam_role_pol_calls = [kw for svc, m, kw in call_log if svc == "iam" and m == "get_role_policy"]
        self.assertEqual(iam_role_pol_calls, [{"RoleName": "RealDiscoveredRole", "PolicyName": "RealInlineRolePolicy"}])
        iam_user_pol_calls = [kw for svc, m, kw in call_log if svc == "iam" and m == "get_user_policy"]
        self.assertEqual(iam_user_pol_calls, [{"UserName": "RealDiscoveredUser", "PolicyName": "RealInlineUserPolicy"}])
        s3_loc_calls = [kw for svc, m, kw in call_log if svc == "s3" and m == "get_bucket_location"]
        self.assertEqual(s3_loc_calls, [{"Bucket": "real-discovered-bucket"}])
        snap_calls = [kw for svc, m, kw in call_log if svc == "ec2" and m == "describe_snapshots"]
        self.assertEqual(snap_calls[0].get("OwnerIds"), ["self"])

    def test_doctor_reports_not_tested_honestly_when_no_resources_exist(self):
        session, call_log = _make_full_mock_session(with_resources=False)
        res = local_engine.run_doctor(session, include_s3_checks=False)

        # Resource-independent services pass completely
        for svc in ("EC2", "VPC", "EBS", "Lambda", "RDS", "CloudWatch"):
            self.assertEqual(res["permission_checks"][svc]["status"], "PASSED", f"Expected {svc} PASSED")

        # Services with untested resource-dependent actions must NEVER be labeled PASSED
        for svc in ("IAM", "DynamoDB", "CloudTrail"):
            self.assertEqual(res["permission_checks"][svc]["status"], "NOT_TESTED", f"Expected {svc} NOT_TESTED")

        self.assertEqual(res["permission_checks"]["S3"]["status"], "SKIPPED_OPTIONAL")
        self.assertEqual(res["status"], "OK_WITH_UNTESTED")
        self.assertIn("dynamodb:DescribeTable", res["untested_actions"])
        self.assertIn("cloudtrail:GetTrailStatus", res["untested_actions"])
        self.assertIn("iam:GetRolePolicy", res["untested_actions"])
        self.assertIn("iam:GetUserPolicy", res["untested_actions"])
        self.assertEqual(res["missing_actions"], [])

        # Zero resource-dependent calls were made with invented resource IDs
        for forbidden_method in ("describe_table", "get_trail_status", "get_role_policy", "get_user_policy"):
            self.assertFalse(any(m == forbidden_method for _, m, _ in call_log))

    def test_doctor_detects_missing_secondary_permissions_when_primary_succeeds(self):
        session, _ = _make_full_mock_session(
            with_resources=True,
            deny_ops={
                ("ec2", "describe_security_groups"): "UnauthorizedOperation",
                ("logs", "describe_log_groups"): "AccessDeniedException",
                ("iam", "list_users"): "AccessDenied",
            },
        )
        res = local_engine.run_doctor(session, include_s3_checks=False)

        self.assertEqual(res["status"], "INCOMPLETE")
        self.assertEqual(res["permission_checks"]["EC2"]["status"], "MISSING")
        self.assertEqual(res["permission_checks"]["CloudWatch"]["status"], "MISSING")
        self.assertEqual(res["permission_checks"]["IAM"]["status"], "MISSING")
        self.assertIn("ec2:DescribeSecurityGroups", res["missing_actions"])
        self.assertIn("logs:DescribeLogGroups", res["missing_actions"])
        self.assertIn("iam:ListUsers", res["missing_actions"])
        # Dependent IAM user actions become NOT_TESTED (not falsely PASSED) when ListUsers failed
        self.assertIn("iam:ListMFADevices", res["untested_actions"])

    def test_doctor_s3_consent_gate_and_benign_not_configured_responses(self):
        session, call_log = _make_full_mock_session(with_resources=True, benign_s3_not_configured=True)

        # Without explicit consent, run_doctor refuses S3 probes and makes 0 S3 calls
        with self.assertRaises(ValueError):
            local_engine.run_doctor(session, include_s3_checks=True, confirm_s3_request_costs=False)
        self.assertFalse(any(svc == "s3" for svc, _, _ in call_log))

        # CLI `doctor --include-s3-checks` in non-interactive shell without consent exits 2 with 0 S3 calls
        stderr_buf = io.StringIO()
        with patch("aws_clarity_cli.sys.stdin.isatty", return_value=False), \
             patch("aws_clarity_cli.create_local_session") as mock_sess, \
             redirect_stderr(stderr_buf):
            rc = aws_clarity_cli.main(["doctor", "--include-s3-checks"])
        self.assertEqual(rc, 2)
        mock_sess.assert_not_called()

        # With explicit consent, benign NoSuchBucketPolicy / NoSuchPublicAccessBlock / NoEncryption count as PASSED
        res = local_engine.run_doctor(
            session,
            include_s3_checks=True,
            confirm_s3_request_costs=True,
        )
        self.assertEqual(res["permission_checks"]["S3"]["status"], "PASSED")
        self.assertEqual(res["permission_checks"]["S3"]["passed_count"], 6)

    def test_cli_doctor_renders_distinct_statuses_and_exit_codes(self):
        session_partial, _ = _make_full_mock_session(with_resources=False)
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with patch("aws_clarity_cli.create_local_session", return_value=session_partial), \
             redirect_stdout(out_buf), \
             redirect_stderr(err_buf):
            rc = aws_clarity_cli.main(["doctor"])
        self.assertEqual(rc, 0)
        text = out_buf.getvalue()
        self.assertIn("PASSED", text)
        self.assertIn("NOT_TESTED", text)
        self.assertIn("SKIPPED_OPTIONAL", text)
        self.assertIn("dynamodb:DescribeTable", text)

    def test_doctor_classifies_auth_denials_as_missing_and_non_auth_failures_as_unavailable(self):
        # 1. Explicit authorization denials -> MISSING (with conservative resource-policy wording)
        session_denied, _ = _make_full_mock_session(
            with_resources=True,
            deny_ops={
                ("rds", "describe_db_instances"): "AccessDenied",
                ("ec2", "describe_instances"): "UnauthorizedOperation",
                ("dynamodb", "describe_table"): "AccessDeniedException",
                ("lambda", "list_functions"): "UnauthorizedException",
            },
        )
        res_denied = local_engine.run_doctor(session_denied, include_s3_checks=False)
        self.assertEqual(res_denied["status"], "INCOMPLETE")
        self.assertEqual(res_denied["permission_checks"]["RDS"]["status"], "MISSING")
        self.assertEqual(res_denied["permission_checks"]["EC2"]["status"], "MISSING")
        self.assertEqual(res_denied["permission_checks"]["DynamoDB"]["status"], "MISSING")
        self.assertEqual(res_denied["permission_checks"]["Lambda"]["status"], "MISSING")
        self.assertEqual(res_denied["unavailable_actions"], [])
        ddb_desc_act = next(a for a in res_denied["action_checks"] if a["action"] == "dynamodb:DescribeTable")
        self.assertEqual(ddb_desc_act["status"], "MISSING")
        self.assertIn("resource-based policies", ddb_desc_act["message"])
        self.assertIn("SCPs", ddb_desc_act["message"])

        # 2. Throttling, transient AWS service errors, unknown service errors, and transport/proxy/DNS/TLS
        #    failures must NEVER become MISSING — they must become UNAVAILABLE with redacted details
        secret_proxy = "http://proxyadmin:UltraSecretProxy88!@corp-proxy.internal:8080"
        session_unavail, _ = _make_full_mock_session(
            with_resources=True,
            deny_ops={
                ("rds", "describe_db_instances"): "ThrottlingException",
                ("lambda", "list_functions"): "ServiceUnavailable",
                ("cloudwatch", "describe_alarms"): "RequestTimeout",
                ("logs", "describe_log_groups"): "WeirdUnrecognizedServiceError",
                ("ec2", "describe_instances"): EndpointConnectionError(
                    endpoint_url="https://ec2.us-east-1.amazonaws.com"
                ),
                ("ec2", "describe_vpcs"): ConnectTimeoutError(
                    endpoint_url="https://ec2.us-east-1.amazonaws.com"
                ),
                ("ec2", "describe_volumes"): ReadTimeoutError(
                    endpoint_url="https://ec2.us-east-1.amazonaws.com"
                ),
                ("dynamodb", "list_tables"): ProxyConnectionError(
                    proxy_url=secret_proxy
                ),
                ("cloudtrail", "describe_trails"): socket.gaierror(-2, "DNS lookup failed"),
                ("iam", "list_roles"): BotocoreSSLError(
                    endpoint_url="https://iam.amazonaws.com",
                    error="certificate verify failed TokenCode=987654",
                ),
            },
        )
        res_unavail = local_engine.run_doctor(session_unavail, include_s3_checks=False)

        self.assertEqual(res_unavail["status"], "UNAVAILABLE")
        self.assertEqual(res_unavail["missing_actions"], [])
        self.assertEqual(res_unavail["missing_services"], [])
        self.assertEqual(res_unavail["summary"]["missing"], 0)
        self.assertEqual(res_unavail["summary"]["unavailable"], 10)

        for action_name in (
            "rds:DescribeDBInstances",
            "lambda:ListFunctions",
            "cloudwatch:DescribeAlarms",
            "logs:DescribeLogGroups",
            "ec2:DescribeInstances",
            "ec2:DescribeVpcs",
            "ec2:DescribeVolumes",
            "dynamodb:ListTables",
            "cloudtrail:DescribeTrails",
            "iam:ListRoles",
        ):
            act = next(a for a in res_unavail["action_checks"] if a["action"] == action_name)
            self.assertEqual(act["status"], "UNAVAILABLE", f"Expected {action_name} UNAVAILABLE, got {act}")

        # No service with an UNAVAILABLE action may be labeled PASSED or MISSING
        for svc in ("RDS", "Lambda", "CloudWatch", "EC2", "VPC", "EBS", "DynamoDB", "CloudTrail", "IAM"):
            self.assertEqual(res_unavail["permission_checks"][svc]["status"], "UNAVAILABLE", f"Expected {svc} UNAVAILABLE")

        # Sensitive proxy credentials and MFA token codes must remain redacted everywhere in output
        serialized = json.dumps(res_unavail)
        self.assertNotIn("proxyadmin", serialized)
        self.assertNotIn("UltraSecretProxy88!", serialized)
        self.assertNotIn("987654", serialized)

    def test_doctor_describe_regions_non_auth_failure_is_unavailable_not_missing(self):
        session, _ = _make_full_mock_session(
            with_resources=True,
            deny_ops={("ec2", "describe_regions"): "ThrottlingException"},
        )
        res = local_engine.run_doctor(session, include_s3_checks=False)
        self.assertEqual(res["status"], "UNAVAILABLE")
        self.assertEqual(res["missing_actions"], [])
        reg_act = next(a for a in res["action_checks"] if a["action"] == "ec2:DescribeRegions")
        self.assertEqual(reg_act["status"], "UNAVAILABLE")
        self.assertEqual(res["permission_checks"]["EC2"]["status"], "UNAVAILABLE")

    def test_cli_doctor_unavailable_exits_1_and_does_not_claim_missing_iam_or_all_passed(self):
        session_unavail, _ = _make_full_mock_session(
            with_resources=True,
            deny_ops={
                ("rds", "describe_db_instances"): "ThrottlingException",
                ("lambda", "list_functions"): EndpointConnectionError(
                    endpoint_url="https://lambda.us-east-1.amazonaws.com"
                ),
            },
        )
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with patch("aws_clarity_cli.create_local_session", return_value=session_unavail), \
             redirect_stdout(out_buf), \
             redirect_stderr(err_buf):
            rc = aws_clarity_cli.main(["doctor"])

        self.assertEqual(rc, 1)
        stdout_text = out_buf.getvalue()
        stderr_text = err_buf.getvalue()
        self.assertIn("UNAVAILABLE", stdout_text)
        self.assertNotIn("All required permissions tested and passed", stdout_text)
        self.assertNotIn("All testable permissions passed", stdout_text)
        self.assertIn("Do not modify IAM policies for probe failures", stderr_text)
        self.assertNotIn("aws-clarity policy --zero-cost-only", stderr_text)

        # JSON mode also returns exit code 1 for UNAVAILABLE
        json_out = io.StringIO()
        with patch("aws_clarity_cli.create_local_session", return_value=session_unavail), \
             redirect_stdout(json_out):
            rc_json = aws_clarity_cli.main(["doctor", "--json"])
        self.assertEqual(rc_json, 1)
        parsed = json.loads(json_out.getvalue())
        self.assertEqual(parsed["status"], "UNAVAILABLE")
        self.assertEqual(parsed["summary"]["unavailable"], 2)
        self.assertEqual(parsed["summary"]["missing"], 0)


class TestMFAAssumeRoleGuidanceAndRetries(unittest.TestCase):
    def test_assume_role_error_includes_mfa_shared_profile_guidance_and_masks_sensitive_data(self):
        base_sess = MagicMock()
        base_sess.region_name = "us-east-1"
        sts = MagicMock()
        sts.assume_role.side_effect = ClientError(
            {
                "Error": {
                    "Code": "AccessDenied",
                    "Message": "User is not authorized to perform sts:AssumeRole because MultiFactorAuthPresent is false",
                }
            },
            "AssumeRole",
        )
        base_sess.client.return_value = sts

        with patch("local_engine.boto3.Session", return_value=base_sess):
            with self.assertRaises(AssumeRoleError) as ctx:
                local_engine.create_local_session(
                    profile="dev-base",
                    role_arn="arn:aws:iam::987654321098:role/CustomerMFARole",
                )

        msg = str(ctx.exception)
        self.assertIn("********1098", msg)
        self.assertNotIn("987654321098", msg)
        self.assertIn("mfa_serial", msg)
        self.assertIn("~/.aws/config", msg)
        self.assertIn("SerialNumber/TokenCode", msg)
        self.assertIn("do NOT combine an MFA role profile with `--role-arn`", msg)
        self.assertIn("sts:AssumeRole", msg)
        self.assertIn("ExternalId", msg)

    def test_assume_role_handles_expired_credentials_and_sso_token_expiry(self):
        base_sess = MagicMock()
        base_sess.region_name = "us-east-1"
        sts = MagicMock()
        sts.assume_role.side_effect = TokenRetrievalError(provider="sso", error_msg="expired")
        base_sess.client.return_value = sts

        with patch("local_engine.boto3.Session", return_value=base_sess):
            with self.assertRaises(AssumeRoleError) as ctx_sso:
                local_engine.create_local_session(
                    profile="dev-sso",
                    role_arn="arn:aws:iam::987654321098:role/ReadOnlyRole",
                )
        self.assertIn("aws sso login", str(ctx_sso.exception))
        self.assertNotIn("987654321098", str(ctx_sso.exception))

        sts.assume_role.side_effect = NoCredentialsError()
        with patch("local_engine.boto3.Session", return_value=base_sess):
            with self.assertRaises(AssumeRoleError) as ctx_nocred:
                local_engine.create_local_session(
                    role_arn="arn:aws:iam::987654321098:role/ReadOnlyRole",
                )
        self.assertIn("no active AWS credentials", str(ctx_nocred.exception))

    def test_retry_config_retries_transient_failures_once_and_never_retries_permission_errors(self):
        # Verify both configs use standard mode with max_attempts=2 (1 initial + at most 1 retry)
        self.assertEqual(utils.SCAN_BOTO_CONFIG.retries, {"max_attempts": 2, "mode": "standard"})
        self.assertEqual(local_engine.LOCAL_BOTO_CONFIG.retries, {"max_attempts": 2, "mode": "standard"})

        conditions = StandardRetryConditions(max_attempts=utils.SCAN_BOTO_CONFIG.retries["max_attempts"])
        op_model = botocore.session.get_session().get_service_model("ec2").operation_model("DescribeInstances")

        # 1. Transient HTTP 503 on attempt 1 -> retried; attempt 2 -> stops (max 2 total attempts)
        ctx_503_attempt1 = RetryContext(
            attempt_number=1,
            operation_model=op_model,
            parsed_response={"Error": {"Code": "ServiceUnavailable"}, "ResponseMetadata": {"HTTPStatusCode": 503}},
            http_response=MagicMock(status_code=503),
            caught_exception=None,
        )
        ctx_503_attempt2 = RetryContext(
            attempt_number=2,
            operation_model=op_model,
            parsed_response={"Error": {"Code": "ServiceUnavailable"}, "ResponseMetadata": {"HTTPStatusCode": 503}},
            http_response=MagicMock(status_code=503),
            caught_exception=None,
        )
        self.assertTrue(conditions.is_retryable(ctx_503_attempt1))
        self.assertFalse(conditions.is_retryable(ctx_503_attempt2))

        # 2. Transient Throttling & EndpointConnectionError on attempt 1 -> retried once
        ctx_throttle = RetryContext(
            attempt_number=1,
            operation_model=op_model,
            parsed_response={"Error": {"Code": "Throttling"}, "ResponseMetadata": {"HTTPStatusCode": 400}},
            http_response=MagicMock(status_code=400),
            caught_exception=None,
        )
        ctx_conn = RetryContext(
            attempt_number=1,
            operation_model=op_model,
            parsed_response=None,
            http_response=None,
            caught_exception=EndpointConnectionError(endpoint_url="https://ec2.us-east-1.amazonaws.com"),
        )
        self.assertTrue(conditions.is_retryable(ctx_throttle))
        self.assertTrue(conditions.is_retryable(ctx_conn))

        # 3. Persistent permission errors are NEVER retried even on attempt 1
        for perm_code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "InvalidClientTokenId"):
            ctx_perm = RetryContext(
                attempt_number=1,
                operation_model=op_model,
                parsed_response={"Error": {"Code": perm_code}, "ResponseMetadata": {"HTTPStatusCode": 403}},
                http_response=MagicMock(status_code=403),
                caught_exception=None,
            )
            self.assertFalse(
                conditions.is_retryable(ctx_perm),
                f"Persistent error {perm_code} must not be retried",
            )

    def test_troubleshooting_doc_covers_proxy_ipv6_doctor_statuses_mfa_and_retries(self):
        trouble = (REPO_ROOT / "docs" / "TROUBLESHOOTING.md").read_text(encoding="utf-8")
        for marker in (
            "HTTPS_PROXY",
            "NO_PROXY",
            "IPv6",
            "PASSED",
            "MISSING",
            "UNAVAILABLE",
            "NOT_TESTED",
            "SKIPPED_OPTIONAL",
            "mfa_serial",
            "max_attempts=2",
        ):
            self.assertIn(marker, trouble, f"docs/TROUBLESHOOTING.md missing {marker}")


if __name__ == "__main__":
    unittest.main()
