"""Regression tests for Issue 2 — CT-000 CloudTrail Detection & Shadow Trail Discovery.

Covers the complete CloudTrail detection matrix:
1. All applicable regions succeed, 0 trails -> existing CRITICAL CT-000.
2. All applicable regions succeed, trail found -> no CT-000.
3. Some regions fail, 0 trails found -> non-penalizing INFO incomplete-discovery advisory.
4. No regions can be checked -> INFO status-not-established advisory.
5. Multi-region trail appears as shadow trail in checked region while home region is unavailable.
6. Single-region trail found correctly.
7. Replicated shadow trails across multiple regions deduplicate to 1 (HomeRegion preferred).
8. Explicit --regions subset with no trail -> no account-wide CRITICAL claim; scoped INFO note.
9. Explicit --regions subset with a trail -> reports presence accurately, no CT-000.
10. CloudTrail IAM permission scope unchanged (no new permissions).
"""

import os
import sys
import unittest
from unittest.mock import MagicMock, patch

from botocore.exceptions import ClientError

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import api_guard
import local_engine
from scanner import cloudtrail


def _pag(pages):
    p = MagicMock()
    p.paginate.return_value = pages
    return p


def _make_ct_session(regions, ct_by_region):
    """Build a mock session where CloudTrail behavior is controlled per region."""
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
    generic.list_buckets.return_value = {"Buckets": []}

    ct_clients = {}
    for reg in regions:
        spec = ct_by_region.get(reg, {})
        ct = MagicMock()
        if "describe_error" in spec:
            ct.describe_trails.side_effect = spec["describe_error"]
        else:
            trails = spec.get("trails", [])

            def _make_describe(trails_list):
                def _describe(includeShadowTrails=True, **_kw):
                    if includeShadowTrails:
                        return {"trailList": list(trails_list)}
                    # Simulate AWS: includeShadowTrails=False omits shadow replicas
                    return {
                        "trailList": [
                            t for t in trails_list if t.get("HomeRegion") == t.get("_query_region", t.get("HomeRegion"))
                        ]
                    }
                return _describe

            # Attach region-aware filtering when includeShadowTrails=False
            tagged = [{**t, "_query_region": reg} for t in trails]
            ct.describe_trails.side_effect = _make_describe(tagged)

        if "status_error" in spec:
            ct.get_trail_status.side_effect = spec["status_error"]
        else:
            ct.get_trail_status.return_value = spec.get(
                "status", {"IsLogging": True}
            )
        ct_clients[reg] = ct

    def _client(service_name, region_name=None, config=None, **kwargs):
        if service_name == "ec2":
            return ec2
        if service_name == "iam":
            return iam
        if service_name == "sts":
            return sts
        if service_name == "cloudtrail":
            return ct_clients.get(region_name, ct_clients[regions[0]])
        return generic

    sess.client.side_effect = _client
    return sess, ct_clients


MULTI_REGION_TRAIL_US_EAST_1 = {
    "Name": "org-multi-region-trail",
    "TrailARN": "arn:aws:cloudtrail:us-east-1:123456789012:trail/org-multi-region-trail",
    "HomeRegion": "us-east-1",
    "S3BucketName": "audit-logs-bucket",
    "IsMultiRegionTrail": True,
    "LogFileValidationEnabled": True,
    "IncludeGlobalServiceEvents": True,
}

SINGLE_REGION_TRAIL_EU_WEST_1 = {
    "Name": "eu-only-trail",
    "TrailARN": "arn:aws:cloudtrail:eu-west-1:123456789012:trail/eu-only-trail",
    "HomeRegion": "eu-west-1",
    "S3BucketName": "eu-logs-bucket",
    "IsMultiRegionTrail": False,
    "LogFileValidationEnabled": True,
    "IncludeGlobalServiceEvents": False,
}


class TestIssue2CloudTrailDetection(unittest.TestCase):
    def test_01_describe_trails_requests_shadow_trails(self):
        """scanner.cloudtrail.scan must call describe_trails(includeShadowTrails=True)."""
        sess = MagicMock()
        ct = MagicMock()
        ct.describe_trails.return_value = {"trailList": []}
        sess.client.return_value = ct

        cloudtrail.scan(sess, region="eu-west-1")
        ct.describe_trails.assert_called_once_with(includeShadowTrails=True)

    def test_02_all_regions_succeed_zero_trails_preserves_critical_ct000(self):
        """All applicable regions succeed with 0 trails -> existing CRITICAL CT-000."""
        sess, _ = _make_ct_session(["us-east-1", "eu-west-1"], {})
        report = local_engine.run_local_scan(sess, regions="all", include_s3_checks=False)

        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(len(report["account_advisories"]), 1)
        adv = report["account_advisories"][0]
        self.assertEqual(adv["rule_id"], "CT-000")
        self.assertEqual(adv["severity"], "CRITICAL")
        self.assertEqual(report["summary"]["finding_counts"]["critical"], 1)

    def test_03_all_regions_succeed_trail_found_no_ct000(self):
        """All applicable regions succeed with a multi-region trail -> 1 deduplicated trail, no CT-000."""
        sess, ct_clients = _make_ct_session(
            ["us-east-1", "eu-west-1", "ap-southeast-1"],
            {
                "us-east-1": {"trails": [MULTI_REGION_TRAIL_US_EAST_1]},
                "eu-west-1": {"trails": [MULTI_REGION_TRAIL_US_EAST_1]},
                "ap-southeast-1": {"trails": [MULTI_REGION_TRAIL_US_EAST_1]},
            },
        )
        report = local_engine.run_local_scan(sess, regions="all", include_s3_checks=False)

        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(report["account_advisories"], [])
        self.assertEqual(len(report["resources"]["cloudtrail_trails"]), 1)
        trail = report["resources"]["cloudtrail_trails"][0]
        self.assertEqual(trail["region"], "us-east-1")
        self.assertEqual(trail["status"], "HEALTHY")
        self.assertIs(trail["raw"]["is_logging"], True)
        # GetTrailStatus must ONLY be called in HomeRegion (us-east-1), never in shadow regions
        ct_clients["us-east-1"].get_trail_status.assert_called_once()
        ct_clients["eu-west-1"].get_trail_status.assert_not_called()
        ct_clients["ap-southeast-1"].get_trail_status.assert_not_called()

    def test_04_some_regions_fail_zero_trails_emits_incomplete_discovery_info_advisory(self):
        """When some regions fail CloudTrail discovery and 0 trails found, emit non-penalizing INFO advisory."""
        sess, _ = _make_ct_session(
            ["us-east-1", "eu-west-1", "me-south-1"],
            {
                "us-east-1": {"trails": []},
                "eu-west-1": {"trails": []},
                "me-south-1": {
                    "describe_error": RuntimeError(
                        'Connect timeout on endpoint URL: "https://cloudtrail.me-south-1.amazonaws.com/"'
                    )
                },
            },
        )
        report = local_engine.run_local_scan(sess, regions="all", include_s3_checks=False)

        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertEqual(len(report["account_advisories"]), 1)
        adv = report["account_advisories"][0]
        self.assertEqual(adv["rule_id"], "CT-000")
        self.assertEqual(adv["severity"], "INFO")
        self.assertEqual(adv.get("advisory_status"), "INCOMPLETE_DISCOVERY")
        # Must NOT issue a CRITICAL finding or claim account-wide absence
        self.assertEqual(report["summary"]["finding_counts"]["critical"], 0)
        self.assertNotIn("configured in this AWS account", adv["title"].lower())
        combined_text = f"{adv['title']} {adv['why']}".lower()
        self.assertIn("unassessed", combined_text)
        self.assertIn("unconfirmed", combined_text)

    def test_05_no_regions_can_be_checked_emits_status_not_established(self):
        """When 0 regions succeed CloudTrail discovery, emit INFO advisory that status could not be established."""
        err = RuntimeError('Connect timeout on endpoint URL: "https://cloudtrail.us-east-1.amazonaws.com/"')
        sess, _ = _make_ct_session(
            ["us-east-1", "eu-west-1"],
            {
                "us-east-1": {"describe_error": err},
                "eu-west-1": {"describe_error": err},
            },
        )
        report = local_engine.run_local_scan(sess, regions="all", include_s3_checks=False)

        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertEqual(len(report["account_advisories"]), 1)
        adv = report["account_advisories"][0]
        self.assertEqual(adv["rule_id"], "CT-000")
        self.assertEqual(adv["severity"], "INFO")
        self.assertEqual(adv.get("advisory_status"), "STATUS_NOT_ESTABLISHED")
        self.assertEqual(report["summary"]["finding_counts"]["critical"], 0)

    def test_06_multi_region_shadow_trail_found_when_home_region_unavailable(self):
        """If a multi-region trail's HomeRegion fails, shadow trail in a checked region discovers it
        and checks status via full ARN on the reachable shadow region endpoint."""
        sess, ct_clients = _make_ct_session(
            ["us-east-1", "eu-west-1", "ap-southeast-1"],
            {
                "us-east-1": {
                    "describe_error": RuntimeError(
                        'Connect timeout on endpoint URL: "https://cloudtrail.us-east-1.amazonaws.com/"'
                    )
                },
                "eu-west-1": {"trails": [MULTI_REGION_TRAIL_US_EAST_1], "status": {"IsLogging": True}},
                "ap-southeast-1": {"trails": [MULTI_REGION_TRAIL_US_EAST_1], "status": {"IsLogging": True}},
            },
        )
        report = local_engine.run_local_scan(sess, regions="all", include_s3_checks=False)

        # Trail MUST be discovered and deduplicated to 1 despite HomeRegion failing!
        trails = report["resources"]["cloudtrail_trails"]
        self.assertEqual(len(trails), 1, "Shadow replicas across checked regions must deduplicate to 1 trail")
        self.assertEqual(trails[0]["id"], MULTI_REGION_TRAIL_US_EAST_1["TrailARN"])
        self.assertEqual(trails[0]["region"], "us-east-1")
        # No CT-000 absence advisory because a multi-region trail WAS found
        self.assertEqual(report["account_advisories"], [])
        # Overall scan stays INCOMPLETE because us-east-1 failed DescribeTrails
        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertFalse(report["summary"]["health_score_available"])
        # GetTrailStatus was called once post-dedup on a reachable shadow region using full TrailARN
        total_shadow_status_calls = (
            ct_clients["eu-west-1"].get_trail_status.call_count
            + ct_clients["ap-southeast-1"].get_trail_status.call_count
        )
        self.assertEqual(total_shadow_status_calls, 1)
        ct_clients["us-east-1"].get_trail_status.assert_not_called()
        ct001 = next(c for c in trails[0]["assessment"]["checks"] if c["rule_id"] == "CT-001")
        self.assertEqual(ct001["status"], "PASSED")

    def test_07_single_region_trail_found_correctly(self):
        """A single-region trail is discovered accurately and evaluated with CT-002 WARNING."""
        sess, _ = _make_ct_session(
            ["us-east-1", "eu-west-1"],
            {
                "us-east-1": {"trails": []},
                "eu-west-1": {"trails": [SINGLE_REGION_TRAIL_EU_WEST_1]},
            },
        )
        report = local_engine.run_local_scan(sess, regions="all", include_s3_checks=False)

        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(report["account_advisories"], [])
        trails = report["resources"]["cloudtrail_trails"]
        self.assertEqual(len(trails), 1)
        self.assertEqual(trails[0]["region"], "eu-west-1")
        self.assertEqual(trails[0]["status"], "WARNING")
        self.assertEqual([i["rule_id"] for i in trails[0]["issues"]], ["CT-002"])

    def test_08_replicated_shadow_trails_prefer_home_region_regardless_of_order(self):
        """Deduplication must keep authoritative HomeRegion record even when shadow replicas arrive first."""
        shadow_item = {
            "id": MULTI_REGION_TRAIL_US_EAST_1["TrailARN"],
            "name": "org-multi-region-trail",
            "type": "cloudtrail_trail",
            "service": "CloudTrail",
            "region": "us-east-1",
            "raw": {
                "arn": MULTI_REGION_TRAIL_US_EAST_1["TrailARN"],
                "home_region": "us-east-1",
                "is_logging": None,
                "discovered_via_shadow": True,
            },
        }
        home_item = {
            "id": MULTI_REGION_TRAIL_US_EAST_1["TrailARN"],
            "name": "org-multi-region-trail",
            "type": "cloudtrail_trail",
            "service": "CloudTrail",
            "region": "us-east-1",
            "raw": {
                "arn": MULTI_REGION_TRAIL_US_EAST_1["TrailARN"],
                "home_region": "us-east-1",
                "is_logging": True,
                "discovered_via_shadow": False,
            },
        }
        deduped = local_engine._deduplicate_resources([shadow_item, home_item, shadow_item])
        self.assertEqual(len(deduped), 1)
        self.assertIs(deduped[0]["raw"]["is_logging"], True)
        self.assertFalse(deduped[0]["raw"]["discovered_via_shadow"])

    def test_09_explicit_regions_subset_no_trail_no_account_wide_claim(self):
        """Explicit --regions scan with 0 trails must NOT emit CRITICAL account-wide claim; emits scoped INFO note."""
        sess, _ = _make_ct_session(["eu-west-1"], {"eu-west-1": {"trails": []}})
        report = local_engine.run_local_scan(sess, regions=["eu-west-1"], include_s3_checks=False)

        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(report["summary"]["finding_counts"]["critical"], 0)
        self.assertEqual(len(report["account_advisories"]), 1)
        adv = report["account_advisories"][0]
        self.assertEqual(adv["rule_id"], "CT-000")
        self.assertEqual(adv["severity"], "INFO")
        self.assertEqual(adv.get("advisory_status"), "SELECTED_REGIONS_ONLY")
        self.assertIn("selected region", f"{adv['title']} {adv['why']}".lower())

    def test_10_explicit_regions_subset_with_trail_reports_presence(self):
        """Explicit --regions scan with a healthy local or shadow trail stays COMPLETE with score available,
        zero unscanned-region failures, and never queries regions outside --regions."""
        sess_local, _ = _make_ct_session(
            ["eu-west-1"], {"eu-west-1": {"trails": [SINGLE_REGION_TRAIL_EU_WEST_1]}}
        )
        rep_local = local_engine.run_local_scan(sess_local, regions=["eu-west-1"], include_s3_checks=False)
        self.assertEqual(rep_local["status"], "COMPLETE")
        self.assertTrue(rep_local["summary"]["health_score_available"])
        self.assertEqual(rep_local["coverage"]["failures"], [])
        self.assertEqual(rep_local["permission_checks"]["CloudTrail"]["status"], "PASSED")
        self.assertEqual(rep_local["account_advisories"], [])
        self.assertEqual(len(rep_local["resources"]["cloudtrail_trails"]), 1)

        # Multi-region shadow trail homed in us-east-1 discovered while scanning --regions eu-west-1
        sess_shadow, ct_clients = _make_ct_session(
            ["eu-west-1", "us-east-1"],
            {
                "eu-west-1": {"trails": [MULTI_REGION_TRAIL_US_EAST_1], "status": {"IsLogging": True}},
                "us-east-1": {"trails": [MULTI_REGION_TRAIL_US_EAST_1], "status": {"IsLogging": True}},
            },
        )
        rep_shadow = local_engine.run_local_scan(sess_shadow, regions=["eu-west-1"], include_s3_checks=False)
        self.assertEqual(rep_shadow["account_advisories"], [])
        self.assertEqual(len(rep_shadow["resources"]["cloudtrail_trails"]), 1)
        self.assertEqual(rep_shadow["status"], "COMPLETE")
        self.assertTrue(rep_shadow["summary"]["health_score_available"])
        self.assertEqual(rep_shadow["coverage"]["failures"], [])
        self.assertEqual(rep_shadow["permission_checks"]["CloudTrail"]["status"], "PASSED")
        self.assertEqual(rep_shadow["resources"]["cloudtrail_trails"][0]["status"], "HEALTHY")
        ct_service_row = next(
            s for s in rep_shadow["coverage"]["service_summary"] if s["service"] == "CloudTrail"
        )
        self.assertEqual(ct_service_row["status"], "COMPLETE")
        self.assertIn("CloudTrail", rep_shadow["coverage"]["services_complete"])
        # Must call GetTrailStatus on selected region eu-west-1 with full ARN, NEVER on unselected us-east-1
        ct_clients["eu-west-1"].get_trail_status.assert_called_once_with(
            Name=MULTI_REGION_TRAIL_US_EAST_1["TrailARN"]
        )
        ct_clients["us-east-1"].describe_trails.assert_not_called()
        ct_clients["us-east-1"].get_trail_status.assert_not_called()

    def test_10b_explicit_regions_shadow_trail_logging_disabled_triggers_ct001(self):
        """When a shadow trail in a selected region reports IsLogging=False, CT-001 CRITICAL fires cleanly."""
        sess, ct_clients = _make_ct_session(
            ["eu-west-1", "us-east-1"],
            {
                "eu-west-1": {"trails": [MULTI_REGION_TRAIL_US_EAST_1], "status": {"IsLogging": False}},
                "us-east-1": {"trails": [MULTI_REGION_TRAIL_US_EAST_1], "status": {"IsLogging": False}},
            },
        )
        rep = local_engine.run_local_scan(sess, regions=["eu-west-1"], include_s3_checks=False)
        self.assertEqual(rep["status"], "COMPLETE")
        self.assertTrue(rep["summary"]["health_score_available"])
        self.assertEqual(rep["coverage"]["failures"], [])
        self.assertEqual(rep["permission_checks"]["CloudTrail"]["status"], "PASSED")
        trail = rep["resources"]["cloudtrail_trails"][0]
        self.assertEqual(trail["status"], "CRITICAL")
        self.assertEqual([i["rule_id"] for i in trail["issues"]], ["CT-001"])
        ct_clients["us-east-1"].get_trail_status.assert_not_called()

    def test_10c_explicit_regions_shadow_trail_access_denied_attributes_selected_region(self):
        """Genuine AccessDenied on shadow GetTrailStatus marks INCOMPLETE, MISSING permission, and attributes selected region."""
        denied = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "Not authorized for GetTrailStatus"}},
            "GetTrailStatus",
        )
        sess, ct_clients = _make_ct_session(
            ["eu-west-1", "us-east-1"],
            {
                "eu-west-1": {"trails": [MULTI_REGION_TRAIL_US_EAST_1], "status_error": denied},
                "us-east-1": {"trails": [MULTI_REGION_TRAIL_US_EAST_1]},
            },
        )
        rep = local_engine.run_local_scan(sess, regions=["eu-west-1"], include_s3_checks=False)
        self.assertEqual(rep["status"], "INCOMPLETE")
        self.assertFalse(rep["summary"]["health_score_available"])
        self.assertEqual(rep["permission_checks"]["CloudTrail"]["status"], "MISSING")
        self.assertEqual(len(rep["coverage"]["failures"]), 1)
        fail = rep["coverage"]["failures"][0]
        self.assertEqual(fail["region"], "eu-west-1", "Failure must be attributed to selected region, never unscanned HomeRegion")
        self.assertEqual(fail["category"], "PERMISSION_DENIED")
        self.assertEqual(fail["required_permission"], "cloudtrail:GetTrailStatus")
        ct_clients["us-east-1"].get_trail_status.assert_not_called()

    def test_10d_explicit_regions_shadow_trail_unverifiable_status_is_unassessed_not_collection_failure(self):
        """If GetTrailStatus returns TrailNotFoundException on a shadow replica during --regions scan,
        mark CT-001 UNVERIFIED (not HEALTHY, and NOT a fabricated COLLECTION_ERROR in an unscanned region)."""
        not_found = ClientError(
            {"Error": {"Code": "TrailNotFoundException", "Message": "Trail not found in eu-west-1"}},
            "GetTrailStatus",
        )
        sess, ct_clients = _make_ct_session(
            ["eu-west-1", "us-east-1"],
            {
                "eu-west-1": {"trails": [MULTI_REGION_TRAIL_US_EAST_1], "status_error": not_found},
                "us-east-1": {"trails": [MULTI_REGION_TRAIL_US_EAST_1]},
            },
        )
        rep = local_engine.run_local_scan(sess, regions=["eu-west-1"], include_s3_checks=False)
        self.assertEqual(rep["status"], "INCOMPLETE")
        self.assertFalse(rep["summary"]["health_score_available"])
        # Must NOT invent a collection failure or blame unscanned us-east-1 or mark CloudTrail UNAVAILABLE
        self.assertEqual(rep["coverage"]["failures"], [])
        self.assertEqual(rep["permission_checks"]["CloudTrail"]["status"], "PASSED")
        trail = rep["resources"]["cloudtrail_trails"][0]
        self.assertEqual(trail["status"], "INCOMPLETE", "Unverified shadow trail must never be marked HEALTHY")
        ct001 = next(c for c in trail["assessment"]["checks"] if c["rule_id"] == "CT-001")
        self.assertEqual(ct001["status"], "UNVERIFIED")
        ct_service_row = next(s for s in rep["coverage"]["service_summary"] if s["service"] == "CloudTrail")
        self.assertEqual(
            ct_service_row["status"],
            "INCOMPLETE",
            "CloudTrail service_summary must be INCOMPLETE when a trail has an UNVERIFIED / INCOMPLETE assessment",
        )
        self.assertEqual(ct_service_row["failure_count"], 0)
        self.assertNotIn("CloudTrail", rep["coverage"]["services_complete"])
        ct_clients["us-east-1"].get_trail_status.assert_not_called()

    def test_10e_lambda_handler_unverified_shadow_trail_marks_cloudtrail_service_incomplete(self):
        """Lambda handler service_summary must also mark CloudTrail INCOMPLETE when CT-001 is UNVERIFIED."""
        from unittest.mock import patch
        import lambda_handler

        not_found = ClientError(
            {"Error": {"Code": "TrailNotFoundException", "Message": "Trail not found in eu-west-1"}},
            "GetTrailStatus",
        )
        sess, ct_clients = _make_ct_session(
            ["eu-west-1", "us-east-1"],
            {
                "eu-west-1": {"trails": [MULTI_REGION_TRAIL_US_EAST_1], "status_error": not_found},
                "us-east-1": {"trails": [MULTI_REGION_TRAIL_US_EAST_1]},
            },
        )
        with patch.object(lambda_handler, "assume_role", return_value=sess):
            rep = lambda_handler.run_scan(
                role_arn="arn:aws:iam::123456789012:role/TestRole",
                regions=["eu-west-1"],
            )
        self.assertEqual(rep["status"], "INCOMPLETE")
        self.assertEqual(rep["coverage"]["failures"], [])
        ct_service_row = next(s for s in rep["coverage"]["service_summary"] if s["service"] == "CloudTrail")
        self.assertEqual(ct_service_row["status"], "INCOMPLETE")
        self.assertEqual(ct_service_row["failure_count"], 0)
        self.assertNotIn("CloudTrail", rep["coverage"]["services_complete"])
        ct_clients["us-east-1"].get_trail_status.assert_not_called()

    def test_11_cloudtrail_iam_permission_scope_unchanged(self):
        """Must not add any new CloudTrail IAM permissions."""
        default_actions = api_guard.get_allowed_iam_actions(include_s3=False)
        ct_actions = sorted(a for a in default_actions if a.startswith("cloudtrail:"))
        self.assertEqual(ct_actions, ["cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus"])
        self.assertEqual(len(default_actions), 29)

    def test_12_missing_regional_status_entry_never_emits_critical_ct000(self):
        """Missing regional CloudTrail status entry in scanner_statuses must NEVER allow CRITICAL CT-000."""
        import lambda_handler

        # Only us-east-1 has a COMPLETED status; eu-west-1 is missing from scanner_statuses
        advisories = lambda_handler.build_cloudtrail_account_advisories(
            trails=[],
            scanner_statuses=[
                {"key": "cloudtrail_trails", "region": "us-east-1", "status": "COMPLETED"}
            ],
            target_regions=["us-east-1", "eu-west-1"],
            scan_all_regions=True,
            region_discovery={"status": "COMPLETE"},
        )
        self.assertEqual(len(advisories), 1)
        adv = advisories[0]
        self.assertEqual(adv["rule_id"], "CT-000")
        self.assertEqual(adv["severity"], "INFO", "Missing regional status must NOT emit CRITICAL CT-000")
        self.assertEqual(adv["advisory_status"], "INCOMPLETE_DISCOVERY")
        self.assertEqual(adv["evidence"]["RegionsChecked"], "1")
        self.assertEqual(adv["evidence"]["RegionsUnchecked"], "1")
        self.assertIn("eu-west-1", adv["evidence"]["UncheckedRegions"])

    def test_13_incomplete_or_empty_target_regions_and_explicit_missing_region(self):
        """Incomplete discovery, empty target_regions, or missing explicit region never emit CRITICAL CT-000."""
        import lambda_handler

        # Incomplete status entry -> INFO INCOMPLETE_DISCOVERY
        adv_inc = lambda_handler.build_cloudtrail_account_advisories(
            trails=[],
            scanner_statuses=[
                {"key": "cloudtrail_trails", "region": "us-east-1", "status": "COMPLETED"},
                {"key": "cloudtrail_trails", "region": "eu-west-1", "status": "INCOMPLETE"},
            ],
            target_regions=["us-east-1", "eu-west-1"],
            scan_all_regions=True,
            region_discovery={"status": "COMPLETE"},
        )
        self.assertEqual(adv_inc[0]["severity"], "INFO")
        self.assertEqual(adv_inc[0]["advisory_status"], "INCOMPLETE_DISCOVERY")

        # Empty target_regions -> STATUS_NOT_ESTABLISHED (never CRITICAL)
        adv_empty = lambda_handler.build_cloudtrail_account_advisories(
            trails=[],
            scanner_statuses=[
                {"key": "cloudtrail_trails", "region": "us-east-1", "status": "COMPLETED"}
            ],
            target_regions=[],
            scan_all_regions=True,
            region_discovery={"status": "COMPLETE"},
        )
        self.assertEqual(adv_empty[0]["severity"], "INFO")

        # Explicit --regions scan with one region missing from scanner_statuses -> INFO SELECTED_REGIONS_ONLY
        adv_explicit = lambda_handler.build_cloudtrail_account_advisories(
            trails=[],
            scanner_statuses=[
                {"key": "cloudtrail_trails", "region": "us-east-1", "status": "COMPLETED"}
            ],
            target_regions=["us-east-1", "eu-west-1"],
            scan_all_regions=False,
            region_discovery={"status": "COMPLETE"},
        )
        self.assertEqual(adv_explicit[0]["severity"], "INFO")
        self.assertEqual(adv_explicit[0]["advisory_status"], "SELECTED_REGIONS_ONLY")
        self.assertIn("eu-west-1", adv_explicit[0]["evidence"]["RegionsFailed"])


if __name__ == "__main__":
    unittest.main()
