/**
 * Regression tests for Issue 3 — Incomplete Coverage Summary.
 *
 * Verifies that summarizeCoverage(), classifyCoverageFailure(), and DashboardScreen/CoverageModal
 * surface ALL material causes of incomplete coverage (regional connectivity, scan time-budget
 * expirations, missing IAM permissions, throttling, incomplete resource-dependent checks)
 * without hiding permission failures behind unreachable regions or conflating optional S3 skips.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { buildDemoScanData } from "../src/data/demoScanData.js";
import { SERVICE_COVERAGE_MATRIX } from "../src/utils/constants.js";
import {
  classifyCoverageFailure,
  groupCoverageFailures,
  summarizeCoverage,
} from "../src/utils/coverageSummary.js";
import { evaluateCheckStatus, SECURITY_CHECKS } from "../src/utils/securityChecksCatalog.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(__dirname, "..");

function buildServiceSummary(overrides = {}) {
  return SERVICE_COVERAGE_MATRIX.map((meta) => {
    const ov = overrides[meta.service] || {};
    return {
      service: meta.service,
      scope: meta.scope,
      status: ov.status ?? "COMPLETE",
      resource_count: ov.resource_count ?? 0,
      failure_count: ov.failure_count ?? 0,
      resource_types: meta.resources.map((label) => ({ label })),
    };
  });
}

function summarizeReport(report, resources = []) {
  const skipped = report.coverage?.services_skipped_optional || [];
  const failures = report.coverage?.failures || [];
  const statuses = report.coverage?.scanner_statuses || [];
  const evals = SECURITY_CHECKS.map((check) => ({
    ...check,
    eval: evaluateCheckStatus(check, resources, skipped, failures, statuses),
  }));
  return summarizeCoverage(report, evals, resources);
}

// 1. classifyCoverageFailure must separate TIME_BUDGET_EXCEEDED from connectivity and permissions
assert.equal(
  classifyCoverageFailure({ reason: "Collector exceeded scan time budget" }),
  "TIME_BUDGET_EXCEEDED",
  "Scan time-budget expiration must classify as TIME_BUDGET_EXCEEDED, not COLLECTION_ERROR"
);
assert.equal(
  classifyCoverageFailure({
    reason: "Could not read bucket policy status: AccessDenied",
    required_permission: "s3:GetBucketPolicyStatus",
  }),
  "PERMISSION_DENIED"
);
assert.equal(
  classifyCoverageFailure({
    reason: "AWS regional endpoint ec2.me-south-1.amazonaws.com unreachable (connect timed out after 4.0s)",
  }),
  "ENDPOINT_UNREACHABLE"
);
assert.equal(
  classifyCoverageFailure({
    reason: "An error occurred (ThrottlingException) when calling DescribeDBInstances: Rate exceeded",
  }),
  "THROTTLING_OR_TRANSIENT"
);

// 2. Demo Mode: has BOTH unreachable me-south-1 AND S3 AccessDenied (s3:GetBucketPolicyStatus)
{
  const demo = buildDemoScanData();
  const demoResources = Object.values(demo.resources).flat();
  const cov = summarizeReport(demo, demoResources);

  assert.equal(typeof cov.incompleteSummaryText, "string", "summarizeCoverage must expose incompleteSummaryText");
  assert.ok(
    cov.incompleteSummaryText.includes("me-south-1"),
    `Demo incompleteSummaryText must mention unreachable region me-south-1: ${cov.incompleteSummaryText}`
  );
  assert.ok(
    /permission/i.test(cov.incompleteSummaryText) && cov.incompleteSummaryText.includes("S3"),
    `Demo incompleteSummaryText must ALSO mention missing S3 permission failure: ${cov.incompleteSummaryText}`
  );
  assert.ok(
    /permission/i.test(cov.rulesSummaryText),
    `Demo rulesSummaryText must mention missing permission alongside unreachable region: ${cov.rulesSummaryText}`
  );
}

// 3. Regional failure ONLY
{
  const report = {
    status: "INCOMPLETE",
    partial: true,
    coverage: {
      status: "INCOMPLETE",
      regions_scanned: ["us-east-1", "me-south-1"],
      regions_succeeded: ["us-east-1"],
      regions_failed: ["me-south-1"],
      services_skipped_optional: ["S3"],
      service_summary: buildServiceSummary({
        S3: { status: "SKIPPED_OPTIONAL", resource_count: 0, failure_count: 0 },
        EC2: { status: "INCOMPLETE", failure_count: 1 },
      }),
      failures: [
        {
          service: "EC2",
          label: "EC2 Instances",
          region: "me-south-1",
          reason: "AWS regional endpoint ec2.me-south-1.amazonaws.com unreachable (connect timed out after 4.0s)",
          required_permission: null,
        },
      ],
      scanner_statuses: [],
    },
  };
  const cov = summarizeReport(report);
  assert.ok(cov.incompleteSummaryText.includes("me-south-1"));
  assert.ok(!/permission/i.test(cov.incompleteSummaryText), "Regional-only failure must not claim missing permissions");
  assert.ok(!/time budget|timed out/i.test(cov.incompleteSummaryText));
}

// 4. Permission failure ONLY
{
  const report = {
    status: "INCOMPLETE",
    partial: true,
    coverage: {
      status: "INCOMPLETE",
      regions_scanned: ["us-east-1"],
      regions_succeeded: [],
      regions_failed: ["us-east-1"],
      services_skipped_optional: ["S3"],
      service_summary: buildServiceSummary({
        S3: { status: "SKIPPED_OPTIONAL", resource_count: 0, failure_count: 0 },
        RDS: { status: "INCOMPLETE", failure_count: 1 },
      }),
      failures: [
        {
          service: "RDS",
          label: "RDS Databases",
          region: "us-east-1",
          reason: "An error occurred (AccessDenied) when calling DescribeDBInstances: Not authorized",
          required_permission: "rds:DescribeDBInstances",
        },
      ],
      scanner_statuses: [],
    },
  };
  const cov = summarizeReport(report);
  assert.ok(/missing .*permission/i.test(cov.incompleteSummaryText), cov.incompleteSummaryText);
  assert.ok(cov.incompleteSummaryText.includes("RDS"), cov.incompleteSummaryText);
  assert.ok(
    !/couldn't be reached|unreachable/i.test(cov.incompleteSummaryText),
    `Permission-only failure must NOT say region couldn't be reached: ${cov.incompleteSummaryText}`
  );
}

// 5. Time-budget expiration ONLY
{
  const report = {
    status: "INCOMPLETE",
    partial: true,
    coverage: {
      status: "INCOMPLETE",
      regions_scanned: ["us-east-1", "ap-southeast-7"],
      regions_succeeded: ["us-east-1"],
      regions_failed: ["ap-southeast-7"],
      services_skipped_optional: ["S3"],
      service_summary: buildServiceSummary({
        S3: { status: "SKIPPED_OPTIONAL", resource_count: 0, failure_count: 0 },
        EC2: { status: "INCOMPLETE", failure_count: 1 },
      }),
      failures: [
        {
          service: "EC2",
          label: "EC2 Instances",
          region: "ap-southeast-7",
          reason: "Collector exceeded scan time budget",
          required_permission: null,
        },
      ],
      scanner_statuses: [],
    },
  };
  const cov = summarizeReport(report);
  const grouped = groupCoverageFailures(report.coverage.failures);
  assert.equal(grouped.timeBudgetFailures?.length, 1, "Time-budget failures must be grouped separately");
  assert.equal(grouped.nonConnectivityFailures.length, 0, "Time-budget failure must not land in service/permission failures");
  assert.ok(/time budget|timed out/i.test(cov.incompleteSummaryText), cov.incompleteSummaryText);
  assert.ok(cov.incompleteSummaryText.includes("ap-southeast-7"), cov.incompleteSummaryText);
  assert.ok(!/permission/i.test(cov.incompleteSummaryText));
  assert.ok(!/couldn't be reached/i.test(cov.incompleteSummaryText));
}

// 6. Mixed regional failure + time-budget expiration + missing IAM permission + throttling
{
  const report = {
    status: "INCOMPLETE",
    partial: true,
    coverage: {
      status: "INCOMPLETE",
      regions_scanned: ["us-east-1", "me-south-1", "ap-southeast-7", "eu-west-1"],
      regions_succeeded: ["us-east-1"],
      regions_failed: ["me-south-1", "ap-southeast-7", "eu-west-1"],
      services_skipped_optional: ["S3"],
      service_summary: buildServiceSummary({
        S3: { status: "SKIPPED_OPTIONAL", resource_count: 0, failure_count: 0 },
        EC2: { status: "INCOMPLETE", failure_count: 2 },
        RDS: { status: "INCOMPLETE", failure_count: 1 },
        Lambda: { status: "INCOMPLETE", failure_count: 1 },
      }),
      failures: [
        {
          service: "EC2",
          label: "EC2 Instances",
          region: "me-south-1",
          reason: "AWS regional endpoint ec2.me-south-1.amazonaws.com unreachable",
          required_permission: null,
        },
        {
          service: "EC2",
          label: "EC2 Instances",
          region: "ap-southeast-7",
          reason: "Collector exceeded scan time budget",
          required_permission: null,
        },
        {
          service: "RDS",
          label: "RDS Databases",
          region: "us-east-1",
          reason: "AccessDenied: not authorized",
          required_permission: "rds:DescribeDBInstances",
        },
        {
          service: "Lambda",
          label: "Lambda Functions",
          region: "eu-west-1",
          reason: "ThrottlingException: Rate exceeded",
          required_permission: null,
        },
      ],
      scanner_statuses: [],
    },
  };
  const cov = summarizeReport(report);
  assert.ok(cov.incompleteSummaryText.includes("me-south-1"), "Must mention unreachable region");
  assert.ok(cov.incompleteSummaryText.includes("ap-southeast-7"), "Must mention timed-out region");
  assert.ok(/permission/i.test(cov.incompleteSummaryText) && cov.incompleteSummaryText.includes("RDS"), "Must mention missing permission");
  assert.ok(/throttl/i.test(cov.incompleteSummaryText), "Must mention throttling");
  assert.ok(!cov.incompleteSummaryText.includes("S3"), "Must NOT blame intentionally skipped optional S3 as a failure");
}

// 7. Optional S3 skipped without permission failure -> COMPLETE, 0 permission failures
{
  const report = {
    status: "COMPLETE",
    partial: false,
    coverage: {
      status: "COMPLETE",
      regions_scanned: ["us-east-1"],
      regions_succeeded: ["us-east-1"],
      regions_failed: [],
      services_skipped_optional: ["S3"],
      service_summary: buildServiceSummary({
        S3: { status: "SKIPPED_OPTIONAL", resource_count: 0, failure_count: 0 },
      }),
      failures: [],
      scanner_statuses: [],
    },
  };
  const cov = summarizeReport(report);
  assert.equal(cov.isIncomplete, false);
  assert.equal(cov.permissionFailures.length, 0);
  assert.deepEqual(cov.skippedOptionalServices, ["S3"]);
  assert.ok(cov.serviceSummaryText.includes("S3 skipped"));
}

// 8. Incomplete resource-dependent check (without collector failure) & not-applicable rules
{
  const incompleteUser = {
    id: "AIDA123",
    name: "deploy-user",
    type: "iam_user",
    service: "IAM",
    region: "global",
    status: "INCOMPLETE",
    issues: [],
    assessment: {
      status: "INCOMPLETE",
      checks: [
        { rule_id: "IAM-009", status: "CHECK_FAILED", reason: "Missing required AWS configuration field(s): has_login_profile" },
        { rule_id: "IAM-010", status: "PASSED" },
        { rule_id: "IAM-011", status: "PASSED" },
      ],
    },
  };
  const report = {
    status: "INCOMPLETE",
    partial: true,
    coverage: {
      status: "INCOMPLETE",
      regions_scanned: ["us-east-1"],
      regions_succeeded: ["us-east-1"],
      regions_failed: [],
      services_skipped_optional: ["S3"],
      service_summary: buildServiceSummary({
        S3: { status: "SKIPPED_OPTIONAL", resource_count: 0, failure_count: 0 },
        IAM: { status: "INCOMPLETE", resource_count: 1, failure_count: 0 },
      }),
      failures: [],
      scanner_statuses: [],
    },
  };
  const cov = summarizeReport(report, [incompleteUser]);
  assert.equal(cov.isIncomplete, true);
  assert.equal(cov.incompleteResourceCount, 1);
  assert.ok(cov.rulesNotApplicable > 0, "Must track resource-dependent checks with no matching resources");
  assert.ok(
    /incomplete resource|check/i.test(cov.incompleteSummaryText),
    `Must explain incomplete resource check clearly: ${cov.incompleteSummaryText}`
  );
}

// 9. DashboardScreen must render coverageSummary.incompleteSummaryText (never hardcode regionsFailed-only short-circuit)
const dashSrc = fs.readFileSync(path.join(frontendRoot, "src", "pages", "DashboardScreen.jsx"), "utf8");
assert.ok(
  dashSrc.includes("coverageSummary.incompleteSummaryText"),
  "DashboardScreen.jsx must render coverageSummary.incompleteSummaryText so missing permissions are never hidden"
);

console.log("All Issue 3 incomplete coverage summary assertions passed.");
