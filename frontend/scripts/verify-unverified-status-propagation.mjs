/**
 * End-to-end backend-to-frontend regression tests for UNVERIFIED check status propagation.
 *
 * Generates real backend scan reports directly from `backend/local_engine.run_local_scan()`
 * (using mocked boto3 clients — zero live AWS calls) for three scenarios:
 *   1. `test_10d` (UNVERIFIED): explicit `--regions eu-west-1` shadow trail where GetTrailStatus
 *      returns TrailNotFoundException -> CT-001 is UNVERIFIED, no collection failure.
 *   2. `test_10c` (CHECK_FAILED): explicit `--regions eu-west-1` shadow trail where GetTrailStatus
 *      returns AccessDeniedException -> CT-001 is CHECK_FAILED with genuine permission failure.
 *   3. `test_10` (PASSED): explicit `--regions eu-west-1` shadow trail where GetTrailStatus succeeds
 *      with IsLogging=True -> CT-001 is PASSED and CloudTrail is COMPLETE.
 *
 * Verifies the complete path through `parseLocalAssessmentReport`, `evaluateCheckStatus`,
 * `summarizeCoverage`, `computeScore`, and `compareScans`.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { parseLocalAssessmentReport } from "../src/utils/reportImporter.js";
import { SECURITY_CHECKS, evaluateCheckStatus } from "../src/utils/securityChecksCatalog.js";
import { summarizeCoverage } from "../src/utils/coverageSummary.js";
import { computeScore } from "../src/utils/securityScore.js";
import { compareScans } from "../src/utils/scanComparison.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..");
const pythonBin = process.env.PYTHON_BIN || "python3";

const PYTHON_REPORT_GENERATOR = `
import json, os, sys
from unittest.mock import MagicMock
from botocore.exceptions import ClientError

sys.path.insert(0, os.path.join(sys.argv[1], "backend"))
import local_engine
import test_issue2_cloudtrail_detection as ct_tests

# 1. test_10d: UNVERIFIED shadow trail (TrailNotFoundException on shadow endpoint)
not_found = ClientError(
    {"Error": {"Code": "TrailNotFoundException", "Message": "Trail not found in eu-west-1"}},
    "GetTrailStatus",
)
sess_unv, _ = ct_tests._make_ct_session(
    ["eu-west-1", "us-east-1"],
    {
        "eu-west-1": {"trails": [ct_tests.MULTI_REGION_TRAIL_US_EAST_1], "status_error": not_found},
        "us-east-1": {"trails": [ct_tests.MULTI_REGION_TRAIL_US_EAST_1]},
    },
)
rep_unverified = local_engine.run_local_scan(sess_unv, regions=["eu-west-1"], include_s3_checks=False)

# 2. test_10c: CHECK_FAILED shadow trail (AccessDeniedException on shadow endpoint)
denied = ClientError(
    {"Error": {"Code": "AccessDeniedException", "Message": "User is not authorized to perform: cloudtrail:GetTrailStatus"}},
    "GetTrailStatus",
)
sess_denied, _ = ct_tests._make_ct_session(
    ["eu-west-1", "us-east-1"],
    {
        "eu-west-1": {"trails": [ct_tests.MULTI_REGION_TRAIL_US_EAST_1], "status_error": denied},
        "us-east-1": {"trails": [ct_tests.MULTI_REGION_TRAIL_US_EAST_1]},
    },
)
rep_check_failed = local_engine.run_local_scan(sess_denied, regions=["eu-west-1"], include_s3_checks=False)

# 3. test_10: PASSED healthy verified shadow trail
sess_ok, _ = ct_tests._make_ct_session(
    ["eu-west-1", "us-east-1"],
    {
        "eu-west-1": {"trails": [ct_tests.MULTI_REGION_TRAIL_US_EAST_1]},
        "us-east-1": {"trails": [ct_tests.MULTI_REGION_TRAIL_US_EAST_1]},
    },
)
rep_passed = local_engine.run_local_scan(sess_ok, regions=["eu-west-1"], include_s3_checks=False)

print(json.dumps({
    "unverified": rep_unverified,
    "check_failed": rep_check_failed,
    "passed": rep_passed,
}))
`;

const rawJson = execFileSync(pythonBin, ["-c", PYTHON_REPORT_GENERATOR, repoRoot], {
  encoding: "utf8",
  maxBuffer: 10 * 1024 * 1024,
});
const generated = JSON.parse(rawJson);

function runFrontendPipeline(rawReport) {
  const imported = parseLocalAssessmentReport(JSON.stringify(rawReport), "report.json");
  const allResources = Object.values(imported.resources || {}).flat();
  const coverage = imported.coverage || {};
  const skippedOptional = coverage.services_skipped_optional || [];
  const failures = coverage.failures || [];
  const scannerStatuses = coverage.scanner_statuses || [];
  const catalog = Array.isArray(coverage.rules_catalog) && coverage.rules_catalog.length > 0
    ? coverage.rules_catalog
    : SECURITY_CHECKS;

  const evaluatedChecks = catalog.map((check) => ({
    ...check,
    eval: evaluateCheckStatus(check, allResources, skippedOptional, failures, scannerStatuses),
  }));
  const coverageSummary = summarizeCoverage(imported, evaluatedChecks, allResources);
  const scoreData = computeScore(allResources, coverageSummary.isIncomplete, imported.account_advisories || []);
  return { imported, allResources, evaluatedChecks, coverageSummary, scoreData };
}

// ---------------------------------------------------------------------------
// 1. UNVERIFIED scenario (test_10d)
// ---------------------------------------------------------------------------
const unv = runFrontendPipeline(generated.unverified);
const unvCt001 = unv.evaluatedChecks.find((c) => c.id === "CT-001");
const unvCt002 = unv.evaluatedChecks.find((c) => c.id === "CT-002");
const unvCt003 = unv.evaluatedChecks.find((c) => c.id === "CT-003");

assert.ok(unvCt001, "CT-001 must exist in evaluatedChecks");
assert.equal(
  unvCt001.eval.status,
  "UNVERIFIED",
  `evaluateCheckStatus() must return UNVERIFIED for an unverified CT-001 check, got ${unvCt001.eval.status}`
);
assert.notEqual(unvCt001.eval.status, "PASSED", "UNVERIFIED CT-001 must NEVER display as PASSED");
assert.notEqual(unvCt001.eval.status, "CHECK_FAILED", "UNVERIFIED CT-001 must stay distinct from CHECK_FAILED");
assert.equal(unvCt001.eval.unverifiedCount, 1);
assert.match(
  unvCt001.eval.reason || "",
  /TrailNotFoundException|HomeRegion|eu-west-1/i,
  "evaluateCheckStatus() must preserve the original UNVERIFIED reason"
);
// CT-002 and CT-003 genuinely passed on the same trail
assert.equal(unvCt002.eval.status, "PASSED");
assert.equal(unvCt003.eval.status, "PASSED");

// Coverage & service summary for test_10d
const unvCtService = unv.coverageSummary.serviceRows.find((s) => s.service === "CloudTrail");
assert.equal(
  unvCtService?.status,
  "INCOMPLETE",
  `CloudTrail service must be INCOMPLETE when CT-001 is UNVERIFIED, got ${unvCtService?.status}`
);
assert.equal(
  unv.coverageSummary.servicesCompleteCount,
  8,
  `servicesCompleteCount must be 8/9 (not 9/9) when CloudTrail is incomplete, got ${unv.coverageSummary.servicesCompleteCount}`
);
assert.equal(unv.coverageSummary.servicesTargetCount, 9);
assert.equal(
  unv.coverageSummary.rulesEvaluated,
  38,
  `rulesEvaluated must be 38/43 (excluding 1 UNVERIFIED + 4 S3 skipped), got ${unv.coverageSummary.rulesEvaluated}`
);
assert.equal(unv.coverageSummary.rulesUnverified, 1, "rulesUnverified must count the UNVERIFIED CT-001 check");
assert.equal(unv.coverageSummary.rulesFailed, 0, "UNVERIFIED must NOT be miscounted as rulesFailed");
assert.equal(unv.coverageSummary.rulesSkippedOptional, 4);
assert.equal(unv.coverageSummary.isIncomplete, true);
assert.equal(unv.coverageSummary.coverageStatusLabel, "INCOMPLETE");
assert.equal(unv.scoreData.score, null, "Health score must stay withheld when CT-001 is UNVERIFIED");
assert.match(unv.coverageSummary.serviceSummaryText, /8\/9 services complete/);
assert.match(unv.coverageSummary.rulesSummaryText, /38\/43 rules evaluated/);
assert.match(unv.coverageSummary.rulesSummaryText, /1 unverified/);
assert.equal(unv.coverageSummary.unverifiedChecks.length, 1);
assert.equal(unv.coverageSummary.unverifiedChecks[0].ruleId, "CT-001");
assert.match(unv.coverageSummary.incompleteSummaryText, /CT-001|verified/i);

// Defensive frontend test: even if an older/tampered report declares CloudTrail COMPLETE in service_summary
// while its trail has assessment.status="INCOMPLETE", summarizeCoverage() must STILL mark CloudTrail INCOMPLETE!
const tamperedUnv = structuredClone(generated.unverified);
const tamperedCtRow = tamperedUnv.coverage.service_summary.find((s) => s.service === "CloudTrail");
tamperedCtRow.status = "COMPLETE";
const tamperedResult = runFrontendPipeline(tamperedUnv);
const tamperedCtService = tamperedResult.coverageSummary.serviceRows.find((s) => s.service === "CloudTrail");
assert.equal(
  tamperedCtService?.status,
  "INCOMPLETE",
  "Frontend summarizeCoverage() must defensively downgrade COMPLETE service row when a resource assessment is INCOMPLETE"
);
assert.equal(tamperedResult.coverageSummary.servicesCompleteCount, 8);
assert.equal(tamperedResult.coverageSummary.rulesEvaluated, 38);
assert.equal(tamperedResult.coverageSummary.rulesUnverified, 1);

// Scan comparison safety: a previously failing CT-001 finding must NEVER be marked resolved when current scan is UNVERIFIED
const prevWithCt001Violation = structuredClone(generated.passed);
prevWithCt001Violation.resources.cloudtrail_trails[0].status = "CRITICAL";
prevWithCt001Violation.resources.cloudtrail_trails[0].issues = [
  {
    rule_id: "CT-001",
    severity: "CRITICAL",
    category: "Security Risk",
    service: "CloudTrail",
    title: "CloudTrail trail logging is disabled",
  },
];
const prevResources = Object.values(prevWithCt001Violation.resources || {}).flat();
const currResources = Object.values(generated.unverified.resources || {}).flat();
const cmp = compareScans(prevResources, currResources, {
  prevReport: prevWithCt001Violation,
  currReport: generated.unverified,
});
assert.equal(cmp.resolved.length, 0, "Previous CT-001 violation must NEVER be marked resolved when current check is UNVERIFIED");
assert.equal(cmp.unverified.length, 1);

// ---------------------------------------------------------------------------
// 2. Genuine CHECK_FAILED scenario (test_10c — AccessDeniedException)
// ---------------------------------------------------------------------------
const denied = runFrontendPipeline(generated.check_failed);
const deniedCt001 = denied.evaluatedChecks.find((c) => c.id === "CT-001");
assert.equal(deniedCt001.eval.status, "CHECK_FAILED");
assert.equal(denied.coverageSummary.serviceRows.find((s) => s.service === "CloudTrail")?.status, "INCOMPLETE");
assert.equal(denied.coverageSummary.servicesCompleteCount, 8);
assert.ok(denied.coverageSummary.rulesFailed >= 1);
assert.equal(denied.coverageSummary.permissionFailures.length, 1);
assert.equal(denied.coverageSummary.unverifiedChecks.length, 0);
assert.equal(denied.scoreData.score, null);

// ---------------------------------------------------------------------------
// 3. Healthy verified scenario (test_10 — IsLogging=True via shadow ARN)
// ---------------------------------------------------------------------------
const passed = runFrontendPipeline(generated.passed);
const passedCt001 = passed.evaluatedChecks.find((c) => c.id === "CT-001");
assert.equal(passedCt001.eval.status, "PASSED");
assert.equal(passed.coverageSummary.serviceRows.find((s) => s.service === "CloudTrail")?.status, "COMPLETE");
assert.equal(passed.coverageSummary.servicesCompleteCount, 9);
assert.equal(passed.coverageSummary.rulesEvaluated, 39);
assert.equal(passed.coverageSummary.rulesUnverified, 0);
assert.equal(passed.coverageSummary.rulesFailed, 0);
assert.equal(passed.coverageSummary.isIncomplete, false);
assert.equal(passed.scoreData.score, 100);

console.log("All UNVERIFIED status propagation backend-to-frontend assertions passed.");
