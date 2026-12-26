import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { computeScore, normalizeCategory } from "../src/utils/securityScore.js";
import { evaluateCheckStatus, SECURITY_CHECKS } from "../src/utils/securityChecksCatalog.js";
import {
  classifyCoverageFailure,
  groupCoverageFailures,
  summarizeCoverage,
  validateServiceCoverageMetadata,
} from "../src/utils/coverageSummary.js";
import { SERVICE_COVERAGE_MATRIX } from "../src/utils/constants.js";
import { buildDemoScanData } from "../src/data/demoScanData.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(__dirname, "..");

// 1. Severity count distribution matches 13 CRITICAL / 20 WARNING / 3 UNUSED / 7 INFO = 43 rules
assert.equal(SECURITY_CHECKS.length, 43, "Expected exactly 43 deterministic rules");
const sevCounts = SECURITY_CHECKS.reduce((acc, c) => {
  acc[c.severity] = (acc[c.severity] || 0) + 1;
  return acc;
}, {});
assert.deepEqual(sevCounts, { CRITICAL: 13, WARNING: 20, UNUSED: 3, INFO: 7 });

// 2. Distinct check states: SKIPPED_OPTIONAL, NOT_APPLICABLE (No Resources), CHECK_FAILED, PASSED, REVIEW, VIOLATED
const rdsCheck = SECURITY_CHECKS.find((c) => c.id === "RDS-001");
const s3Check = SECURITY_CHECKS.find((c) => c.id === "S3-002");

// 2a. Zero resources + clean collection -> NOT_APPLICABLE ("No resources in account")
const zeroClean = evaluateCheckStatus(rdsCheck, [], [], [], [{ service: "RDS", status: "COMPLETED" }]);
assert.equal(zeroClean.status, "NOT_APPLICABLE");
assert.equal(zeroClean.label, "No resources in account");

// 2b. Zero resources + failed collection (AccessDenied) -> CHECK_FAILED (NEVER "No resources" or "PASSED")
const zeroFailed = evaluateCheckStatus(
  rdsCheck,
  [],
  [],
  [{ service: "RDS", reason: "AccessDenied" }],
  [{ service: "RDS", status: "FAILED" }]
);
assert.equal(zeroFailed.status, "CHECK_FAILED");

// 2c. Partial resource check failure (1 passed, 1 CHECK_FAILED) -> CHECK_FAILED (NEVER "PASSED")
const partialFailed = evaluateCheckStatus(
  rdsCheck,
  [
    { id: "db-1", name: "db-1", type: "rds_instance", status: "HEALTHY", assessment: { status: "COMPLETE", checks: [{ rule_id: "RDS-001", status: "PASSED" }] }, issues: [] },
    { id: "db-2", name: "db-2", type: "rds_instance", status: "INCOMPLETE", assessment: { status: "INCOMPLETE", checks: [{ rule_id: "RDS-001", status: "CHECK_FAILED" }] }, issues: [] },
  ],
  []
);
assert.equal(partialFailed.status, "CHECK_FAILED");
assert.ok(partialFailed.label.includes("1 verified, 1 failed"));

// 2d. Skipped optional S3 -> SKIPPED_OPTIONAL (never PASSED)
assert.equal(evaluateCheckStatus(s3Check, [], ["S3"]).status, "SKIPPED_OPTIONAL");

// 3. Health score integrity: CT-000 account advisory deducts -10 (empty unlogged account is NOT 100/100)
const scoreWithCt000 = computeScore(
  [],
  false,
  [{ rule_id: "CT-000", severity: "CRITICAL", category: "Security Risk" }]
);
assert.equal(scoreWithCt000.isAvailable, true);
assert.equal(scoreWithCt000.score, 90);
assert.equal(scoreWithCt000.critical, 1);

// 3b. Incomplete mandatory coverage ALWAYS withholds score even with 0 findings
const scoreIncomplete = computeScore([], true, []);
assert.equal(scoreIncomplete.isAvailable, false);
assert.equal(scoreIncomplete.score, null);
assert.equal(scoreIncomplete.label, "Unavailable");

// 4. Verify ALL href links in SetupScreen.jsx use absolute https:// URLs (zero relative links that 404 on static site)
const setupSrc = fs.readFileSync(path.join(frontendRoot, "src", "pages", "SetupScreen.jsx"), "utf8");
const hrefMatches = [...setupSrc.matchAll(/href="([^"]+)"/g)].map((m) => m[1]);
assert.ok(hrefMatches.length >= 4, "Expected external links in SetupScreen.jsx");
for (const href of hrefMatches) {
  assert.ok(href.startsWith("https://"), `SetupScreen.jsx link must be absolute https:// URL, got: ${href}`);
}

// 5. Stage 4B.1: Honest coverage summary, rule evaluation counts, missing coverage fallback, tile semantics, IGW-001, and Live Demo CTA

// 5a. Live Demo coverage counts (10 supported, 8 complete, 2 failures — never 10/10 or 43 rules checked)
const demo = buildDemoScanData();
const demoResources = Object.values(demo.resources).flat();
const demoEvaluatedChecks = SECURITY_CHECKS.map((check) => ({
  ...check,
  eval: evaluateCheckStatus(check, demoResources, [], demo.coverage.failures, []),
}));
const demoCov = summarizeCoverage(demo, demoEvaluatedChecks, demoResources);
assert.equal(demoCov.servicesSupportedTotal, 10);
assert.equal(demoCov.servicesCompleteCount, 8, "Live Demo must report exactly 8 completed services");
assert.equal(demoCov.servicesTargetCount, 10);
assert.equal(demoCov.servicesFailedCount, 2, "Live Demo must report exactly 2 failed/incomplete services");
assert.equal(demoCov.isIncomplete, true);
assert.equal(demoCov.coverageStatusLabel, "INCOMPLETE");
assert.equal(demoCov.serviceSummaryText, "8/10 services complete");
assert.ok(demoCov.rulesFailed > 0, "Live Demo must reflect failed rules");
assert.ok(demoCov.rulesEvaluated < 43, "Live Demo must not claim all 43 rules evaluated");
assert.ok(!demoCov.rulesSummaryText.includes("43 rules checked"), "Must never claim 43 rules checked on incomplete scan");
assert.equal(demo.resources.ec2_instances[0].raw.private_ip, undefined, "Demo EC2 raw should match real ec2.py (no private_ip)");
assert.ok(demo.resources.security_groups[0].issues[0].impact, "Demo findings should include impact context");

// 5b. Default scan with S3 skipped (9/9 complete, 4 S3 rules skipped -> 39/43 rules evaluated)
const defaultServiceSummary = demo.coverage.service_summary.map((s) =>
  s.service === "S3"
    ? { ...s, status: "SKIPPED_OPTIONAL", resource_count: 0, failure_count: 0 }
    : { ...s, status: "COMPLETE", failure_count: 0 }
);
const defaultScan = {
  schema_version: "aws-clarity-report/v1",
  status: "COMPLETE",
  partial: false,
  regions: ["us-east-1"],
  coverage: {
    status: "COMPLETE",
    is_partial: false,
    services_skipped_optional: ["S3"],
    service_summary: defaultServiceSummary,
    regions_scanned: ["us-east-1"],
    regions_succeeded: ["us-east-1"],
    regions_failed: [],
    failures: [],
    scanner_statuses: [{ service: "EC2", status: "COMPLETED" }],
  },
};
const defaultChecks = SECURITY_CHECKS.map((check) => ({
  ...check,
  eval: evaluateCheckStatus(check, [], ["S3"], [], defaultScan.coverage.scanner_statuses),
}));
const defaultCov = summarizeCoverage(defaultScan, defaultChecks, []);
assert.equal(defaultCov.isIncomplete, false);
assert.equal(defaultCov.servicesCompleteCount, 9);
assert.equal(defaultCov.servicesTargetCount, 9);
assert.equal(defaultCov.servicesSkippedCount, 1);
assert.equal(defaultCov.rulesEvaluated, 39);
assert.equal(defaultCov.rulesSkippedOptional, 4);
assert.equal(defaultCov.rulesFailed, 0);
assert.equal(defaultCov.serviceSummaryText, "9/9 services complete (S3 skipped)");
assert.equal(defaultCov.rulesSummaryText, "39/43 rules evaluated (4 skipped)");

// 5c. One or more failed services accurately lowers completed service count and marks INCOMPLETE
const failedSvcSummary = defaultServiceSummary.map((s) =>
  s.service === "RDS" ? { ...s, status: "INCOMPLETE", failure_count: 1 } : s
);
const failedSvcScan = {
  ...defaultScan,
  status: "INCOMPLETE",
  partial: true,
  coverage: {
    ...defaultScan.coverage,
    status: "INCOMPLETE",
    service_summary: failedSvcSummary,
    failures: [{ service: "RDS", region: "us-east-1", reason: "AccessDenied" }],
    scanner_statuses: [{ service: "RDS", status: "FAILED" }],
  },
};
const failedSvcChecks = SECURITY_CHECKS.map((check) => ({
  ...check,
  eval: evaluateCheckStatus(check, [], ["S3"], failedSvcScan.coverage.failures, failedSvcScan.coverage.scanner_statuses),
}));
const failedSvcCov = summarizeCoverage(failedSvcScan, failedSvcChecks, []);
assert.equal(failedSvcCov.isIncomplete, true);
assert.equal(failedSvcCov.servicesCompleteCount, 8);
assert.equal(failedSvcCov.servicesTargetCount, 9);
assert.equal(failedSvcCov.rulesEvaluated, 35);
assert.equal(failedSvcCov.rulesFailed, 4);
assert.equal(failedSvcCov.rulesSkippedOptional, 4);

// 5d. Missing service_summary -> NEVER manufactures COMPLETE; marks UNKNOWN & withholds score
const missingSummaryScan = {
  schema_version: "aws-clarity-report/v1",
  status: "COMPLETE",
  coverage: { status: "COMPLETE", failures: [] },
};
const missingSummaryCov = summarizeCoverage(missingSummaryScan, defaultChecks, []);
assert.equal(missingSummaryCov.coverageMetadataMissing, true);
assert.equal(missingSummaryCov.isIncomplete, true);
assert.equal(missingSummaryCov.coverageStatusLabel, "UNKNOWN");
assert.equal(missingSummaryCov.servicesCompleteCount, 0);
assert.ok(
  missingSummaryCov.serviceRows.every((row) => row.status === "UNKNOWN"),
  "Missing service_summary must mark all services UNKNOWN, never COMPLETE"
);
assert.equal(missingSummaryCov.rulesSummaryText, "43 rules available (coverage unverified)");

// 5e. Completely missing coverage metadata -> UNKNOWN & incomplete
const missingCoverageCov = summarizeCoverage({ schema_version: "aws-clarity-report/v1" }, defaultChecks, []);
assert.equal(missingCoverageCov.coverageMetadataMissing, true);
assert.equal(missingCoverageCov.isIncomplete, true);
assert.equal(missingCoverageCov.coverageStatusLabel, "UNKNOWN");

// 5f. Incomplete resource assessment with otherwise complete summary -> forces INCOMPLETE & withholds score
const incompleteResource = {
  id: "role-1",
  status: "INCOMPLETE",
  assessment: { status: "INCOMPLETE", checks: [{ rule_id: "IAM-001", status: "CHECK_FAILED" }] },
  issues: [],
};
const incompleteResCov = summarizeCoverage(defaultScan, defaultChecks, [incompleteResource]);
assert.equal(incompleteResCov.isIncomplete, true);
assert.equal(incompleteResCov.incompleteResourceCount, 1);
const incompleteResScore = computeScore([incompleteResource], incompleteResCov.isIncomplete, []);
assert.equal(incompleteResScore.isAvailable, false);
assert.equal(incompleteResScore.score, null);

// 5g. Dashboard tile count semantics & IGW-001 category correctness
assert.equal(
  normalizeCategory("Operational Concern", "UNUSED"),
  "Operational Concern",
  "IGW-001 (UNUSED + Operational Concern) must not be reclassified as Potential Cost Waste"
);
assert.equal(normalizeCategory("Potential Cost Waste", "UNUSED"), "Potential Cost Waste");
assert.equal(normalizeCategory(undefined, "UNUSED"), "Potential Cost Waste");

const mixedResources = [
  {
    id: "igw-unattached",
    status: "UNUSED",
    assessment: { status: "COMPLETE", checks: [{ rule_id: "IGW-001", status: "VIOLATED" }] },
    issues: [{ rule_id: "IGW-001", severity: "UNUSED", category: "Operational Concern" }],
  },
  {
    id: "user-both-crit-and-warn",
    status: "CRITICAL",
    assessment: { status: "COMPLETE", checks: [{ rule_id: "IAM-009", status: "VIOLATED" }, { rule_id: "IAM-010", status: "VIOLATED" }] },
    issues: [
      { rule_id: "IAM-009", severity: "CRITICAL", category: "Security Risk" },
      { rule_id: "IAM-010", severity: "WARNING", category: "Security Risk" },
    ],
  },
  {
    id: "eip-idle",
    status: "UNUSED",
    assessment: { status: "COMPLETE", checks: [{ rule_id: "EIP-001", status: "VIOLATED" }] },
    issues: [{ rule_id: "EIP-001", severity: "UNUSED", category: "Potential Cost Waste" }],
  },
  {
    id: "vpc-clean",
    status: "HEALTHY",
    assessment: { status: "COMPLETE", checks: [{ rule_id: "VPC-001", status: "PASSED" }] },
    issues: [],
  },
];
const mixedScore = computeScore(mixedResources, false, []);
assert.equal(mixedScore.critical, 1);
assert.equal(mixedScore.criticalResources, 1);
assert.equal(mixedScore.warning, 1);
assert.equal(mixedScore.warningResources, 1, "Resource with both CRITICAL and WARNING must be counted in warningResources");
assert.equal(mixedScore.potentialCostWaste, 1, "Only EIP-001 (not IGW-001) counts as Potential Cost Waste");
assert.equal(mixedScore.costWasteResources, 1);
assert.equal(mixedScore.operationalConcerns, 1, "IGW-001 must count under Operational Concern");
assert.equal(mixedScore.healthy, 1);

// 5h. Live Demo "Import My Report" CTA routes directly to Step 03 (Review / Import)
const appSrc = fs.readFileSync(path.join(frontendRoot, "src", "App.jsx"), "utf8");
const topBarSrc = fs.readFileSync(path.join(frontendRoot, "src", "components", "TopBar.jsx"), "utf8");
const dashSrc = fs.readFileSync(path.join(frontendRoot, "src", "pages", "DashboardScreen.jsx"), "utf8");
assert.ok(
  appSrc.includes("handleImportFromDemo") &&
    appSrc.includes("setSetupInitialStep(3)") &&
    appSrc.includes("setSetupFocusImport(true)"),
  "App.jsx must route Demo Import My Report CTA to Step 3 with import focus"
);
assert.ok(
  topBarSrc.includes("onImportFromDemo") && topBarSrc.includes("Import My Report"),
  "TopBar.jsx must wire Import My Report button to onImportFromDemo"
);
assert.ok(
  setupSrc.includes("initialStep = 1") && setupSrc.includes("focusImportOnMount = false"),
  "SetupScreen.jsx must support opening directly on Step 3 from Live Demo"
);
assert.ok(
  !dashSrc.includes("activeCatalog.length} rules checked") &&
    !dashSrc.includes("assessedServicesCount}/10 services"),
  "DashboardScreen.jsx must derive service and rule summaries from summarizeCoverage, never hardcoded 10/10 or 43 rules checked"
);

// 6. Stage 4B.1 Review Correction: Canonical service-catalogue validation (partial, duplicate, malformed, unexpected, conflicting)
function buildCanonicalSummary(overrides = {}) {
  return SERVICE_COVERAGE_MATRIX.map((m) => ({
    service: m.service,
    scope: m.scope,
    status: overrides[m.service]?.status ?? "COMPLETE",
    resource_count: overrides[m.service]?.resource_count ?? 1,
    failure_count: overrides[m.service]?.failure_count ?? 0,
    resource_types: m.resources.map((label) => ({ label })),
  }));
}

function evalReportWithOverviewAndModalParity(report, resources = []) {
  const validation = validateServiceCoverageMetadata(report?.coverage);
  const checks = SECURITY_CHECKS.map((check) => ({
    ...check,
    eval: evaluateCheckStatus(
      check,
      resources,
      validation.validSkippedOptionalServices,
      Array.isArray(report?.coverage?.failures) ? report.coverage.failures : [],
      Array.isArray(report?.coverage?.scanner_statuses) ? report.coverage.scanner_statuses : []
    ),
  }));
  const overviewCov = summarizeCoverage(report, checks, resources);
  // CoverageModal receives overviewCov from DashboardScreen and falls back to summarizeCoverage({ coverage }) if called standalone
  const modalStandaloneCov = summarizeCoverage({ coverage: report?.coverage }, [], []);
  assert.equal(overviewCov.servicesSupportedTotal, modalStandaloneCov.servicesSupportedTotal);
  assert.equal(overviewCov.servicesTargetCount, modalStandaloneCov.servicesTargetCount);
  assert.equal(overviewCov.servicesCompleteCount, modalStandaloneCov.servicesCompleteCount);
  assert.equal(overviewCov.servicesUnknownCount, modalStandaloneCov.servicesUnknownCount);
  assert.equal(overviewCov.coverageStatusLabel, modalStandaloneCov.coverageStatusLabel);
  assert.equal(overviewCov.isIncomplete, modalStandaloneCov.isIncomplete);
  assert.deepEqual(overviewCov.metadataIssues, modalStandaloneCov.metadataIssues);
  assert.deepEqual(
    overviewCov.serviceRows.map((r) => [r.service, r.status, r.resource_count, r.failure_count]),
    modalStandaloneCov.serviceRows.map((r) => [r.service, r.status, r.resource_count, r.failure_count])
  );
  const score = computeScore(resources, overviewCov.isIncomplete, []);
  return { overviewCov, score };
}

// 6a. All 10 expected services present and COMPLETE -> COMPLETE, 10/10, 43/43 evaluated, score available
{
  const report = {
    schema_version: "aws-clarity-report/v1",
    status: "COMPLETE",
    partial: false,
    coverage: {
      status: "COMPLETE",
      services_skipped_optional: [],
      service_summary: buildCanonicalSummary(),
      failures: [],
      scanner_statuses: [],
    },
  };
  const { overviewCov, score } = evalReportWithOverviewAndModalParity(report);
  assert.equal(overviewCov.isIncomplete, false);
  assert.equal(overviewCov.coverageStatusLabel, "COMPLETE");
  assert.equal(overviewCov.servicesSupportedTotal, 10);
  assert.equal(overviewCov.servicesTargetCount, 10);
  assert.equal(overviewCov.servicesCompleteCount, 10);
  assert.equal(overviewCov.servicesUnknownCount, 0);
  assert.equal(overviewCov.rulesEvaluated, 43);
  assert.equal(overviewCov.rulesUnverified, 0);
  assert.equal(overviewCov.serviceSummaryText, "10/10 services complete");
  assert.equal(overviewCov.rulesSummaryText, "43/43 rules evaluated");
  assert.equal(score.isAvailable, true);
  assert.equal(score.score, 100);
}

// 6b. Partial service_summary (8 rows or 9 rows all COMPLETE — e.g. RDS missing, or RDS+EBS missing) -> NEVER 8/8 or 9/9!
{
  const eightRows = buildCanonicalSummary().filter((s) => s.service !== "RDS" && s.service !== "EBS");
  const report8 = {
    schema_version: "aws-clarity-report/v1",
    status: "COMPLETE",
    coverage: {
      status: "COMPLETE",
      services_skipped_optional: [],
      service_summary: eightRows,
      failures: [],
    },
  };
  const { overviewCov, score } = evalReportWithOverviewAndModalParity(report8);
  assert.equal(overviewCov.servicesSupportedTotal, 10, "Denominator must stay 10, never shrink to 8");
  assert.equal(overviewCov.servicesTargetCount, 10);
  assert.equal(overviewCov.servicesCompleteCount, 8);
  assert.equal(overviewCov.servicesUnknownCount, 2);
  assert.equal(overviewCov.isIncomplete, true);
  assert.equal(overviewCov.coverageStatusLabel, "INCOMPLETE");
  assert.equal(overviewCov.coverageMetadataInconsistent, true);
  assert.ok(!overviewCov.serviceSummaryText.includes("8/8"), "Must never display 8/8 complete");
  assert.equal(overviewCov.serviceSummaryText, "8/10 services complete (2 unknown)");
  const rdsRow = overviewCov.serviceRows.find((r) => r.service === "RDS");
  const ebsRow = overviewCov.serviceRows.find((r) => r.service === "EBS");
  assert.equal(rdsRow.status, "UNKNOWN");
  assert.equal(rdsRow.resource_count, null, "Must never fabricate resource count for UNKNOWN service");
  assert.equal(ebsRow.status, "UNKNOWN");
  assert.equal(ebsRow.resource_count, null);
  assert.equal(overviewCov.rulesUnverified, 7, "4 RDS rules + 3 EBS rules must be unverified");
  assert.equal(overviewCov.rulesEvaluated, 36);
  assert.equal(score.isAvailable, false, "Health score must be withheld on partial service summary");
  assert.equal(score.score, null);
}

// 6c. One expected service missing from otherwise complete summary (9 rows)
{
  const nineRows = buildCanonicalSummary().filter((s) => s.service !== "DynamoDB");
  const report9 = {
    schema_version: "aws-clarity-report/v1",
    status: "COMPLETE",
    coverage: {
      status: "COMPLETE",
      services_skipped_optional: [],
      service_summary: nineRows,
      failures: [],
    },
  };
  const { overviewCov, score } = evalReportWithOverviewAndModalParity(report9);
  assert.equal(overviewCov.servicesSupportedTotal, 10);
  assert.equal(overviewCov.servicesTargetCount, 10);
  assert.equal(overviewCov.servicesCompleteCount, 9);
  assert.equal(overviewCov.servicesUnknownCount, 1);
  assert.equal(overviewCov.isIncomplete, true);
  assert.equal(overviewCov.serviceSummaryText, "9/10 services complete (1 unknown)");
  assert.equal(overviewCov.rulesEvaluated, 41);
  assert.equal(overviewCov.rulesUnverified, 2);
  assert.equal(score.isAvailable, false);
}

// 6d. One service duplicated -> duplicated service marked UNKNOWN, never COMPLETE, score withheld
{
  const dupRows = [
    ...buildCanonicalSummary(),
    { service: "EC2", status: "COMPLETE", resource_count: 99, failure_count: 0 },
  ];
  const reportDup = {
    schema_version: "aws-clarity-report/v1",
    status: "COMPLETE",
    coverage: {
      status: "COMPLETE",
      services_skipped_optional: [],
      service_summary: dupRows,
      failures: [],
    },
  };
  const { overviewCov, score } = evalReportWithOverviewAndModalParity(reportDup);
  assert.equal(overviewCov.servicesSupportedTotal, 10);
  assert.equal(overviewCov.serviceRows.length, 10);
  assert.equal(overviewCov.servicesCompleteCount, 9);
  assert.equal(overviewCov.servicesUnknownCount, 1);
  assert.deepEqual(overviewCov.duplicateServices, ["EC2"]);
  const ec2Row = overviewCov.serviceRows.find((r) => r.service === "EC2");
  assert.equal(ec2Row.status, "UNKNOWN");
  assert.equal(ec2Row.resource_count, null);
  assert.equal(overviewCov.isIncomplete, true);
  assert.equal(overviewCov.rulesUnverified, 7);
  assert.equal(score.isAvailable, false);
}

// 6e. Unexpected service name added -> NEVER increases denominator above 10, marks INCOMPLETE, score withheld
{
  const extraRows = [
    ...buildCanonicalSummary(),
    { service: "EKS", status: "COMPLETE", resource_count: 5, failure_count: 0 },
  ];
  const reportExtra = {
    schema_version: "aws-clarity-report/v1",
    status: "COMPLETE",
    coverage: {
      status: "COMPLETE",
      services_skipped_optional: [],
      service_summary: extraRows,
      failures: [],
    },
  };
  const { overviewCov, score } = evalReportWithOverviewAndModalParity(reportExtra);
  assert.equal(overviewCov.servicesSupportedTotal, 10, "Unexpected service must never inflate denominator");
  assert.equal(overviewCov.serviceRows.length, 10);
  assert.ok(!overviewCov.serviceRows.some((r) => r.service === "EKS"));
  assert.deepEqual(overviewCov.unexpectedServices, ["EKS"]);
  assert.equal(overviewCov.coverageMetadataInconsistent, true);
  assert.equal(overviewCov.isIncomplete, true);
  assert.equal(overviewCov.coverageStatusLabel, "INCOMPLETE");
  assert.equal(overviewCov.serviceSummaryText, "10/10 services complete (metadata inconsistent)");
  assert.equal(score.isAvailable, false);
}

// 6f. Malformed summary entries (null, primitive, missing service, bad resource_count) -> no crash, fail closed
{
  const malformedRows = [
    null,
    "EC2",
    42,
    { service: "", status: "COMPLETE" },
    ...buildCanonicalSummary().filter((s) => s.service !== "Lambda"),
    { service: "Lambda", status: "COMPLETE", resource_count: "not-a-number" },
  ];
  const reportMalformed = {
    schema_version: "aws-clarity-report/v1",
    status: "COMPLETE",
    coverage: {
      status: "COMPLETE",
      services_skipped_optional: [],
      service_summary: malformedRows,
      failures: [null, "bad-failure"],
    },
  };
  const { overviewCov, score } = evalReportWithOverviewAndModalParity(reportMalformed);
  assert.equal(overviewCov.malformedEntriesCount, 4);
  assert.equal(overviewCov.servicesSupportedTotal, 10);
  const lamRow = overviewCov.serviceRows.find((r) => r.service === "Lambda");
  assert.equal(lamRow.status, "UNKNOWN");
  assert.equal(lamRow.resource_count, null);
  assert.equal(overviewCov.isIncomplete, true);
  assert.equal(score.isAvailable, false);
}

// 6g. Unsupported service status (e.g. "HEALTHY" on IAM, or "SKIPPED_OPTIONAL" on non-optional EC2) -> UNKNOWN, fail closed
{
  const badStatusRows = buildCanonicalSummary({
    IAM: { status: "HEALTHY" },
    EC2: { status: "SKIPPED_OPTIONAL" },
  });
  const reportBadStatus = {
    schema_version: "aws-clarity-report/v1",
    status: "COMPLETE",
    coverage: {
      status: "COMPLETE",
      services_skipped_optional: [],
      service_summary: badStatusRows,
      failures: [],
    },
  };
  const { overviewCov, score } = evalReportWithOverviewAndModalParity(reportBadStatus);
  assert.equal(overviewCov.servicesSupportedTotal, 10);
  assert.equal(overviewCov.servicesTargetCount, 10);
  assert.equal(overviewCov.servicesCompleteCount, 8);
  assert.equal(overviewCov.servicesUnknownCount, 2);
  assert.equal(overviewCov.serviceRows.find((r) => r.service === "IAM").status, "UNKNOWN");
  assert.equal(overviewCov.serviceRows.find((r) => r.service === "EC2").status, "UNKNOWN");
  assert.equal(overviewCov.isIncomplete, true);
  assert.equal(score.isAvailable, false);
}

// 6h. S3 explicitly skipped with all 9 other expected services represented & COMPLETE -> 9/9 complete, score available
{
  const validDefaultRows = buildCanonicalSummary({
    S3: { status: "SKIPPED_OPTIONAL", resource_count: 0 },
  });
  const reportValidDefault = {
    schema_version: "aws-clarity-report/v1",
    status: "COMPLETE",
    coverage: {
      status: "COMPLETE",
      services_skipped_optional: ["S3"],
      service_summary: validDefaultRows,
      failures: [],
    },
  };
  const { overviewCov, score } = evalReportWithOverviewAndModalParity(reportValidDefault);
  assert.equal(overviewCov.isIncomplete, false);
  assert.equal(overviewCov.coverageStatusLabel, "COMPLETE");
  assert.equal(overviewCov.servicesSupportedTotal, 10);
  assert.equal(overviewCov.servicesSkippedCount, 1);
  assert.equal(overviewCov.servicesTargetCount, 9);
  assert.equal(overviewCov.servicesCompleteCount, 9);
  assert.equal(overviewCov.serviceSummaryText, "9/9 services complete (S3 skipped)");
  assert.equal(overviewCov.rulesEvaluated, 39);
  assert.equal(overviewCov.rulesSkippedOptional, 4);
  assert.equal(score.isAvailable, true);
}

// 6i. S3 explicitly skipped, but RDS missing -> MUST NOT claim 9/9 or 8/8; shows 8/9 (1 unknown, S3 skipped), score withheld
{
  const s3SkippedMissingRds = buildCanonicalSummary({
    S3: { status: "SKIPPED_OPTIONAL", resource_count: 0 },
  }).filter((s) => s.service !== "RDS");
  const reportPartialS3Skip = {
    schema_version: "aws-clarity-report/v1",
    status: "COMPLETE",
    coverage: {
      status: "COMPLETE",
      services_skipped_optional: ["S3"],
      service_summary: s3SkippedMissingRds,
      failures: [],
    },
  };
  const { overviewCov, score } = evalReportWithOverviewAndModalParity(reportPartialS3Skip);
  assert.equal(overviewCov.servicesSupportedTotal, 10);
  assert.equal(overviewCov.servicesSkippedCount, 1);
  assert.equal(overviewCov.servicesTargetCount, 9, "Target denominator must remain 9, not shrink to 8");
  assert.equal(overviewCov.servicesCompleteCount, 8);
  assert.equal(overviewCov.servicesUnknownCount, 1);
  assert.equal(overviewCov.serviceRows.find((r) => r.service === "RDS").status, "UNKNOWN");
  assert.equal(overviewCov.serviceRows.find((r) => r.service === "RDS").resource_count, null);
  assert.equal(overviewCov.isIncomplete, true);
  assert.equal(overviewCov.serviceSummaryText, "8/9 services complete (1 unknown, S3 skipped)");
  assert.equal(overviewCov.rulesEvaluated, 35);
  assert.equal(overviewCov.rulesUnverified, 4);
  assert.equal(overviewCov.rulesSkippedOptional, 4);
  assert.equal(score.isAvailable, false);
}

// 6j. Conflicts between services_skipped_optional and service_summary -> UNKNOWN, INCOMPLETE, score withheld
{
  // Conflict 1: services_skipped_optional says S3 skipped, service_summary says S3 COMPLETE
  const reportConflict1 = {
    schema_version: "aws-clarity-report/v1",
    status: "COMPLETE",
    coverage: {
      status: "COMPLETE",
      services_skipped_optional: ["S3"],
      service_summary: buildCanonicalSummary({ S3: { status: "COMPLETE", resource_count: 2 } }),
      failures: [],
    },
  };
  const { overviewCov: c1, score: s1 } = evalReportWithOverviewAndModalParity(reportConflict1);
  assert.equal(c1.isIncomplete, true);
  assert.equal(c1.servicesTargetCount, 10);
  assert.equal(c1.servicesCompleteCount, 9);
  assert.equal(c1.servicesUnknownCount, 1);
  assert.equal(c1.serviceRows.find((r) => r.service === "S3").status, "UNKNOWN");
  assert.deepEqual(c1.conflictingSkippedServices, ["S3"]);
  assert.equal(s1.isAvailable, false);

  // Conflict 2: services_skipped_optional is [], service_summary says S3 SKIPPED_OPTIONAL
  const reportConflict2 = {
    schema_version: "aws-clarity-report/v1",
    status: "COMPLETE",
    coverage: {
      status: "COMPLETE",
      services_skipped_optional: [],
      service_summary: buildCanonicalSummary({ S3: { status: "SKIPPED_OPTIONAL", resource_count: 0 } }),
      failures: [],
    },
  };
  const { overviewCov: c2, score: s2 } = evalReportWithOverviewAndModalParity(reportConflict2);
  assert.equal(c2.isIncomplete, true);
  assert.equal(c2.servicesTargetCount, 10);
  assert.equal(c2.servicesCompleteCount, 9);
  assert.equal(c2.servicesUnknownCount, 1);
  assert.equal(c2.serviceRows.find((r) => r.service === "S3").status, "UNKNOWN");
  assert.deepEqual(c2.conflictingSkippedServices, ["S3"]);
  assert.equal(s2.isAvailable, false);

  // Conflict 3: non-optional service EC2 listed in services_skipped_optional
  const reportConflict3 = {
    schema_version: "aws-clarity-report/v1",
    status: "COMPLETE",
    coverage: {
      status: "COMPLETE",
      services_skipped_optional: ["EC2"],
      service_summary: buildCanonicalSummary(),
      failures: [],
    },
  };
  const { overviewCov: c3, score: s3 } = evalReportWithOverviewAndModalParity(reportConflict3);
  assert.equal(c3.isIncomplete, true);
  assert.equal(c3.servicesTargetCount, 10);
  assert.equal(c3.servicesCompleteCount, 9);
  assert.equal(c3.servicesUnknownCount, 1);
  assert.equal(c3.serviceRows.find((r) => r.service === "EC2").status, "UNKNOWN");
  assert.equal(s3.isAvailable, false);
}

// 7. Stage 4B.1 Final PR #5 Correction: Strict numeric resource_count & failure_count validation (never manufacture 0)
function buildReportWithMutatedService(serviceName, mutator, skippedOptional = []) {
  const rows = buildCanonicalSummary().map((row) => {
    if (row.service !== serviceName) return row;
    const clone = { ...row };
    mutator(clone);
    return clone;
  });
  return {
    schema_version: "aws-clarity-report/v1",
    status: "COMPLETE",
    coverage: {
      status: "COMPLETE",
      services_skipped_optional: skippedOptional,
      service_summary: rows,
      failures: [],
    },
  };
}

// 7a-7g. Invalid or contradictory counts on COMPLETE entry -> affected service UNKNOWN, never COMPLETE, score withheld
const invalidCompleteCountCases = [
  ["COMPLETE with missing resource_count", (r) => { delete r.resource_count; }],
  ["COMPLETE with null resource_count", (r) => { r.resource_count = null; }],
  ["COMPLETE with string resource_count", (r) => { r.resource_count = "2"; }],
  ["COMPLETE with negative resource_count", (r) => { r.resource_count = -1; }],
  ["COMPLETE with Infinity resource_count", (r) => { r.resource_count = Infinity; }],
  ["COMPLETE with missing failure_count", (r) => { delete r.failure_count; }],
  ["COMPLETE with null failure_count", (r) => { r.failure_count = null; }],
  ["COMPLETE with negative failure_count", (r) => { r.failure_count = -1; }],
  ["COMPLETE with string failure_count", (r) => { r.failure_count = "0"; }],
  ["COMPLETE with Infinity failure_count", (r) => { r.failure_count = Infinity; }],
  ["COMPLETE with failure_count > 0", (r) => { r.failure_count = 1; }],
];
for (const [label, mutator] of invalidCompleteCountCases) {
  const report = buildReportWithMutatedService("RDS", mutator);
  const { overviewCov, score } = evalReportWithOverviewAndModalParity(report);
  const rdsRow = overviewCov.serviceRows.find((r) => r.service === "RDS");
  assert.equal(rdsRow.status, "UNKNOWN", `${label}: RDS must become UNKNOWN`);
  assert.equal(rdsRow.resource_count, null, `${label}: must not fabricate resource_count`);
  assert.equal(rdsRow.failure_count, null, `${label}: must not fabricate failure_count`);
  assert.equal(overviewCov.servicesSupportedTotal, 10, `${label}: denominator stays 10`);
  assert.equal(overviewCov.servicesTargetCount, 10, `${label}: target stays 10`);
  assert.equal(overviewCov.servicesCompleteCount, 9, `${label}: RDS must not count as COMPLETE`);
  assert.equal(overviewCov.servicesUnknownCount, 1, `${label}: 1 UNKNOWN service`);
  assert.equal(overviewCov.isIncomplete, true, `${label}: coverage must be incomplete`);
  assert.equal(overviewCov.coverageMetadataInconsistent, true, `${label}: metadata inconsistent`);
  assert.equal(overviewCov.rulesUnverified, 4, `${label}: RDS rules must be unverified`);
  assert.equal(score.isAvailable, false, `${label}: score must be withheld`);
  assert.equal(score.score, null, `${label}: score must be null`);
}

// 7h. INCOMPLETE with valid numeric counts -> preserved accurately as INCOMPLETE (not UNKNOWN), score withheld
{
  const report = buildReportWithMutatedService("RDS", (r) => {
    r.status = "INCOMPLETE";
    r.resource_count = 2;
    r.failure_count = 1;
  });
  report.status = "INCOMPLETE";
  report.coverage.status = "INCOMPLETE";
  report.coverage.failures = [{ service: "RDS", region: "us-east-1", reason: "AccessDenied" }];
  const { overviewCov, score } = evalReportWithOverviewAndModalParity(report);
  const rdsRow = overviewCov.serviceRows.find((r) => r.service === "RDS");
  assert.equal(rdsRow.status, "INCOMPLETE");
  assert.equal(rdsRow.resource_count, 2);
  assert.equal(rdsRow.failure_count, 1);
  assert.equal(overviewCov.coverageMetadataInconsistent, false);
  assert.equal(overviewCov.servicesCompleteCount, 9);
  assert.equal(overviewCov.servicesFailedCount, 1);
  assert.equal(overviewCov.servicesUnknownCount, 0);
  assert.equal(overviewCov.isIncomplete, true);
  assert.equal(score.isAvailable, false);
}

// 7i. Valid SKIPPED_OPTIONAL S3 entry (resource_count=0, failure_count=0) -> valid skip, 9/9 complete, score available
{
  const report = buildReportWithMutatedService(
    "S3",
    (r) => {
      r.status = "SKIPPED_OPTIONAL";
      r.resource_count = 0;
      r.failure_count = 0;
    },
    ["S3"]
  );
  const { overviewCov, score } = evalReportWithOverviewAndModalParity(report);
  const s3Row = overviewCov.serviceRows.find((r) => r.service === "S3");
  assert.equal(s3Row.status, "SKIPPED_OPTIONAL");
  assert.equal(s3Row.resource_count, 0);
  assert.equal(s3Row.failure_count, 0);
  assert.equal(overviewCov.coverageMetadataInconsistent, false);
  assert.equal(overviewCov.isIncomplete, false);
  assert.equal(overviewCov.servicesSkippedCount, 1);
  assert.equal(overviewCov.servicesTargetCount, 9);
  assert.equal(overviewCov.servicesCompleteCount, 9);
  assert.equal(score.isAvailable, true);
}

// 7j. SKIPPED_OPTIONAL S3 entry with contradictory or invalid counts -> UNKNOWN, not skipped, score withheld
const invalidSkippedCases = [
  ["SKIPPED_OPTIONAL with resource_count > 0", (r) => { r.status = "SKIPPED_OPTIONAL"; r.resource_count = 3; r.failure_count = 0; }],
  ["SKIPPED_OPTIONAL with failure_count > 0", (r) => { r.status = "SKIPPED_OPTIONAL"; r.resource_count = 0; r.failure_count = 1; }],
  ["SKIPPED_OPTIONAL with missing resource_count", (r) => { r.status = "SKIPPED_OPTIONAL"; delete r.resource_count; r.failure_count = 0; }],
  ["SKIPPED_OPTIONAL with missing failure_count", (r) => { r.status = "SKIPPED_OPTIONAL"; r.resource_count = 0; delete r.failure_count; }],
  ["SKIPPED_OPTIONAL with null resource_count", (r) => { r.status = "SKIPPED_OPTIONAL"; r.resource_count = null; r.failure_count = 0; }],
  ["SKIPPED_OPTIONAL with negative failure_count", (r) => { r.status = "SKIPPED_OPTIONAL"; r.resource_count = 0; r.failure_count = -1; }],
];
for (const [label, mutator] of invalidSkippedCases) {
  const report = buildReportWithMutatedService("S3", mutator, ["S3"]);
  const { overviewCov, score } = evalReportWithOverviewAndModalParity(report);
  const s3Row = overviewCov.serviceRows.find((r) => r.service === "S3");
  assert.equal(s3Row.status, "UNKNOWN", `${label}: S3 must become UNKNOWN`);
  assert.equal(s3Row.resource_count, null, `${label}: must not fabricate resource_count`);
  assert.equal(s3Row.failure_count, null, `${label}: must not fabricate failure_count`);
  assert.equal(overviewCov.servicesSkippedCount, 0, `${label}: invalid skipped row must not count as skipped`);
  assert.equal(overviewCov.servicesTargetCount, 10, `${label}: target denominator stays 10`);
  assert.equal(overviewCov.servicesCompleteCount, 9, `${label}: only 9 other services complete`);
  assert.equal(overviewCov.servicesUnknownCount, 1, `${label}: S3 counted as UNKNOWN`);
  assert.equal(overviewCov.isIncomplete, true, `${label}: coverage must be incomplete`);
  assert.equal(overviewCov.coverageMetadataInconsistent, true, `${label}: metadata inconsistent`);
  assert.equal(score.isAvailable, false, `${label}: score must be withheld`);
  assert.equal(score.score, null, `${label}: score must be null`);
}

// 8. Regional connectivity failure classification, grouping, and non-misleading rule summary (Scenarios 8, 10, 11, 12, 13, 15)
{
  const regions32 = Array.from({ length: 31 }, (_, i) => `us-reg-${i}`).concat(["me-south-1"]);
  const regionalServices = ["EC2", "VPC", "Lambda", "RDS", "DynamoDB", "EBS", "CloudWatch", "CloudTrail"];
  const connectivityReason =
    "AWS regional endpoint ec2.me-south-1.amazonaws.com unreachable (connect timed out after 3.0s)";
  const meFailures = [
    { service: "EC2", label: "EC2 Instances", region: "me-south-1", reason: connectivityReason, required_permission: "ec2:DescribeInstances" },
    { service: "EC2", label: "Elastic IPs", region: "me-south-1", reason: connectivityReason, required_permission: "ec2:DescribeAddresses" },
    { service: "EC2", label: "Security Groups", region: "me-south-1", reason: connectivityReason, required_permission: "ec2:DescribeSecurityGroups" },
    { service: "VPC", label: "VPCs", region: "me-south-1", reason: connectivityReason, required_permission: "ec2:DescribeVpcs" },
    { service: "VPC", label: "Internet Gateways", region: "me-south-1", reason: connectivityReason, required_permission: "ec2:DescribeInternetGateways" },
    { service: "VPC", label: "NAT Gateways", region: "me-south-1", reason: connectivityReason, required_permission: "ec2:DescribeNatGateways" },
    { service: "Lambda", label: "Lambda Functions", region: "me-south-1", reason: connectivityReason, required_permission: "lambda:ListFunctions" },
    { service: "RDS", label: "RDS Databases", region: "me-south-1", reason: connectivityReason, required_permission: "rds:DescribeDBInstances" },
    { service: "DynamoDB", label: "DynamoDB Tables", region: "me-south-1", reason: connectivityReason, required_permission: "dynamodb:ListTables, dynamodb:DescribeTable" },
    { service: "EBS", label: "EBS Volumes", region: "me-south-1", reason: connectivityReason, required_permission: "ec2:DescribeVolumes" },
    { service: "EBS", label: "EBS Snapshots", region: "me-south-1", reason: connectivityReason, required_permission: "ec2:DescribeSnapshots" },
    { service: "CloudWatch", label: "CloudWatch Alarms", region: "me-south-1", reason: connectivityReason, required_permission: "cloudwatch:DescribeAlarms" },
    { service: "CloudWatch", label: "CloudWatch Log Groups", region: "me-south-1", reason: connectivityReason, required_permission: "logs:DescribeLogGroups" },
    { service: "CloudTrail", label: "CloudTrail Trails", region: "me-south-1", reason: connectivityReason, required_permission: "cloudtrail:DescribeTrails, cloudtrail:GetTrailStatus" },
  ];

  // Failure classifier & grouper collapse 14 regional timeout rows into 1 regional connectivity issue, 0 IAM errors
  assert.equal(classifyCoverageFailure(meFailures[0]), "ENDPOINT_UNREACHABLE");
  assert.equal(classifyCoverageFailure({ reason: "AccessDenied: not authorized" }), "PERMISSION_DENIED");
  assert.equal(classifyCoverageFailure({ reason: "ThrottlingException: Rate exceeded" }), "THROTTLING_OR_TRANSIENT");
  const grouped = groupCoverageFailures(meFailures);
  assert.equal(grouped.regionalConnectivityFailures.length, 1);
  assert.equal(grouped.regionalConnectivityFailures[0].region, "me-south-1");
  assert.equal(grouped.regionalConnectivityFailures[0].collectorCount, 14);
  assert.equal(grouped.regionalConnectivityFailures[0].services.length, 8);
  assert.equal(grouped.nonConnectivityFailures.length, 0);

  const scannerStatuses = [];
  for (const reg of regions32.slice(0, 31)) {
    for (const svc of regionalServices) {
      scannerStatuses.push({ service: svc, region: reg, status: "COMPLETED", count: 0 });
    }
  }
  for (const f of meFailures) {
    scannerStatuses.push({ service: f.service, region: f.region, status: "FAILED", count: 0, reason: f.reason });
  }
  scannerStatuses.push({ service: "IAM", region: "global", status: "COMPLETED", count: 1 });
  scannerStatuses.push({ service: "S3", region: "global", status: "SKIPPED_OPTIONAL", count: 0 });

  const svcSummary = SERVICE_COVERAGE_MATRIX.map((m) => {
    if (m.service === "S3") return { service: "S3", status: "SKIPPED_OPTIONAL", resource_count: 0, failure_count: 0 };
    if (m.service === "IAM") return { service: "IAM", status: "COMPLETE", resource_count: 1, failure_count: 0 };
    const fCount = meFailures.filter((f) => f.service === m.service).length;
    return { service: m.service, status: "INCOMPLETE", resource_count: 0, failure_count: fCount };
  });

  const iamUserWithTwoFindings = {
    id: "AIDA00000000000000000",
    name: "sample-user",
    type: "iam_user",
    service: "IAM",
    status: "CRITICAL",
    region: "global",
    issues: [
      { rule_id: "IAM-009", severity: "CRITICAL", category: "Security Risk", title: "IAM user does not have MFA enabled" },
      { rule_id: "IAM-010", severity: "WARNING", category: "Security Risk", title: "Long-lived active IAM access key (>90 days)" },
    ],
    assessment: { status: "COMPLETE", checks: [{ rule_id: "IAM-009", status: "VIOLATED" }, { rule_id: "IAM-010", status: "VIOLATED" }, { rule_id: "IAM-011", status: "PASSED" }] },
  };

  const realLikeReport = {
    schema_version: "aws-clarity-report/v1",
    status: "INCOMPLETE",
    partial: true,
    coverage: {
      status: "INCOMPLETE",
      is_partial: true,
      regions_scanned: regions32,
      regions_succeeded: regions32.slice(0, 31),
      regions_failed: ["me-south-1"],
      services_skipped_optional: ["S3"],
      service_summary: svcSummary,
      scanner_statuses: scannerStatuses,
      failures: meFailures,
    },
  };

  const evals = SECURITY_CHECKS.map((check) => ({
    ...check,
    eval: evaluateCheckStatus(check, [iamUserWithTwoFindings], ["S3"], meFailures, scannerStatuses),
  }));
  const cov = summarizeCoverage(realLikeReport, evals, [iamUserWithTwoFindings]);
  const score = computeScore([iamUserWithTwoFindings], cov.isIncomplete, []);

  assert.equal(cov.isIncomplete, true, "Incomplete regional collection must stay INCOMPLETE");
  assert.equal(score.isAvailable, false, "Health score must remain withheld");
  assert.equal(cov.rulesEvaluated, 11);
  assert.equal(cov.rulesFailed, 28);
  assert.equal(cov.rulesSkippedOptional, 4);
  assert.equal(cov.permissionFailures.length, 0, "Network timeouts must not count as permission failures");
  assert.equal(cov.regionalConnectivityFailures.length, 1);
  assert.equal(
    cov.rulesSummaryText,
    "11/43 rules evaluated (28 not fully verified — 1 region unreachable, 4 skipped)",
    `Unexpected rulesSummaryText: ${cov.rulesSummaryText}`
  );
  assert.ok(!cov.rulesSummaryText.includes("28 failed"), "Must not mislabel incomplete regional checks as '28 failed'");

  // Verify genuine security findings remain strictly 2 (IAM-009, IAM-010) and regional checks show 31/32 checked
  const violated = evals.filter((c) => c.eval.status === "VIOLATED");
  assert.deepEqual(violated.map((c) => c.id), ["IAM-009", "IAM-010"]);
  const sgCheck = evals.find((c) => c.id === "SG-002");
  assert.equal(sgCheck.eval.status, "CHECK_FAILED");
  assert.equal(sgCheck.eval.failureKind, "REGIONAL_CONNECTIVITY");
  assert.equal(sgCheck.eval.label, "Not fully verified (31/32 regions checked; 1 unreachable)");
  const s3Check = evals.find((c) => c.id === "S3-002");
  assert.equal(s3Check.eval.status, "SKIPPED_OPTIONAL");

  // Direct boto3 endpoint failure (EC2 reachable, RDS endpoint unreachable) classifies as connectivity, not IAM
  const directRdsErr = {
    service: "RDS",
    label: "RDS Databases",
    region: "me-south-1",
    reason: 'Region me-south-1: endpoint connectivity could not be established (Could not connect to the endpoint URL: "https://rds.me-south-1.amazonaws.com/"; not a missing IAM permission)',
    required_permission: null,
  };
  assert.equal(classifyCoverageFailure(directRdsErr), "ENDPOINT_UNREACHABLE");
  const multiEndpointGroup = groupCoverageFailures([meFailures[0], directRdsErr]);
  assert.equal(multiEndpointGroup.regionalConnectivityFailures.length, 1);
  assert.equal(multiEndpointGroup.regionalConnectivityFailures[0].reasons.length, 2);
  assert.deepEqual(multiEndpointGroup.regionalConnectivityFailures[0].services, ["EC2", "RDS"]);
  assert.equal(multiEndpointGroup.nonConnectivityFailures.length, 0);

  // Botocore exact timeout wording (including legacy v1.1.3 reports that still carried static required_permission)
  const legacyV113ConnectTimeout = {
    service: "VPC",
    label: "Internet Gateways",
    region: "me-central-1",
    reason: 'Connect timeout on endpoint URL: "https://ec2.me-central-1.amazonaws.com/"',
    required_permission: "ec2:DescribeInternetGateways",
  };
  const readTimeoutErr = {
    service: "RDS",
    label: "RDS Databases",
    region: "me-central-1",
    reason: 'Read timeout on endpoint URL: "https://rds.me-central-1.amazonaws.com/"',
    required_permission: "rds:DescribeDBInstances",
  };
  assert.equal(classifyCoverageFailure(legacyV113ConnectTimeout), "ENDPOINT_UNREACHABLE");
  assert.equal(classifyCoverageFailure(readTimeoutErr), "ENDPOINT_UNREACHABLE");

  // Genuine IAM denials and throttling must remain cleanly separated from ENDPOINT_UNREACHABLE
  const genuineAccessDenied = {
    service: "VPC",
    label: "Internet Gateways",
    region: "us-east-1",
    reason: "An error occurred (AccessDenied) when calling DescribeInternetGateways",
    required_permission: "ec2:DescribeInternetGateways",
  };
  const genuineUnauthorizedOp = {
    service: "VPC",
    label: "Internet Gateways",
    region: "us-east-1",
    reason: "An error occurred (UnauthorizedOperation) when calling DescribeInternetGateways: You are not authorized",
    required_permission: "ec2:DescribeInternetGateways",
  };
  const throttlingErr = {
    service: "EC2",
    label: "EC2 Instances",
    region: "us-east-1",
    reason: "An error occurred (RequestLimitExceeded) when calling DescribeInstances",
    required_permission: "ec2:DescribeInstances",
  };
  assert.equal(classifyCoverageFailure(genuineAccessDenied), "PERMISSION_DENIED");
  assert.equal(classifyCoverageFailure(genuineUnauthorizedOp), "PERMISSION_DENIED");
  assert.equal(classifyCoverageFailure(throttlingErr), "THROTTLING_OR_TRANSIENT");

  // Legacy v1.1.3 me-central-1 failure groups under regionalConnectivityFailures with 0 permission failures
  const meCentralGroup = groupCoverageFailures([legacyV113ConnectTimeout, genuineAccessDenied, throttlingErr]);
  assert.equal(meCentralGroup.regionalConnectivityFailures.length, 1);
  assert.equal(meCentralGroup.regionalConnectivityFailures[0].region, "me-central-1");
  assert.deepEqual(meCentralGroup.regionalConnectivityFailures[0].services, ["VPC"]);
  assert.deepEqual(meCentralGroup.regionalConnectivityFailures[0].labels, ["Internet Gateways"]);
  assert.equal(meCentralGroup.regionalConnectivityFailures[0].collectorCount, 1);
  assert.equal(meCentralGroup.nonConnectivityFailures.length, 2);
  assert.equal(meCentralGroup.nonConnectivityFailures[0].category, "PERMISSION_DENIED");
  assert.equal(meCentralGroup.nonConnectivityFailures[0].required_permission, "ec2:DescribeInternetGateways");
  assert.equal(meCentralGroup.nonConnectivityFailures[1].category, "THROTTLING_OR_TRANSIENT");

  // Verify summarizeCoverage keeps legacy v1.1.3 me-central-1 report INCOMPLETE, score withheld, 0 permission failures
  const legacyV113Report = {
    schema_version: "aws-clarity-report/v1",
    scanner_version: "1.1.3",
    status: "INCOMPLETE",
    partial: true,
    coverage: {
      status: "INCOMPLETE",
      is_partial: true,
      regions_scanned: ["us-east-1", "me-central-1"],
      regions_succeeded: ["us-east-1"],
      regions_failed: ["me-central-1"],
      services_skipped_optional: ["S3"],
      service_summary: SERVICE_COVERAGE_MATRIX.map((m) => ({
        service: m.service,
        status: m.service === "S3" ? "SKIPPED_OPTIONAL" : m.service === "VPC" ? "INCOMPLETE" : "COMPLETE",
        resource_count: 0,
        failure_count: m.service === "VPC" ? 1 : 0,
      })),
      scanner_statuses: [
        { service: "VPC", region: "me-central-1", status: "FAILED", count: 0, reason: legacyV113ConnectTimeout.reason },
      ],
      failures: [legacyV113ConnectTimeout],
    },
  };
  const legacyCov = summarizeCoverage(legacyV113Report, [], []);
  const legacyScore = computeScore([], legacyCov.isIncomplete, []);
  assert.equal(legacyCov.isIncomplete, true);
  assert.equal(legacyScore.isAvailable, false);
  assert.equal(legacyCov.permissionFailures.length, 0);
  assert.equal(legacyCov.regionalConnectivityFailures.length, 1);
  assert.equal(legacyCov.nonConnectivityFailures.length, 0);

  // VPC-001 cross-service dependency classification (new reports + legacy v1.1.4 reports)
  const rdsTimeoutAp6 = {
    service: "RDS",
    label: "RDS Databases",
    region: "ap-southeast-6",
    reason: 'Region ap-southeast-6: endpoint connectivity could not be established (Connect timeout on endpoint URL: "https://rds.ap-southeast-6.amazonaws.com/"; not a missing IAM permission)',
    required_permission: null,
  };
  const newVpc001ConnFailure = {
    service: "VPC",
    label: "vpc-03f8ef3183cf868d1 (VPC-001)",
    region: "ap-southeast-6",
    reason: 'Could not verify public workloads in default VPC because RDS discovery failed in ap-southeast-6: Region ap-southeast-6: endpoint connectivity could not be established (Connect timeout on endpoint URL: "https://rds.ap-southeast-6.amazonaws.com/"; not a missing IAM permission)',
    required_permission: null,
  };
  const newScenarioAGroup = groupCoverageFailures([rdsTimeoutAp6, newVpc001ConnFailure]);
  assert.equal(newScenarioAGroup.regionalConnectivityFailures.length, 1);
  assert.equal(newScenarioAGroup.regionalConnectivityFailures[0].region, "ap-southeast-6");
  assert.deepEqual(newScenarioAGroup.regionalConnectivityFailures[0].services, ["RDS", "VPC"]);
  assert.equal(newScenarioAGroup.regionalConnectivityFailures[0].collectorCount, 1);
  assert.equal(newScenarioAGroup.regionalConnectivityFailures[0].blockedCheckCount, 1);
  assert.equal(newScenarioAGroup.nonConnectivityFailures.length, 0);

  // Legacy v1.1.4 real-account report: stale generic reason + required_permission="ec2:DescribeVpcs" alongside RDS timeout
  const legacyV114Vpc001ConnFailure = {
    service: "VPC",
    label: "vpc-03f8ef3183cf868d1 (VPC-001)",
    region: "ap-southeast-6",
    reason: "Could not verify public workloads in default VPC because EC2 or RDS discovery failed in this region.",
    required_permission: "ec2:DescribeVpcs",
  };
  const legacyScenarioAGroup = groupCoverageFailures([rdsTimeoutAp6, legacyV114Vpc001ConnFailure]);
  assert.equal(legacyScenarioAGroup.regionalConnectivityFailures.length, 1);
  assert.equal(legacyScenarioAGroup.regionalConnectivityFailures[0].region, "ap-southeast-6");
  assert.deepEqual(legacyScenarioAGroup.regionalConnectivityFailures[0].services, ["RDS", "VPC"]);
  assert.equal(legacyScenarioAGroup.regionalConnectivityFailures[0].collectorCount, 1);
  assert.equal(legacyScenarioAGroup.regionalConnectivityFailures[0].blockedCheckCount, 1);
  assert.equal(legacyScenarioAGroup.nonConnectivityFailures.length, 0);

  // Genuine RDS AccessDenied (both new and legacy VPC-001) must retain rds:DescribeDBInstances and NEVER ec2:DescribeVpcs
  const rdsDeniedUse1 = {
    service: "RDS",
    label: "RDS Databases",
    region: "us-east-1",
    reason: "An error occurred (AccessDenied) when calling DescribeDBInstances: User is not authorized",
    required_permission: "rds:DescribeDBInstances",
  };
  const newVpc001RdsDenied = {
    service: "VPC",
    label: "vpc-0use1default001 (VPC-001)",
    region: "us-east-1",
    reason: "Could not verify public workloads in default VPC because RDS discovery failed in us-east-1: An error occurred (AccessDenied) when calling DescribeDBInstances: User is not authorized",
    required_permission: "rds:DescribeDBInstances",
  };
  const legacyVpc001RdsDenied = {
    service: "VPC",
    label: "vpc-0use1default001 (VPC-001)",
    region: "us-east-1",
    reason: "Could not verify public workloads in default VPC because EC2 or RDS discovery failed in this region.",
    required_permission: "ec2:DescribeVpcs",
  };
  const newScenarioCGroup = groupCoverageFailures([rdsDeniedUse1, newVpc001RdsDenied]);
  assert.equal(newScenarioCGroup.regionalConnectivityFailures.length, 0);
  assert.equal(newScenarioCGroup.nonConnectivityFailures.length, 2);
  assert.equal(newScenarioCGroup.nonConnectivityFailures[1].category, "PERMISSION_DENIED");
  assert.equal(newScenarioCGroup.nonConnectivityFailures[1].required_permission, "rds:DescribeDBInstances");

  const legacyScenarioCGroup = groupCoverageFailures([rdsDeniedUse1, legacyVpc001RdsDenied]);
  assert.equal(legacyScenarioCGroup.regionalConnectivityFailures.length, 0);
  assert.equal(legacyScenarioCGroup.nonConnectivityFailures.length, 2);
  assert.equal(legacyScenarioCGroup.nonConnectivityFailures[1].category, "PERMISSION_DENIED");
  assert.equal(legacyScenarioCGroup.nonConnectivityFailures[1].required_permission, "rds:DescribeDBInstances");

  // Scenario F mixed: ap-southeast-6 RDS connectivity timeout + us-east-1 genuine RDS AccessDenied
  const mixedGroup = groupCoverageFailures([
    rdsTimeoutAp6,
    newVpc001ConnFailure,
    rdsDeniedUse1,
    newVpc001RdsDenied,
  ]);
  assert.equal(mixedGroup.regionalConnectivityFailures.length, 1);
  assert.equal(mixedGroup.regionalConnectivityFailures[0].region, "ap-southeast-6");
  assert.equal(mixedGroup.nonConnectivityFailures.length, 2);
  assert.ok(mixedGroup.nonConnectivityFailures.every((f) => f.category === "PERMISSION_DENIED"));
  assert.ok(mixedGroup.nonConnectivityFailures.every((f) => f.required_permission === "rds:DescribeDBInstances"));

  // Scenarios D & E: Scanner time-budget and throttling failures must NOT invent IAM permissions on VPC-001
  const rdsBudgetAp6 = {
    service: "RDS",
    label: "RDS Databases",
    region: "ap-southeast-6",
    reason: "Collector exceeded scan time budget",
    required_permission: "rds:DescribeDBInstances",
  };
  const vpc001BudgetAp6 = {
    service: "VPC",
    label: "vpc-0ap6budget0001 (VPC-001)",
    region: "ap-southeast-6",
    reason: "Could not verify public workloads in default VPC because RDS discovery failed in ap-southeast-6: Collector exceeded scan time budget",
    required_permission: null,
  };
  const budgetGroup = groupCoverageFailures([rdsBudgetAp6, vpc001BudgetAp6]);
  assert.equal(budgetGroup.regionalConnectivityFailures.length, 0);
  assert.equal(budgetGroup.nonConnectivityFailures.length, 0);
  assert.equal(budgetGroup.timeBudgetFailures.length, 1);
  assert.equal(budgetGroup.timeBudgetFailures[0].region, "ap-southeast-6");
  assert.equal(budgetGroup.timeBudgetFailures[0].category, "TIME_BUDGET_EXCEEDED");
  assert.equal(budgetGroup.timeBudgetFailures[0].collectorCount, 1);
  assert.equal(budgetGroup.timeBudgetFailures[0].blockedCheckCount, 1);

  const rdsThrottleAp6 = {
    service: "RDS",
    label: "RDS Databases",
    region: "ap-southeast-6",
    reason: "An error occurred (ThrottlingException) when calling DescribeDBInstances: Rate exceeded",
    required_permission: "rds:DescribeDBInstances",
  };
  const vpc001ThrottleAp6 = {
    service: "VPC",
    label: "vpc-0ap6throttle01 (VPC-001)",
    region: "ap-southeast-6",
    reason: "Could not verify public workloads in default VPC because RDS discovery failed in ap-southeast-6: An error occurred (ThrottlingException) when calling DescribeDBInstances: Rate exceeded",
    required_permission: null,
  };
  const throttleGroup = groupCoverageFailures([rdsThrottleAp6, vpc001ThrottleAp6]);
  assert.equal(throttleGroup.regionalConnectivityFailures.length, 0);
  const vpcThrottleEntry = throttleGroup.nonConnectivityFailures.find((f) => f.service === "VPC");
  assert.equal(vpcThrottleEntry.category, "THROTTLING_OR_TRANSIENT");
  assert.equal(vpcThrottleEntry.required_permission, null);

  // F-07: CoverageModal must ONLY print "Required IAM action(s)" for PERMISSION_DENIED failures (never timeouts/5xx/throttling)
  assert.equal(classifyCoverageFailure({ reason: "HTTP 503 ServiceUnavailable" }), "THROTTLING_OR_TRANSIENT");
  assert.equal(classifyCoverageFailure({ reason: "InternalError: temporary AWS 500 failure" }), "THROTTLING_OR_TRANSIENT");
  const modalSrc = fs.readFileSync(path.join(frontendRoot, "src", "components", "CoverageModal.jsx"), "utf8");
  assert.ok(
    modalSrc.includes('f.category === "PERMISSION_DENIED"'),
    "CoverageModal.jsx must gate 'Required IAM action(s)' strictly on f.category === 'PERMISSION_DENIED'"
  );
}

console.log("All Phase 2 frontend rule catalog, coverage/scoring integrity, and absolute-URL checks passed.");
