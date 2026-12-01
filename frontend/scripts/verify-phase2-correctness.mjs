import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { computeScore, normalizeCategory } from "../src/utils/securityScore.js";
import { evaluateCheckStatus, SECURITY_CHECKS } from "../src/utils/securityChecksCatalog.js";
import { summarizeCoverage } from "../src/utils/coverageSummary.js";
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

console.log("All Phase 2 frontend rule catalog, coverage/scoring integrity, and absolute-URL checks passed.");
