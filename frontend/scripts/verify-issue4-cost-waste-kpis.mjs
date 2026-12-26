/**
 * Regression tests for Issue 4 — Cost-Waste KPI Accuracy (Frontend).
 *
 * Verifies:
 * - INFO-only HEALTHY resources (EC2-001, NAT-002, SNAP-001, DDB-002) are excluded from
 *   potentialCostWaste / costWasteResources and from the ResourceTable COST_UNUSED filter.
 * - Legitimate cost-waste findings (EIP-001 UNUSED, EBS-002 UNUSED, CW-003 WARNING) remain included.
 * - HEALTHY resources remain HEALTHY.
 * - Overlapping finding categories (e.g. CW-003 = WARNING + Potential Cost Waste, ops-deploy-user = CRITICAL + WARNING)
 *   are preserved and clarified in DashboardScreen.jsx.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { buildDemoScanData } from "../src/data/demoScanData.js";
import { computeScore, isActionableCostWasteIssue } from "../src/utils/securityScore.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(__dirname, "..");

// 1. Shared predicate must exist and exclude INFO review notes
assert.equal(
  typeof isActionableCostWasteIssue,
  "function",
  "securityScore.js must export isActionableCostWasteIssue"
);
assert.equal(
  isActionableCostWasteIssue({ rule_id: "EC2-001", severity: "INFO", category: "Potential Cost Waste" }),
  false,
  "INFO EC2-001 must NOT be classified as actionable cost waste"
);
assert.equal(
  isActionableCostWasteIssue({ rule_id: "NAT-002", severity: "INFO", category: "Potential Cost Waste" }),
  false,
  "INFO NAT-002 must NOT be classified as actionable cost waste"
);
assert.equal(
  isActionableCostWasteIssue({ rule_id: "SNAP-001", severity: "INFO", category: "Potential Cost Waste" }),
  false,
  "INFO SNAP-001 must NOT be classified as actionable cost waste"
);
assert.equal(
  isActionableCostWasteIssue({ rule_id: "DDB-002", severity: "INFO", category: "Potential Cost Waste" }),
  false,
  "INFO DDB-002 must NOT be classified as actionable cost waste"
);
assert.equal(
  isActionableCostWasteIssue({ rule_id: "EIP-001", severity: "UNUSED", category: "Potential Cost Waste" }),
  true,
  "UNUSED EIP-001 must be classified as actionable cost waste"
);
assert.equal(
  isActionableCostWasteIssue({ rule_id: "EBS-002", severity: "UNUSED", category: "Potential Cost Waste" }),
  true,
  "UNUSED EBS-002 must be classified as actionable cost waste"
);
assert.equal(
  isActionableCostWasteIssue({ rule_id: "CW-003", severity: "WARNING", category: "Potential Cost Waste" }),
  true,
  "WARNING CW-003 must be classified as actionable cost waste"
);
assert.equal(
  isActionableCostWasteIssue({ rule_id: "IGW-001", severity: "UNUSED", category: "Operational Concern" }),
  false,
  "Operational Concern IGW-001 must NOT be classified as cost waste"
);

// 2. Demo Mode KPI totals: 3 actionable cost-waste findings (EIP-001, EBS-002, CW-003), 0 HEALTHY resources
const demo = buildDemoScanData();
const demoResources = Object.values(demo.resources).flat();
const demoScore = computeScore(demoResources, true, demo.account_advisories);

assert.equal(demoScore.totalResources, 19);
assert.equal(demoScore.critical, 2);
assert.equal(demoScore.criticalResources, 2);
assert.equal(demoScore.warning, 5);
assert.equal(demoScore.warningResources, 5);
assert.equal(demoScore.unused, 2);
assert.equal(demoScore.info, 5);
assert.equal(demoScore.healthy, 11);
assert.equal(demoScore.potentialCostWaste, 3, "Demo Mode must count exactly 3 actionable cost-waste findings (not 6)");
assert.equal(demoScore.costWasteResources, 3, "Demo Mode must count exactly 3 cost-waste resources (not 6)");
assert.equal(demoScore.costAndUnusedFindings, 3);

// Verify Cost Waste matching resources contain ZERO HEALTHY resources
const costWasteResources = demoResources.filter((r) =>
  (r.issues || []).some((i) => isActionableCostWasteIssue(i))
);
assert.equal(costWasteResources.length, 3);
assert.ok(
  costWasteResources.every((r) => r.status !== "HEALTHY"),
  "Actionable cost-waste resources must never include HEALTHY resources"
);
assert.deepEqual(
  costWasteResources.map((r) => r.name).sort(),
  ["/aws/lambda/demo-api-handler", "198.51.100.77", "old-migration-disk"]
);

// 3. Intentional overlap preserved: CW-003 counts in BOTH Warning and Cost Waste
const cwLogGroup = demo.resources.cloudwatch_log_groups[0];
const overlapScore = computeScore([cwLogGroup], false, []);
assert.equal(overlapScore.warning, 1);
assert.equal(overlapScore.potentialCostWaste, 1);
assert.equal(overlapScore.healthy, 0);

// 3b. IGW-001 (UNUSED, Operational Concern) must NOT increase cost-waste or costAndUnusedFindings
const igwUnusedResource = {
  id: "igw-unattached1",
  name: "orphan-igw",
  type: "Internet Gateway",
  region: "us-east-1",
  status: "UNUSED",
  assessment: { status: "COMPLETE", checks: [{ rule_id: "IGW-001", status: "FAILED" }] },
  issues: [
    {
      rule_id: "IGW-001",
      severity: "UNUSED",
      category: "Operational Concern",
      title: "Unattached Internet Gateway",
    },
  ],
};
const withIgwScore = computeScore([...demoResources, igwUnusedResource], true, demo.account_advisories);
assert.equal(withIgwScore.unused, 3, "IGW-001 counts toward UNUSED severity");
assert.equal(
  withIgwScore.potentialCostWaste,
  3,
  "IGW-001 (Operational Concern) must NOT increase displayed potentialCostWaste"
);
assert.equal(
  withIgwScore.costAndUnusedFindings,
  3,
  "IGW-001 (Operational Concern) must NOT increase displayed costAndUnusedFindings"
);

// 4. ResourceTable must use isActionableCostWasteIssue and DashboardScreen must clarify overlapping KPI semantics
const tableSrc = fs.readFileSync(path.join(frontendRoot, "src", "components", "ResourceTable.jsx"), "utf8");
assert.ok(
  tableSrc.includes("isActionableCostWasteIssue"),
  "ResourceTable.jsx must filter COST_UNUSED using isActionableCostWasteIssue so HEALTHY INFO resources are excluded"
);
const dashSrc = fs.readFileSync(path.join(frontendRoot, "src", "pages", "DashboardScreen.jsx"), "utf8");
assert.ok(
  /overlap/i.test(dashSrc),
  "DashboardScreen.jsx must clarify that finding KPI tiles can overlap across resources"
);

console.log("All Issue 4 cost-waste KPI accuracy assertions passed.");
