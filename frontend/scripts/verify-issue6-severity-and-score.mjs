/**
 * Regression tests for Issue 6 — Severity Definitions & Health-Score Explanations.
 *
 * Launches headless Chromium against `frontend/dist/` and verifies:
 * 1. Score & severity explanation trigger is reachable in Demo Mode (incomplete coverage / withheld score).
 * 2. Opening the modal displays the exact deterministic formula, rating bands, and plain-English
 *    definitions for CRITICAL (-10), WARNING (-4), UNUSED (-1), and INFO (0).
 * 3. Withheld score remains withheld ("Health score unavailable"), never displaying a numeric /100.
 * 4. Score & severity explanation trigger also works on an imported offline incomplete report.
 * 5. Modal keyboard accessibility (focus inside dialog, Escape closes and restores focus) works cleanly.
 * 6. ChecksCatalogModal also displays a compact severity key.
 * 7. Bonus end-to-end browser verification: Demo Mode Cost Waste KPI reads 3 and clicking it
 *    filters the table to 3 rows with ZERO HEALTHY resources, and Demo Mode Account Overview
 *    displays BOTH unreachable me-south-1 AND missing S3 permission failure.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

import { SERVICE_COVERAGE_MATRIX } from "../src/utils/constants.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(__dirname, "..");
const distDir = path.join(frontendRoot, "dist");

if (!fs.existsSync(path.join(distDir, "index.html"))) {
  console.error("ERROR: frontend/dist/index.html not found. Run `npm --prefix frontend run build` first.");
  process.exit(1);
}

function loadPlaywrightCore() {
  const candidates = [];
  if (process.env.PLAYWRIGHT_CORE_DIR) {
    candidates.push(path.join(path.resolve(process.env.PLAYWRIGHT_CORE_DIR), "_resolve.cjs"));
  }
  candidates.push(path.join(frontendRoot, "package.json"));
  for (const anchorPath of candidates) {
    try {
      const req = createRequire(anchorPath);
      return req("playwright-core");
    } catch {
      // try next
    }
  }
  console.error("ERROR: `playwright-core` not found. Set PLAYWRIGHT_CORE_DIR=/tmp/p3-browser.");
  process.exit(2);
}

function resolveChromeBinary() {
  if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) return process.env.CHROME_PATH;
  for (const p of [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ]) {
    if (fs.existsSync(p)) return p;
  }
  return undefined;
}

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".json": "application/json; charset=utf-8",
};

function startStaticDistServer(rootDir) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const urlPath = (req.url || "/").split("?")[0];
      const safeRel = path.normalize(urlPath === "/" ? "index.html" : urlPath).replace(/^(\.\.[/\\])+/, "");
      let fullPath = path.join(rootDir, safeRel);
      if (!fullPath.startsWith(rootDir) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
        fullPath = path.join(rootDir, "index.html");
      }
      const ext = path.extname(fullPath).toLowerCase();
      res.writeHead(200, { "Content-Type": MIME_TYPES[ext] || "application/octet-stream" });
      fs.createReadStream(fullPath).pipe(res);
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, url: `http://127.0.0.1:${addr.port}/` });
    });
  });
}

function writeIncompleteFixture(tmpDir) {
  const filePath = path.join(tmpDir, "incomplete-report.json");
  const serviceSummary = SERVICE_COVERAGE_MATRIX.map((meta) => ({
    service: meta.service,
    scope: meta.scope,
    status: meta.service === "S3" ? "SKIPPED_OPTIONAL" : meta.service === "RDS" ? "INCOMPLETE" : "COMPLETE",
    resource_count: 0,
    failure_count: meta.service === "RDS" ? 1 : 0,
    resource_types: meta.resources.map((label) => ({ label })),
  }));
  fs.writeFileSync(
    filePath,
    JSON.stringify({
      schema_version: "aws-clarity-report/v1",
      scanner_version: "1.1.7",
      execution_mode: "local-cli",
      status: "INCOMPLETE",
      account_id: "111122223333",
      regions: ["us-east-1"],
      scanned_at: "2026-12-26T10:00:00Z",
      partial: true,
      summary: {
        total_resources: 0,
        critical_issues: 0,
        warnings: 0,
        unused: 0,
        info_observations: 0,
        healthy: 0,
        incomplete_resources: 0,
        health_score_available: false,
      },
      account_advisories: [
        {
          rule_id: "CT-000",
          severity: "INFO",
          advisory_status: "INCOMPLETE_DISCOVERY",
          category: "Security Risk",
          service: "CloudTrail",
          title: "No CloudTrail trail found in 1 of 2 checked regions; account-wide status unconfirmed",
          why: "Some regions could not be assessed, so account-wide CloudTrail status remains unconfirmed.",
          fix: "Verify CloudTrail coverage in the AWS Console.",
          verify: "Re-scan once all regions succeed.",
        },
      ],
      coverage: {
        status: "INCOMPLETE",
        is_partial: true,
        regions_scanned: ["us-east-1"],
        regions_succeeded: [],
        regions_failed: ["us-east-1"],
        services_skipped_optional: ["S3"],
        service_summary: serviceSummary,
        failures: [
          {
            service: "RDS",
            label: "RDS Databases",
            region: "us-east-1",
            reason: "AccessDenied: not authorized",
            required_permission: "rds:DescribeDBInstances",
          },
        ],
        scanner_statuses: [{ service: "RDS", key: "rds_instances", region: "us-east-1", status: "FAILED", count: 0 }],
      },
      resources: { rds_instances: [] },
    })
  );
  return filePath;
}

const { chromium } = loadPlaywrightCore();
const chromeExecutable = resolveChromeBinary();
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aws-clarity-i6-"));
const { server, url: localUrl } = await startStaticDistServer(distDir);
const browser = await chromium.launch({
  ...(chromeExecutable ? { executablePath: chromeExecutable } : {}),
  headless: true,
});

try {
  const incompleteFile = writeIncompleteFixture(tmpDir);
  const context = await browser.newContext({
    viewport: { width: 1280, height: 800 },
    reducedMotion: "reduce",
  });
  const page = await context.newPage();
  const consoleErrors = [];
  const externalRequests = [];
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });
  page.on("pageerror", (err) => consoleErrors.push(String(err)));
  page.on("request", (req) => {
    const reqUrl = req.url();
    if (!reqUrl.startsWith(localUrl) && !reqUrl.startsWith("data:") && !reqUrl.startsWith("blob:")) {
      externalRequests.push(reqUrl);
    }
  });

  // 1. Open Demo Mode (which has withheld score / incomplete coverage)
  await page.goto(localUrl, { waitUntil: "networkidle" });
  await page.locator('button:has-text("Explore the demo")').first().click();
  await page.waitForSelector('h1:has-text("Account Overview")', { timeout: 5000 });

  // Verify withheld score stays withheld AND Demo Mode Account Overview mentions both me-south-1 AND S3 permission
  const overviewText = await page.locator('section[aria-labelledby="overview-heading"]').innerText();
  assert.ok(overviewText.includes("Health score unavailable"), "Demo score must remain withheld");
  assert.ok(!overviewText.includes("/100"), "Withheld score must never display a numeric /100");
  assert.ok(overviewText.includes("me-south-1") && /permission/i.test(overviewText) && overviewText.includes("S3"));

  // 2. Verify Demo Mode Cost Waste KPI reads 3 and clicking it filters out HEALTHY resources
  const costTile = page.locator('button:has-text("Cost waste findings")').first();
  const costTileText = await costTile.innerText();
  assert.ok(costTileText.includes("3"), `Cost waste tile must show 3 in Demo Mode, got: ${costTileText}`);
  await costTile.click();
  await page.waitForTimeout(100);
  const filteredRowStatuses = await page.evaluate(() =>
    Array.from(document.querySelectorAll('.clarity-table tbody tr td[data-label="Status"]')).map((td) =>
      td.innerText.trim()
    )
  );
  assert.equal(filteredRowStatuses.length, 3, `Expected 3 filtered cost-waste rows, got ${filteredRowStatuses.length}`);
  assert.ok(
    filteredRowStatuses.every((st) => !st.includes("HEALTHY")),
    `Filtered cost-waste rows must contain ZERO HEALTHY resources, got: ${filteredRowStatuses.join(", ")}`
  );

  // 3. Score & severity explanation trigger MUST be reachable in Demo Mode (even with withheld score!)
  const scoreTrigger = page.locator('button:has-text("How health score & severities work")').first();
  assert.equal(await scoreTrigger.count(), 1, "Score & severity explanation button must be reachable when score is withheld");
  await scoreTrigger.focus();
  await scoreTrigger.click();
  await page.waitForSelector("#score-modal-title", { timeout: 3000 });

  const modalText = await page.locator('[role="dialog"]').innerText();
  // Formula & withheld explanation
  assert.ok(
    modalText.includes("Score = max(0, 100 − [10 × Critical + 4 × Warnings + 1 × Unused])"),
    "ScoreModal must show exact deterministic scoring formula"
  );
  assert.ok(modalText.includes("Health score unavailable"), "ScoreModal must explain why score is withheld");
  // All four severity definitions
  for (const sev of ["CRITICAL", "WARNING", "UNUSED", "INFO"]) {
    assert.ok(modalText.includes(sev), `ScoreModal must explain severity ${sev}`);
  }
  assert.ok(modalText.includes("−10 pts") && modalText.includes("−4 pts") && modalText.includes("−1 pt") && modalText.includes("0 pts"));
  // Rating bands strictly matching securityScore.js
  assert.ok(modalText.includes("90–100") && modalText.includes("Excellent"));
  assert.ok(modalText.includes("75–89") && modalText.includes("Good"));
  assert.ok(modalText.includes("50–74") && modalText.includes("Fair"));
  assert.ok(modalText.includes("25–49") && modalText.includes("Poor"));
  assert.ok(modalText.includes("0–24"));

  // Focus inside dialog & Escape restores focus
  const focusInside = await page.evaluate(() => {
    const dlg = document.querySelector('[role="dialog"]');
    return Boolean(dlg && dlg.contains(document.activeElement));
  });
  assert.equal(focusInside, true, "Focus must move into ScoreModal when opened");
  await page.keyboard.press("Escape");
  await page.waitForTimeout(100);
  assert.equal(await page.locator('[role="dialog"]').count(), 0, "Escape must close ScoreModal");
  const focusRestored = await page.evaluate(() =>
    document.activeElement?.textContent?.includes("How health score & severities work")
  );
  assert.equal(focusRestored, true, "Closing ScoreModal with Escape must restore focus to trigger");

  // 4. ChecksCatalogModal must also include a compact severity legend
  await page.locator('button:has-text("rules evaluated")').first().click();
  await page.waitForSelector("#checks-catalog-title", { timeout: 3000 });
  const catalogText = await page.locator('[role="dialog"]').innerText();
  assert.ok(
    catalogText.includes("CRITICAL") &&
      catalogText.includes("WARNING") &&
      catalogText.includes("UNUSED") &&
      catalogText.includes("INFO") &&
      catalogText.includes("−10"),
    "ChecksCatalogModal must display a compact severity legend"
  );
  await page.keyboard.press("Escape");
  await page.waitForTimeout(100);

  // 5. Offline imported incomplete report: ScoreModal reachable & withheld score stays withheld
  await context.setOffline(true);
  await page.locator('button:has-text("Import My Report")').first().click();
  await page.waitForSelector('input[type="file"]', { state: "attached", timeout: 5000 });
  await page.locator('input[type="file"]').first().setInputFiles(incompleteFile);
  await page.waitForSelector('h1:has-text("Account Overview")', { timeout: 5000 });

  const importedOverview = await page.locator('section[aria-labelledby="overview-heading"]').innerText();
  assert.ok(importedOverview.includes("Health score unavailable"));
  assert.ok(!importedOverview.includes("/100"));
  assert.ok(/missing IAM permission/i.test(importedOverview) && importedOverview.includes("RDS"));

  const importedTrigger = page.locator('button:has-text("How health score & severities work")').first();
  assert.equal(await importedTrigger.count(), 1, "Score & severity modal trigger must work on imported incomplete reports");
  await importedTrigger.click();
  await page.waitForSelector("#score-modal-title", { timeout: 3000 });
  await page.keyboard.press("Escape");
  await page.waitForTimeout(100);

  assert.equal(consoleErrors.length, 0, `Unexpected console errors: ${consoleErrors.join("; ")}`);
  assert.equal(externalRequests.length, 0, `Unexpected external network requests: ${externalRequests.join(", ")}`);

  await context.close();
  console.log("All Issue 6 severity definitions, score explanation, and interactive browser assertions passed.");
} finally {
  await browser.close();
  server.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
