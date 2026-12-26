/**
 * Browser-level end-to-end regression tests for UNVERIFIED check status propagation.
 *
 * Generates real backend scan reports (`test_10d` UNVERIFIED, `test_10c` CHECK_FAILED,
 * `test_10` PASSED) from `backend/local_engine.run_local_scan()` (mocked boto3 clients,
 * zero AWS calls), imports each JSON report into `frontend/dist/` via headless Chromium,
 * and verifies the rendered UI across:
 *   - Account Overview (`serviceSummaryText`, `rulesSummaryText`, withheld health score)
 *   - Rules Catalog Modal (`CT-001` shown as Unverified with preserved reason, never Passed)
 *   - Coverage Modal (CloudTrail shown as INCOMPLETE, `8 / 9` services, Unverified Checks block)
 *   - DetailDrawer (Unverified Assessment block with actual reason, NO misleading permission/API error text;
 *     genuine CHECK_FAILED still shows permission/API error text; genuine PASSED shows Verified Healthy)
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(frontendRoot, "..");
const distDir = path.join(frontendRoot, "dist");
const pythonBin = process.env.PYTHON_BIN || "python3";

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

const PYTHON_REPORT_GENERATOR = `
import json, os, sys
from botocore.exceptions import ClientError

sys.path.insert(0, os.path.join(sys.argv[1], "backend"))
import local_engine
import test_issue2_cloudtrail_detection as ct_tests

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

const reports = JSON.parse(
  execFileSync(pythonBin, ["-c", PYTHON_REPORT_GENERATOR, repoRoot], {
    encoding: "utf8",
    maxBuffer: 10 * 1024 * 1024,
  })
);

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aws-clarity-unv-"));
const unvPath = path.join(tmpDir, "unverified-test10d.json");
const failPath = path.join(tmpDir, "check-failed-test10c.json");
const passPath = path.join(tmpDir, "passed-test10.json");
fs.writeFileSync(unvPath, JSON.stringify(reports.unverified), "utf8");
fs.writeFileSync(failPath, JSON.stringify(reports.check_failed), "utf8");
fs.writeFileSync(passPath, JSON.stringify(reports.passed), "utf8");

const { chromium } = loadPlaywrightCore();
const chromeExecutable = resolveChromeBinary();
const { server, url: localUrl } = await startStaticDistServer(distDir);
const browser = await chromium.launch({
  ...(chromeExecutable ? { executablePath: chromeExecutable } : {}),
  headless: true,
});

async function importReportInFreshPage(reportPath) {
  const context = await browser.newContext({ viewport: { width: 1280, height: 850 } });
  const page = await context.newPage();
  const consoleErrors = [];
  const externalRequests = [];
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });
  page.on("pageerror", (err) => consoleErrors.push(err.message));
  page.on("request", (req) => {
    const reqUrl = req.url();
    if (!reqUrl.startsWith(localUrl) && !reqUrl.startsWith("data:") && !reqUrl.startsWith("blob:")) {
      externalRequests.push(reqUrl);
    }
  });

  await page.goto(localUrl, { waitUntil: "networkidle" });
  await page.setInputFiles('input[type="file"]', reportPath);
  await page.waitForSelector('button:has-text("rules evaluated")', { timeout: 10000 });
  return { context, page, consoleErrors, externalRequests };
}

try {
  // -------------------------------------------------------------------------
  // 1. UNVERIFIED report (test_10d)
  // -------------------------------------------------------------------------
  {
    const { context, page, consoleErrors, externalRequests } = await importReportInFreshPage(unvPath);
    const bodyText = await page.locator("body").innerText();
    assert.ok(bodyText.includes("8/9 services complete"), "Overview must show 8/9 services complete (not 9/9)");
    assert.ok(!bodyText.includes("9/9 services complete"), "Overview must NEVER show 9/9 services complete");
    assert.ok(bodyText.includes("38/43 rules evaluated"), "Overview must show 38/43 rules evaluated (not 39/43)");
    assert.ok(bodyText.includes("1 unverified"), "Overview must surface 1 unverified rule");
    assert.ok(bodyText.includes("Health score unavailable"), "Health score must remain withheld");

    // Open Rules Catalog Modal
    await page.locator('button:has-text("rules evaluated")').first().click();
    const catalogDialog = page.locator('[role="dialog"][aria-labelledby="checks-catalog-title"]');
    await catalogDialog.waitFor({ state: "visible", timeout: 5000 });

    // Unverified tab must exist and show CT-001 with its preserved reason, NOT Passed
    const unvTab = catalogDialog.locator('button:has-text("Unverified")');
    assert.equal(await unvTab.count(), 1, "Rules Catalog must display an Unverified filter tab");
    await unvTab.click();
    const unvDialogText = await catalogDialog.innerText();
    assert.ok(unvDialogText.includes("CT-001"), "Unverified tab must include CT-001");
    assert.ok(unvDialogText.includes("? Unverified"), "CT-001 must render distinct Unverified status badge");
    assert.ok(
      /TrailNotFoundException|HomeRegion|outside selected --regions/i.test(unvDialogText),
      "Rules Catalog must display the preserved UNVERIFIED reason"
    );
    assert.ok(!unvDialogText.includes("✓ Passed"), "Unverified tab must not show Passed badges");

    // Passed tab must NOT include CT-001
    await catalogDialog.locator('button:has-text("Passed")').click();
    const passedDialogText = await catalogDialog.innerText();
    assert.ok(!passedDialogText.includes("CT-001"), "Passed tab must NEVER contain UNVERIFIED CT-001");
    assert.ok(passedDialogText.includes("CT-002"), "Passed tab must still include genuinely passing CT-002");
    await page.keyboard.press("Escape");
    await catalogDialog.waitFor({ state: "hidden", timeout: 5000 });

    // Open Coverage Modal
    await page.locator('button:has-text("8/9 services complete")').first().click();
    const covDialog = page.locator('[role="dialog"][aria-labelledby="coverage-modal-title"]');
    await covDialog.waitFor({ state: "visible", timeout: 5000 });
    const covText = await covDialog.innerText();
    assert.ok(covText.includes("8 / 9"), "Coverage Modal Services Complete must read 8 / 9");
    assert.ok(
      /Unverified Checks/i.test(covText) && covText.includes("CT-001"),
      "Coverage Modal must display Unverified Checks section with CT-001"
    );
    assert.ok(
      /TrailNotFoundException|HomeRegion/i.test(covText),
      "Coverage Modal must show the actual UNVERIFIED reason"
    );
    // CloudTrail service row must be INCOMPLETE, never COMPLETE
    const ctMatrixRow = covDialog
      .locator("div.p-2\\.5", { hasText: "Resource types:" })
      .filter({ hasText: "CloudTrail" })
      .first();
    const ctRowText = await ctMatrixRow.innerText();
    assert.ok(ctRowText.includes("INCOMPLETE"), `CloudTrail matrix row must be INCOMPLETE, got: ${ctRowText}`);
    assert.ok(!/\bCOMPLETE\b/.test(ctRowText), `CloudTrail matrix row must never read COMPLETE, got: ${ctRowText}`);
    await page.keyboard.press("Escape");
    await covDialog.waitFor({ state: "hidden", timeout: 5000 });

    // Open DetailDrawer for org-multi-region-trail
    await page.locator('button:has-text("Inspect")').first().click();
    const drawer = page.locator('[role="dialog"][aria-label*="org-multi-region-trail"]');
    await drawer.waitFor({ state: "visible", timeout: 5000 });
    const drawerText = await drawer.innerText();
    assert.ok(drawerText.includes("INCOMPLETE"), "DetailDrawer header must show INCOMPLETE status");
    assert.ok(
      /Unverified Assessment/i.test(drawerText),
      "DetailDrawer must show a distinct Unverified Assessment section"
    );
    assert.ok(
      drawerText.includes("CT-001:") && /TrailNotFoundException|HomeRegion/i.test(drawerText),
      "DetailDrawer must display CT-001 and its actual UNVERIFIED reason"
    );
    assert.ok(
      !drawerText.includes("failed due to missing permissions or API errors"),
      "DetailDrawer must NOT falsely claim missing permissions or API errors for an UNVERIFIED check"
    );
    assert.ok(
      !drawerText.includes("✓ CT-001"),
      "DetailDrawer must NEVER list UNVERIFIED CT-001 under Verified Passing Checks"
    );
    assert.ok(drawerText.includes("✓ CT-002") && drawerText.includes("✓ CT-003"), "Passing CT-002 & CT-003 remain visible");
    await page.keyboard.press("Escape");

    assert.deepEqual(consoleErrors, [], `Console errors in UNVERIFIED scenario: ${consoleErrors.join("; ")}`);
    assert.deepEqual(externalRequests, [], `Unexpected external requests: ${externalRequests.join(", ")}`);
    await context.close();
  }

  // -------------------------------------------------------------------------
  // 2. Genuine CHECK_FAILED report (test_10c — AccessDeniedException)
  // -------------------------------------------------------------------------
  {
    const { context, page, consoleErrors } = await importReportInFreshPage(failPath);
    await page.locator('button:has-text("Inspect")').first().click();
    const drawer = page.locator('[role="dialog"][aria-label*="org-multi-region-trail"]');
    await drawer.waitFor({ state: "visible", timeout: 5000 });
    const drawerText = await drawer.innerText();
    assert.ok(
      drawerText.includes("Incomplete Assessment (1 check blocked)"),
      "Genuine CHECK_FAILED must continue showing Incomplete Assessment (blocked)"
    );
    assert.ok(drawerText.includes("AccessDeniedException"), "DetailDrawer must display the genuine AccessDeniedException reason");
    assert.ok(
      drawerText.includes("missing permissions or API errors"),
      "Genuine CHECK_FAILED must retain permission/API error explanation"
    );
    assert.deepEqual(consoleErrors, []);
    await context.close();
  }

  // -------------------------------------------------------------------------
  // 3. Healthy verified report (test_10 — IsLogging=True)
  // -------------------------------------------------------------------------
  {
    const { context, page, consoleErrors } = await importReportInFreshPage(passPath);
    const bodyText = await page.locator("body").innerText();
    assert.ok(bodyText.includes("9/9 services complete"), "Healthy verified scan must show 9/9 services complete");
    assert.ok(bodyText.includes("39/43 rules evaluated"), "Healthy verified scan must show 39/43 rules evaluated");

    await page.locator('button:has-text("rules evaluated")').first().click();
    const catalogDialog = page.locator('[role="dialog"][aria-labelledby="checks-catalog-title"]');
    await catalogDialog.waitFor({ state: "visible", timeout: 5000 });
    await catalogDialog.locator('button:has-text("Passed")').click();
    const passedDialogText = await catalogDialog.innerText();
    assert.ok(passedDialogText.includes("CT-001"), "Verified healthy CT-001 must appear under Passed");
    await page.keyboard.press("Escape");

    await page.locator('button:has-text("Inspect")').first().click();
    const drawer = page.locator('[role="dialog"][aria-label*="org-multi-region-trail"]');
    await drawer.waitFor({ state: "visible", timeout: 5000 });
    const drawerText = await drawer.innerText();
    assert.ok(drawerText.includes("Verified Healthy"), "Verified healthy trail must show Verified Healthy");
    assert.ok(drawerText.includes("✓ CT-001"), "Verified healthy trail must list ✓ CT-001");
    assert.deepEqual(consoleErrors, []);
    await context.close();
  }

  console.log("All UNVERIFIED status propagation browser assertions (Rules Catalog, Coverage, DetailDrawer) passed.");
} finally {
  await browser.close();
  server.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
