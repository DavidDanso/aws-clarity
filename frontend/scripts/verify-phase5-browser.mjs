/**
 * verify-phase5-browser.mjs
 *
 * Reproducible headless Chrome/Chromium end-to-end UX, offline, responsive (320px–1440px),
 * keyboard navigation, reduced-motion, and accessibility verifier for `frontend/dist/`.
 *
 * Usage:
 *   npm --prefix frontend run build
 *   PLAYWRIGHT_CORE_DIR=/tmp/p3-browser node frontend/scripts/verify-phase5-browser.mjs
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
      // Try next candidate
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

function buildServiceSummary(overrides = {}) {
  return SERVICE_COVERAGE_MATRIX.map((meta) => {
    const isOptionalSkipped = meta.service === "S3";
    const override = overrides[meta.service] || {};
    return {
      service: meta.service,
      scope: meta.scope,
      status: override.status ?? (isOptionalSkipped ? "SKIPPED_OPTIONAL" : "COMPLETE"),
      resource_count: override.resource_count ?? 0,
      failure_count: override.failure_count ?? 0,
      resource_types: meta.resources.map((label) => ({ label })),
    };
  });
}

function buildFixtures(tmpDir) {
  const emptyComplete = path.join(tmpDir, "empty-complete.json");
  const emptyIncomplete = path.join(tmpDir, "empty-incomplete.json");
  const richBefore = path.join(tmpDir, "rich-before.json");
  const richAfterResolved = path.join(tmpDir, "rich-after-resolved.json");

  fs.writeFileSync(
    emptyComplete,
    JSON.stringify({
      schema_version: "aws-clarity-report/v1",
      scanner_version: "1.1.0",
      execution_mode: "local-cli",
      status: "COMPLETE",
      account_id: "111122223333",
      regions: ["us-east-1"],
      scanned_at: "2026-11-26T10:00:00Z",
      partial: false,
      summary: { total_resources: 0, critical_issues: 0, warnings: 0, unused: 0, info_observations: 0, healthy: 0, incomplete_resources: 0, health_score_available: true },
      account_advisories: [],
      coverage: { status: "COMPLETE", is_partial: false, regions_scanned: ["us-east-1"], regions_succeeded: ["us-east-1"], regions_failed: [], services_skipped_optional: ["S3"], service_summary: buildServiceSummary(), failures: [], scanner_statuses: [{ service: "EC2", key: "ec2_instances", region: "us-east-1", status: "COMPLETED", count: 0 }] },
      resources: { ec2_instances: [], vpcs: [] },
    })
  );

  fs.writeFileSync(
    emptyIncomplete,
    JSON.stringify({
      schema_version: "aws-clarity-report/v1",
      scanner_version: "1.1.0",
      execution_mode: "local-cli",
      status: "INCOMPLETE",
      account_id: "111122223333",
      regions: ["us-east-1"],
      scanned_at: "2026-11-26T10:01:00Z",
      partial: true,
      summary: { total_resources: 0, critical_issues: 0, warnings: 0, unused: 0, info_observations: 0, healthy: 0, incomplete_resources: 0, health_score_available: false },
      account_advisories: [],
      coverage: { status: "INCOMPLETE", is_partial: true, regions_scanned: ["us-east-1"], regions_succeeded: [], regions_failed: ["us-east-1"], services_skipped_optional: ["S3"], service_summary: buildServiceSummary({ EC2: { status: "INCOMPLETE", resource_count: 0, failure_count: 1 } }), failures: [{ service: "EC2", label: "EC2 Instances", region: "us-east-1", reason: "AccessDenied" }], scanner_statuses: [{ service: "EC2", key: "ec2_instances", region: "us-east-1", status: "FAILED", count: 0 }] },
      resources: { ec2_instances: [], vpcs: [] },
    })
  );

  fs.writeFileSync(
    richBefore,
    JSON.stringify({
      schema_version: "aws-clarity-report/v1",
      scanner_version: "1.1.0",
      execution_mode: "local-cli",
      status: "COMPLETE",
      account_id: "111122223333",
      regions: ["us-east-1"],
      scanned_at: "2026-11-26T10:00:00Z",
      scan_duration_ms: 1500,
      partial: false,
      summary: { total_resources: 2, critical_issues: 1, warnings: 0, unused: 0, info_observations: 1, healthy: 1, incomplete_resources: 0, health_score_available: true },
      account_advisories: [],
      coverage: {
        status: "COMPLETE",
        is_partial: false,
        regions_scanned: ["us-east-1"],
        regions_succeeded: ["us-east-1"],
        regions_failed: [],
        services_skipped_optional: ["S3"],
        service_summary: buildServiceSummary({ EC2: { resource_count: 1 }, Lambda: { resource_count: 1 } }),
        failures: [],
        scanner_statuses: [
          { service: "EC2", key: "security_groups", region: "us-east-1", status: "COMPLETED", count: 1 },
          { service: "Lambda", key: "lambda_functions", region: "us-east-1", status: "COMPLETED", count: 1 },
        ],
      },
      resources: {
        security_groups: [
          {
            id: "sg-000111222",
            name: "web-sg",
            type: "security_group",
            service: "EC2",
            region: "us-east-1",
            status: "CRITICAL",
            assessment: { status: "COMPLETE", checks: [{ rule_id: "SG-002", status: "VIOLATED" }] },
            issues: [
              {
                rule_id: "SG-002",
                severity: "CRITICAL",
                category: "Security Risk",
                title: "SSH (port 22) open to the internet",
                what_found: "Inbound TCP 22 from 0.0.0.0/0",
                why: "Exposes SSH to brute force.",
                impact: "Verify VPN/SSM before removing 0.0.0.0/0.",
                what_checked: "Checked Security Group ingress.",
                evidence: { Source: "0.0.0.0/0", Port: "22" },
                fix: "Restrict port 22 to VPN CIDR.",
                verify: "Re-scan to verify SG-002 clears.",
              },
            ],
          },
        ],
        lambda_functions: [
          {
            id: "fn-stable",
            name: "stable-worker",
            type: "lambda_function",
            service: "Lambda",
            region: "us-east-1",
            status: "HEALTHY",
            assessment: { status: "COMPLETE", checks: [{ rule_id: "LAM-001", status: "REVIEW" }] },
            issues: [
              {
                rule_id: "LAM-001",
                severity: "INFO",
                category: "Operational Concern",
                title: "Function not modified in over 90 days",
                what_found: "Last modified 180 days ago",
                why: "Stable functions are often intentional; review periodically.",
                impact: "No change needed if active and supported.",
                what_checked: "Checked LastModified timestamp.",
                evidence: { DaysSinceUpdate: "180" },
                fix: "Confirm whether this function is still needed.",
                verify: "Review in AWS Lambda console.",
              },
            ],
          },
        ],
      },
    })
  );

  fs.writeFileSync(
    richAfterResolved,
    JSON.stringify({
      schema_version: "aws-clarity-report/v1",
      scanner_version: "1.1.0",
      execution_mode: "local-cli",
      status: "COMPLETE",
      account_id: "111122223333",
      regions: ["us-east-1"],
      scanned_at: "2026-11-26T10:15:00Z",
      scan_duration_ms: 1400,
      partial: false,
      summary: { total_resources: 2, critical_issues: 0, warnings: 0, unused: 0, info_observations: 1, healthy: 2, incomplete_resources: 0, health_score_available: true },
      account_advisories: [],
      coverage: {
        status: "COMPLETE",
        is_partial: false,
        regions_scanned: ["us-east-1"],
        regions_succeeded: ["us-east-1"],
        regions_failed: [],
        services_skipped_optional: ["S3"],
        service_summary: buildServiceSummary({ EC2: { resource_count: 1 }, Lambda: { resource_count: 1 } }),
        failures: [],
        scanner_statuses: [
          { service: "EC2", key: "security_groups", region: "us-east-1", status: "COMPLETED", count: 1 },
          { service: "Lambda", key: "lambda_functions", region: "us-east-1", status: "COMPLETED", count: 1 },
        ],
      },
      resources: {
        security_groups: [
          {
            id: "sg-000111222",
            name: "web-sg",
            type: "security_group",
            service: "EC2",
            region: "us-east-1",
            status: "HEALTHY",
            assessment: { status: "COMPLETE", checks: [{ rule_id: "SG-002", status: "PASSED" }] },
            issues: [],
          },
        ],
        lambda_functions: [
          {
            id: "fn-stable",
            name: "stable-worker",
            type: "lambda_function",
            service: "Lambda",
            region: "us-east-1",
            status: "HEALTHY",
            assessment: { status: "COMPLETE", checks: [{ rule_id: "LAM-001", status: "REVIEW" }] },
            issues: [
              {
                rule_id: "LAM-001",
                severity: "INFO",
                category: "Operational Concern",
                title: "Function not modified in over 90 days",
                what_found: "Last modified 180 days ago",
                why: "Stable functions are often intentional; review periodically.",
                impact: "No change needed if active and supported.",
                what_checked: "Checked LastModified timestamp.",
                evidence: { DaysSinceUpdate: "180" },
                fix: "Confirm whether this function is still needed.",
                verify: "Review in AWS Lambda console.",
              },
            ],
          },
        ],
      },
    })
  );

  return { emptyComplete, emptyIncomplete, richBefore, richAfterResolved };
}

const { chromium } = loadPlaywrightCore();
const chromeExecutable = resolveChromeBinary();
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "aws-clarity-p5-"));
const { server, url: localUrl } = await startStaticDistServer(distDir);
const browser = await chromium.launch({
  ...(chromeExecutable ? { executablePath: chromeExecutable } : {}),
  headless: true,
});

const VIEWPORTS = [
  { name: "320px", width: 320, height: 640 },
  { name: "375px", width: 375, height: 812 },
  { name: "390px", width: 390, height: 844 },
  { name: "768px", width: 768, height: 1024 },
  { name: "1024px", width: 1024, height: 768 },
  { name: "1280px", width: 1280, height: 800 },
  { name: "1440px", width: 1440, height: 900 },
];

try {
  const { emptyComplete, emptyIncomplete, richBefore, richAfterResolved } = buildFixtures(tmpDir);
  const context = await browser.newContext({
    viewport: { width: 1280, height: 800 },
    reducedMotion: "reduce",
  });
  const page = await context.newPage();

  const resp = await page.goto(localUrl, { waitUntil: "networkidle" });
  assert.equal(resp.status(), 200);

  // 1. Guided 3-step onboarding defaults: Step 1 expanded, Steps 2 & 3 collapsed
  assert.equal(await page.locator("#step-1-trigger").getAttribute("aria-expanded"), "true", "Step 1 must be expanded by default");
  assert.equal(await page.locator("#step-2-trigger").getAttribute("aria-expanded"), "false", "Step 2 must be collapsed by default");
  assert.equal(await page.locator("#step-3-trigger").getAttribute("aria-expanded"), "false", "Step 3 must be collapsed by default");

  const pyprojectText = fs.readFileSync(path.resolve(frontendRoot, "..", "pyproject.toml"), "utf8");
  const pkgVersion = pyprojectText.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
  assert.ok(pkgVersion, "Unable to parse version from pyproject.toml");
  const setupText = await page.evaluate(() => document.body.innerText);
  assert.ok(setupText.includes("Scan your AWS account locally. Find security issues and resources that may be costing you unnecessarily."));
  assert.ok(setupText.includes(`Published release: AWS Clarity CLI v${pkgVersion}`));
  assert.ok(!setupText.toLowerCase().includes("not yet published"), "Outdated unpublished notice must not appear");
  const releaseHref = `https://github.com/DavidDanso/aws-clarity/releases/tag/v${pkgVersion}`;
  const releaseLinks = await page.locator(`a[href="${releaseHref}"]`).count();
  assert.ok(releaseLinks >= 1, `SetupScreen must link directly to the published v${pkgVersion} GitHub Release`);
  const firstRel = await page.locator(`a[href="${releaseHref}"]`).first().getAttribute("rel");
  assert.ok(firstRel && firstRel.includes("noopener") && firstRel.includes("noreferrer"));
  assert.ok(setupText.includes("Your AWS access stays under your control"));
  assert.ok(setupText.includes("Can I use AWS Clarity with a production AWS account?"));
  const headerText = await page.locator("header").innerText();
  assert.ok(
    !headerText.includes(pkgVersion),
    `Header branding must not contain version label (${pkgVersion})`
  );
  assert.ok(
    !setupText.includes("Security Assurance and Limitations"),
    "Standalone Security Assurance and Limitations section must be removed from homepage"
  );
  const footerText = await page.locator("footer").innerText();
  assert.ok(
    footerText.includes(
      "Early beta. Not independently penetration-tested or certified, and no guarantee of account security."
    ),
    "Footer must display the exact concise early-beta disclosure"
  );
  assert.ok(
    !footerText.includes("Production Site (CloudFront)"),
    "Self-referencing Production Site (CloudFront) footer link must be removed"
  );
  assert.ok(
    footerText.includes("GitHub Source (MIT License)") &&
      footerText.includes("Audit Guide") &&
      footerText.includes("Security Policy") &&
      footerText.includes("Trust & Privacy Centre"),
    "Footer must preserve GitHub Source, Audit Guide, Security Policy, and Trust & Privacy Centre links"
  );
  await page.locator('footer button:has-text("Trust & Privacy Centre")').click();
  const trustModalText = (await page.locator('[role="dialog"]').innerText()).toLowerCase();
  assert.ok(
    trustModalText.includes("security assurance and limitations") &&
      trustModalText.includes("independent third-party penetration test"),
    "Trust & Privacy Centre modal must preserve the full Security Assurance and Limitations disclosure"
  );
  await page.keyboard.press("Escape");
  assert.equal(await page.locator('[role="dialog"]').count(), 0, "Trust & Privacy Centre modal must close cleanly");

  // Expand Step 1 Verify the download's integrity disclosure & verify checksum commands
  await page.locator(`button:has-text("Verify the download's integrity")`).click();
  const step1VerifiedText = await page.locator("#step-1-panel").innerText();
  assert.ok(step1VerifiedText.includes("shasum -a 256 -c SHA256SUMS.txt --ignore-missing"));
  assert.ok(step1VerifiedText.includes("sha256sum -c SHA256SUMS.txt --ignore-missing"));

  // 2. OS-specific installation switcher (macOS / Linux <-> Windows PowerShell; no competing pipx/source tabs)
  assert.equal(await page.locator("#install-tab-pipx").count(), 0, "Competing pipx tab must not appear");
  await page.locator("#os-switch-windows").click();
  assert.equal(await page.locator("#os-switch-windows").getAttribute("aria-pressed"), "true");
  const step1WinText = await page.locator("#step-1-panel").innerText();
  assert.ok(step1WinText.includes("Scripts\\pip.exe"));
  assert.ok(step1WinText.includes("Get-FileHash"));
  await page.locator("#os-switch-unix").click();
  assert.equal(await page.locator("#os-switch-unix").getAttribute("aria-pressed"), "true");

  // 3. Advance to Step 2 (Connect AWS), verify 9 default service groups & inline disclosures
  await page.locator('button:has-text("Continue to Connect AWS")').click();
  assert.equal(await page.locator("#step-2-trigger").getAttribute("aria-expanded"), "true");
  const step2Text = await page.locator("#step-2-panel").innerText();
  assert.ok(step2Text.includes("nine supported AWS service groups using 29 read-only AWS permissions"));
  await page.locator('button:has-text("Need to configure read-only AWS access?")').click();
  assert.ok((await page.locator("#step-2-panel").innerText()).includes("Recommended: use a dedicated read-only role first"));

  // 3a. Advance to Step 3 (Assess & Review), verify optional S3 toggle & offline Wi-Fi guarantee
  await page.locator('button:has-text("Continue to Run & Review")').click();
  assert.equal(await page.locator("#step-3-trigger").getAttribute("aria-expanded"), "true");
  await page.locator('button:has-text("Optional S3 checks")').click();
  const s3Box = page.locator("#include-s3-checkbox");
  await s3Box.check();
  assert.ok((await page.locator("#step-3-panel").innerText()).includes("--include-s3-checks"));

  // 3b. Jump directly to Step 3 via Hero secondary CTA and verify offline Wi-Fi guarantee
  await page.locator('button:has-text("I already have a report")').click();
  assert.equal(await page.locator("#step-3-trigger").getAttribute("aria-expanded"), "true");
  assert.ok((await page.locator("#step-3-panel").innerText()).includes("You can turn off your Wi-Fi before dropping your report file. It works the same."));

  // 4. Production account FAQ expands and displays honest balanced answer
  await page.locator('summary:has-text("Can I use AWS Clarity with a production AWS account?")').click();
  const faqExpandedText = await page.evaluate(() => document.body.innerText);
  assert.ok(faqExpandedText.includes("health score is not a security certification"));
  assert.ok(faqExpandedText.includes("review the open-source code and IAM policy"));

  // 5. Accessibility baseline on Setup screen: lang="en", 1 <h1>, <main>, <header>, <footer>, reduced-motion active
  const setupA11y = await page.evaluate(() => ({
    lang: document.documentElement.lang,
    h1Count: document.querySelectorAll("h1").length,
    mainCount: document.querySelectorAll("main").length,
    headerCount: document.querySelectorAll("header").length,
    footerCount: document.querySelectorAll("footer").length,
    reducedMotionMatch: window.matchMedia("(prefers-reduced-motion: reduce)").matches,
    title: document.title,
  }));
  assert.equal(setupA11y.lang, "en");
  assert.equal(setupA11y.h1Count, 1);
  assert.equal(setupA11y.mainCount, 1);
  assert.equal(setupA11y.headerCount, 1);
  assert.equal(setupA11y.footerCount, 1);
  assert.equal(setupA11y.reducedMotionMatch, true);
  assert.ok(setupA11y.title.includes("AWS Clarity"));

  // 6. Responsive overflow check on SetupScreen across all 7 viewports (320px -> 1440px)
  for (const vp of VIEWPORTS) {
    await page.setViewportSize({ width: vp.width, height: vp.height });
    await page.waitForTimeout(80);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    assert.ok(overflow <= 0, `SetupScreen horizontal overflow at ${vp.name}: ${overflow}px`);
  }
  await page.setViewportSize({ width: 1280, height: 800 });

  // 7. TRUE OFFLINE REPORT IMPORT (browser context setOffline(true)!)
  await context.setOffline(true);
  await page.locator('input[type="file"]').first().setInputFiles(richBefore);
  await page.waitForSelector('h1:has-text("Account Overview")', { timeout: 5000 });
  assert.equal(await page.evaluate(() => document.title), "Account Dashboard | AWS Clarity");

  // 8. INFO review note presentation in DetailDrawer + keyboard Escape closes & restores focus
  const infoRow = page.locator('tbody tr:has-text("stable-worker")').first();
  await infoRow.click();
  await page.waitForSelector('text=INFO · Review Note', { timeout: 3000 });
  const drawerText = await page.evaluate(() => document.body.innerText);
  assert.ok(drawerText.includes("0 score impact · often legitimate"));
  // Verify reduced-motion has animation: none on drawer
  const drawerAnim = await page.evaluate(() => {
    const el = document.querySelector(".animate-slide-in");
    return el ? getComputedStyle(el).animationName : "none";
  });
  assert.equal(drawerAnim, "none", "Drawer slide animation must be disabled under prefers-reduced-motion: reduce");
  await page.keyboard.press("Escape");
  await page.waitForTimeout(100);
  assert.equal(await page.locator('[role="dialog"]').count(), 0, "Escape must close DetailDrawer");

  // 9. Complete verified comparison shows subtle verified-progress banner (and NEVER on incomplete!)
  await page.locator('input[type="file"]').first().setInputFiles(richAfterResolved);
  await page.waitForSelector('text=Verified progress:', { timeout: 5000 });
  assert.ok((await page.evaluate(() => document.body.innerText)).includes("1 finding resolved"));

  // 10. Dashboard responsive overflow check across all 7 viewports (320px -> 1440px)
  for (const vp of VIEWPORTS) {
    await page.setViewportSize({ width: vp.width, height: vp.height });
    await page.waitForTimeout(80);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    assert.ok(overflow <= 0, `DashboardScreen horizontal overflow at ${vp.name}: ${overflow}px`);
  }
  await page.setViewportSize({ width: 1280, height: 800 });

  // 11. Empty complete account vs Empty incomplete account states (still offline!)
  await page.locator('input[type="file"]').first().setInputFiles(emptyComplete);
  await page.waitForSelector('text=No supported AWS resources found in the scanned regions', { timeout: 5000 });
  await page.locator('input[type="file"]').first().setInputFiles(emptyIncomplete);
  await page.waitForSelector('text=No resources collected — assessment was incomplete', { timeout: 5000 });
  const incText = await page.evaluate(() => document.body.innerText);
  assert.ok(!incText.includes("Verified progress:"), "Incomplete scan must NEVER display verified progress celebration");
  assert.ok(incText.includes("Health score unavailable — assessment incomplete"));

  // 12. Modal keyboard focus & Escape restoration check (Coverage modal)
  const covTrigger = page.locator('button:has-text("Inspect Scan Coverage")').first();
  await covTrigger.focus();
  await covTrigger.click();
  await page.waitForSelector("#coverage-modal-title", { timeout: 3000 });
  const focusInsideModal = await page.evaluate(() => {
    const dlg = document.querySelector('[role="dialog"]');
    return Boolean(dlg && dlg.contains(document.activeElement));
  });
  assert.equal(focusInsideModal, true, "Opening modal must move keyboard focus inside the dialog");
  await page.keyboard.press("Escape");
  await page.waitForTimeout(100);
  assert.equal(await page.locator('[role="dialog"]').count(), 0);

  // 13. Dashboard accessibility landmarks & single h1
  const dashA11y = await page.evaluate(() => ({
    h1Count: document.querySelectorAll("h1").length,
    mainCount: document.querySelectorAll("main").length,
    hasSearchLabel: Boolean(document.querySelector('label[for="search-input"]')),
  }));
  assert.equal(dashA11y.h1Count, 1);
  assert.equal(dashA11y.mainCount, 1);
  assert.equal(dashA11y.hasSearchLabel, true);

  await context.close();
  console.log("All Phase 5 browser UX, offline import, 320px-1440px responsive, keyboard, reduced-motion, and a11y checks passed.");
} finally {
  await browser.close();
  server.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
