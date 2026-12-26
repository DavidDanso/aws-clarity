/**
 * Regression tests for Issue 5 — Tablet (768 × 1024) Resource Table Clipping.
 *
 * Launches headless Chromium against `frontend/dist/`, opens Demo Mode, and verifies
 * all four required viewports (390x844, 768x1024, 1024x768, 1440x900):
 * - No page-level horizontal overflow.
 * - No internal `.clarity-table-wrapper` horizontal clipping (`scrollWidth <= clientWidth`).
 * - Finding information remains visible inside the wrapper and viewport.
 * - `Inspect →` remains visible, within viewport bounds, keyboard-accessible, and clickable.
 * - Mobile (390x844) and Tablet (768x1024) use the stacked card layout; Desktop (1024x768, 1440x900)
 *   preserves the full 6-column table layout.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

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

const VIEWPORTS = [
  { name: "mobile-390x844", width: 390, height: 844, expectStackedCards: true },
  { name: "tablet-768x1024", width: 768, height: 1024, expectStackedCards: true },
  { name: "laptop-1024x768", width: 1024, height: 768, expectStackedCards: false },
  { name: "desktop-1440x900", width: 1440, height: 900, expectStackedCards: false },
];

const { chromium } = loadPlaywrightCore();
const chromeExecutable = resolveChromeBinary();
const { server, url: localUrl } = await startStaticDistServer(distDir);
const browser = await chromium.launch({
  ...(chromeExecutable ? { executablePath: chromeExecutable } : {}),
  headless: true,
});

try {
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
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

  await page.goto(localUrl, { waitUntil: "networkidle" });
  await page.locator('button:has-text("Explore the demo")').first().click();
  await page.waitForSelector('h1:has-text("Account Overview")', { timeout: 5000 });
  await page.waitForSelector(".clarity-table-wrapper tbody tr", { timeout: 5000 });

  for (const vp of VIEWPORTS) {
    await page.setViewportSize({ width: vp.width, height: vp.height });
    await page.waitForTimeout(100);

    const metrics = await page.evaluate(() => {
      const wrapper = document.querySelector(".clarity-table-wrapper");
      const thead = document.querySelector(".clarity-table thead");
      const firstRow = document.querySelector(".clarity-table tbody tr");
      const findingCell = firstRow?.querySelector('td[data-label="Finding"]');
      const inspectBtn = firstRow?.querySelector('td[data-action="true"] button');

      const wRect = wrapper?.getBoundingClientRect();
      const fRect = findingCell?.getBoundingClientRect();
      const bRect = inspectBtn?.getBoundingClientRect();

      return {
        pageOverflow: document.documentElement.scrollWidth - window.innerWidth,
        wrapperScrollWidth: wrapper?.scrollWidth ?? -1,
        wrapperClientWidth: wrapper?.clientWidth ?? -1,
        theadDisplay: thead ? getComputedStyle(thead).display : "",
        wrapperRight: wRect?.right ?? -1,
        findingVisible: Boolean(fRect && fRect.width > 20 && fRect.height > 10),
        findingText: findingCell?.innerText?.trim() || "",
        findingRight: fRect?.right ?? -1,
        inspectVisible: Boolean(bRect && bRect.width > 20 && bRect.height > 10),
        inspectLeft: bRect?.left ?? -1,
        inspectRight: bRect?.right ?? -1,
        innerWidth: window.innerWidth,
      };
    });

    assert.ok(
      metrics.pageOverflow <= 0,
      `[${vp.name}] Page horizontal overflow detected: ${metrics.pageOverflow}px`
    );
    assert.ok(
      metrics.wrapperScrollWidth <= metrics.wrapperClientWidth + 1,
      `[${vp.name}] Internal resource table horizontal clipping: scrollWidth=${metrics.wrapperScrollWidth}px > clientWidth=${metrics.wrapperClientWidth}px`
    );
    if (vp.expectStackedCards) {
      assert.equal(
        metrics.theadDisplay,
        "none",
        `[${vp.name}] Expected stacked card layout (thead display:none), got ${metrics.theadDisplay}`
      );
    } else {
      assert.notEqual(
        metrics.theadDisplay,
        "none",
        `[${vp.name}] Expected desktop table header visible, got display:none`
      );
    }
    assert.ok(
      metrics.findingVisible && metrics.findingText.length > 0,
      `[${vp.name}] Finding column content must be visible`
    );
    assert.ok(
      metrics.findingRight <= metrics.innerWidth + 1,
      `[${vp.name}] Finding cell overflows viewport (${metrics.findingRight} > ${metrics.innerWidth})`
    );
    assert.ok(
      metrics.inspectVisible && metrics.inspectLeft >= 0 && metrics.inspectRight <= metrics.innerWidth + 1,
      `[${vp.name}] Inspect button must be fully inside viewport (left=${metrics.inspectLeft}, right=${metrics.inspectRight}, vw=${metrics.innerWidth})`
    );

    // Verify keyboard focus & click/Enter opens DetailDrawer cleanly on tablet and desktop
    if (vp.name === "tablet-768x1024" || vp.name === "mobile-390x844") {
      const inspectBtn = page.locator('.clarity-table tbody tr td[data-action="true"] button').first();
      await inspectBtn.focus();
      await page.keyboard.press("Enter");
      await page.waitForSelector('[role="dialog"]', { timeout: 3000 });
      await page.keyboard.press("Escape");
      await page.waitForTimeout(100);
      assert.equal(await page.locator('[role="dialog"]').count(), 0, `[${vp.name}] Escape must close DetailDrawer`);

      // Also verify direct pointer click on Inspect works without horizontal scrolling
      await inspectBtn.click();
      await page.waitForSelector('[role="dialog"]', { timeout: 3000 });
      await page.keyboard.press("Escape");
      await page.waitForTimeout(100);
    }

    console.log(
      `PASS [${vp.name}]: pageOverflow=${metrics.pageOverflow}px, table=${metrics.wrapperScrollWidth}/${metrics.wrapperClientWidth}px, thead=${metrics.theadDisplay}, inspectRight=${Math.round(metrics.inspectRight)}px`
    );
  }

  assert.equal(consoleErrors.length, 0, `Unexpected console errors: ${consoleErrors.join("; ")}`);
  assert.equal(externalRequests.length, 0, `Unexpected external network requests: ${externalRequests.join(", ")}`);

  await context.close();
  console.log("All Issue 5 four-viewport responsive resource table checks passed.");
} finally {
  await browser.close();
  server.close();
}
