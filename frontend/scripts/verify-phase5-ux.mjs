/**
 * Phase 5: Usability, Onboarding, Accessibility & Documentation Verification Suite
 *
 * Verifies:
 * - First-five-seconds plain-English landing answers
 * - Honest unpublished v1.1.0 release notice (no silent v1.0.0 install fallback, no invented v1.1.0 URLs)
 * - Verify Before Installing checksum commands (macOS, Linux, PowerShell) + checksum != digital signature note
 * - Step 2 read-only role recommendation + ReadOnly role-name honesty
 * - Step 3 exact offline Wi-Fi guarantee
 * - Production account safety FAQ exact title & balanced disclosures
 * - Accessibility & reduced-motion patterns in CSS and components
 * - Documentation Known Limitations completeness across README.md and docs/
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { isAccountRootPrincipalArn, validateRoleArn } from "../src/utils/formatters.js";
import { extractAccountIdFromArn } from "../src/utils/connectionStorage.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(frontendRoot, "..");

const setupSrc = fs.readFileSync(path.join(frontendRoot, "src", "pages", "SetupScreen.jsx"), "utf8");
const setupFlat = setupSrc.replace(/\s+/g, " ");
const dashSrc = fs.readFileSync(path.join(frontendRoot, "src", "pages", "DashboardScreen.jsx"), "utf8");
const cssSrc = fs.readFileSync(path.join(frontendRoot, "src", "index.css"), "utf8");
const appSrc = fs.readFileSync(path.join(frontendRoot, "src", "App.jsx"), "utf8");

// 1. Published v1.1.0 release accuracy: must link directly to published v1.1.0 release and never show stale unpublished notice
const pyproject = fs.readFileSync(path.join(repoRoot, "pyproject.toml"), "utf8");
const verMatch = pyproject.match(/^version\s*=\s*"([^"]+)"/m);
assert.ok(verMatch, "Unable to parse version from pyproject.toml");
const pkgVersion = verMatch[1];

assert.ok(
  !setupSrc.includes("releases/download/v1.0.0"),
  "SetupScreen must not instruct visitors to install outdated v1.0.0 as hardened"
);
assert.ok(
  !setupSrc.includes("/releases/latest"),
  "SetupScreen must link to the explicit release tag rather than /releases/latest"
);
assert.ok(
  !setupSrc.toLowerCase().includes("not yet published") && !setupSrc.toLowerCase().includes("pending publication"),
  "SetupScreen must not display outdated unpublished-release notices now that v1.1.0 is published"
);
assert.ok(
  setupSrc.includes(`const RELEASE_VERSION = "${pkgVersion}";`),
  `SetupScreen RELEASE_VERSION must match pyproject.toml (${pkgVersion})`
);
assert.ok(
  setupSrc.includes("https://github.com/DavidDanso/aws-clarity/releases/tag/v${RELEASE_VERSION}"),
  "SetupScreen must link directly to the published v1.1.0 GitHub Release tag"
);
assert.ok(setupSrc.includes("aws_clarity-${RELEASE_VERSION}-py3-none-any.whl"));
assert.ok(setupSrc.includes("aws_clarity-${RELEASE_VERSION}.tar.gz") || setupSrc.includes("aws_clarity-{RELEASE_VERSION}.tar.gz"));
assert.ok(setupSrc.includes("aws-clarity-local-{RELEASE_VERSION}.tar.gz"));

// 2. Verify Before Installing commands & checksum vs signature clarity
assert.ok(setupSrc.includes("Verify Before Installing"));
assert.ok(setupSrc.includes("shasum -a 256 -c SHA256SUMS.txt"));
assert.ok(setupSrc.includes("sha256sum -c SHA256SUMS.txt"));
assert.ok(setupSrc.includes("Get-FileHash"));
assert.ok(setupSrc.includes("digital signature"));

// 3. Step 2 honesty + Step 3 exact offline Wi-Fi sentence + Production Account FAQ
assert.ok(setupSrc.includes("Recommended: use a dedicated read-only role first"));
assert.ok(setupSrc.includes("ReadOnly"));
assert.ok(setupSrc.includes("complete effective IAM permissions"));
assert.ok(
  setupFlat.includes("You can turn off your Wi-Fi before dropping your report file. It works the same."),
  "Step 3 must include the exact offline Wi-Fi guarantee sentence"
);
assert.ok(
  setupSrc.includes("Can I use AWS Clarity with a production AWS account?"),
  "FAQ must include exact production account safety question"
);

// 4. Accessibility & reduced-motion patterns
assert.ok(cssSrc.includes(":focus-visible"), "Global :focus-visible outline must be defined");
assert.ok(cssSrc.includes("prefers-reduced-motion: no-preference"), "Motion should opt-in with prefers-reduced-motion: no-preference");
assert.ok(cssSrc.includes("pointer: coarse"), "Coarse pointer touch targets (44px) must be configured");
assert.ok(!cssSrc.includes("overflow-x: clip"), "Avoid overflow-x: clip on html/body per responsive layout guidance");
assert.ok(setupSrc.includes("skip-link") && setupSrc.includes("<main"), "SetupScreen must have skip link and <main> landmark");
assert.ok(dashSrc.includes("skip-link") && dashSrc.includes("<main"), "DashboardScreen must have skip link and <main> landmark");
assert.ok(dashSrc.includes("useDialogFocus"), "DashboardScreen export dialog must use focus management");
assert.ok(appSrc.includes("document.title"), "App must update document.title on view transitions");

// 5. Known Limitations documentation checks
const readme = fs.readFileSync(path.join(repoRoot, "README.md"), "utf8");
const rulesDoc = fs.readFileSync(path.join(repoRoot, "docs", "SUPPORTED_SERVICES_AND_RULES.md"), "utf8");
const troubleDoc = fs.readFileSync(path.join(repoRoot, "docs", "TROUBLESHOOTING.md"), "utf8");

assert.ok(readme.includes("## Known Limitations (v1)"), "README.md must include a visible Known Limitations section");
for (const topic of [
  "customer-managed policy",
  "permission boundaries",
  "IAM groups",
  "account-level S3 Public Access Block",
  "Organizations",
  "CloudTrail Lake",
  "90-second",
  "INFO",
  "S3 Free Tier",
  "security certification",
  "penetration test",
]) {
  assert.ok(
    rulesDoc.toLowerCase().includes(topic.toLowerCase()),
    `docs/SUPPORTED_SERVICES_AND_RULES.md Known Limitations missing topic: ${topic}`
  );
}
assert.ok(troubleDoc.includes("Python 3.10+ Is Missing") && troubleDoc.includes("pipx"));

// 6. Mandatory Security Assurance & Independent-Testing Disclosure across UI & docs
const trustSrc = fs.readFileSync(path.join(frontendRoot, "src", "components", "TrustModal.jsx"), "utf8");
const securityDoc = fs.readFileSync(path.join(repoRoot, "SECURITY.md"), "utf8");
const gettingStartedDoc = fs.readFileSync(path.join(repoRoot, "docs", "GETTING_STARTED.md"), "utf8");
for (const [label, content] of [
  ["SetupScreen.jsx", setupFlat],
  ["TrustModal.jsx", trustSrc.replace(/\s+/g, " ")],
  ["README.md", readme.replace(/\s+/g, " ")],
  ["SECURITY.md", securityDoc.replace(/\s+/g, " ")],
  ["docs/GETTING_STARTED.md", gettingStartedDoc.replace(/\s+/g, " ")],
  ["docs/SUPPORTED_SERVICES_AND_RULES.md", rulesDoc.replace(/\s+/g, " ")],
]) {
  assert.ok(
    content.includes("Security Assurance and Limitations"),
    `${label} must include the Security Assurance and Limitations heading`
  );
  assert.ok(
    content.toLowerCase().includes("independent third-party penetration test") &&
      content.toLowerCase().includes("formal security certification"),
    `${label} must disclose lack of independent third-party penetration test and formal certification`
  );
}

// 7. Customer onboarding IAM trust-hardening, ExternalId, MFA profile & ARN partition checks
assert.ok(
  setupFlat.includes("delegates trust to the entire AWS account") &&
    setupFlat.includes("not only the root user"),
  "SetupScreen must warn that account-root ARNs delegate trust to the entire AWS account"
);
assert.ok(
  setupFlat.includes("not a password or secret") &&
    setupFlat.includes("confused-deputy"),
  "SetupScreen must clarify ExternalId is optional and not a password or secret"
);
assert.ok(
  setupFlat.includes("mfa_serial") &&
    setupFlat.includes("source_profile") &&
    setupFlat.includes("duration_seconds") &&
    setupFlat.includes("external_id = your-customer-specific-external-id") &&
    setupFlat.includes("masked input"),
  "SetupScreen must document AWS CLI shared-config MFA role profile usage including optional external_id"
);
assert.ok(
  trustSrc.replace(/\s+/g, " ").includes("delegates trust to the entire AWS account"),
  "TrustModal must include account-root delegation clarification"
);

// Commercial AWS partition-only ARN validation & account-root principal detection
for (const okArn of [
  "arn:aws:iam::123456789012:role/AWSClarityLocalReadOnlyRole",
  "arn:aws:iam::123456789012:role/service-role/team/Audit.Role+1_2=3,4@5-6",
]) {
  assert.equal(validateRoleArn(okArn), true, `Expected valid commercial Role ARN: ${okArn}`);
  assert.equal(extractAccountIdFromArn(okArn), "123456789012");
}
for (const badArn of [
  "arn:aws-us-gov:iam::123456789012:role/audit/GovAuditRole",
  "arn:aws-cn:iam::123456789012:role/ChinaAuditRole",
  "arn:aws-iso:iam::123456789012:role/IsoRole",
  "arn:aws-fake:iam::123456789012:role/AuditRole",
  "arn:aws:sts::123456789012:role/AuditRole",
  "arn:aws:iam::123456789012:user/Alice",
  "arn:aws:iam::123456789012:root",
  "arn:aws:iam::12345:role/AuditRole",
  "arn:aws:iam::١٢٣٤٥٦٧٨٩٠١٢:role/AuditRole",
  "arn:aws:iam::123456789012:role/Rôle",
  "not-an-arn",
]) {
  assert.equal(validateRoleArn(badArn), false, `Expected invalid/unsupported Role ARN: ${badArn}`);
  assert.equal(extractAccountIdFromArn(badArn), "");
}
assert.equal(isAccountRootPrincipalArn("arn:aws:iam::123456789012:root"), true);
assert.equal(isAccountRootPrincipalArn("arn:aws-us-gov:iam::123456789012:root"), false);
assert.equal(isAccountRootPrincipalArn("arn:aws-cn:iam::123456789012:root"), false);
assert.equal(isAccountRootPrincipalArn("arn:aws:iam::123456789012:role/ReadOnly"), false);
assert.equal(isAccountRootPrincipalArn("arn:aws:iam::123456789012:user/Alice"), false);

// 8. Stage 4B.1 Privacy wording accuracy (no false "AWS access keys" or all "tag values" never-collected claims)
const trustFlat = trustSrc.replace(/\s+/g, " ");
assert.ok(
  !trustFlat.includes("AWS access keys, secret keys"),
  "TrustModal must not claim IAM Access Key IDs are never accessed"
);
assert.ok(
  trustFlat.includes("AWS secret access keys, session tokens, or IAM passwords") &&
    trustFlat.includes("iam:ListAccessKeys") &&
    trustFlat.includes("masked in reports"),
  "TrustModal must accurately distinguish masked IAM Access Key IDs from secret keys"
);
assert.ok(
  trustFlat.includes("sanitized") && trustFlat.includes("Name"),
  "TrustModal must accurately disclose sanitized Name tag collection"
);
assert.ok(
  setupFlat.includes("masked IAM Access Key IDs") &&
    setupFlat.includes("sanitized resource Name tags") &&
    setupFlat.includes("Commercial AWS partition only"),
  "SetupScreen must accurately disclose masked Access Key IDs, Name tags, and commercial-AWS-only support"
);

console.log("All Phase 5 usability, onboarding, accessibility, and documentation static checks passed.");
