# Changelog

All notable changes to AWS Clarity are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.1.8] — 2026-12-26

### Regional Scan Reliability & Failure Transparency
- Reduced the local regional/probe worker concurrency cap from 24 to 12 and interleaved collector task submission round-robin across regions so a slow region does not monopolize worker capacity.
- Replaced the flat 90-second local scan deadline with a deterministic region-scaled budget (`max(90, min(180, 30 + 4.5 * N))` seconds — 90 seconds minimum up to 180 seconds, e.g., 174 seconds across 32 regions), with upfront deadline pre-checks so no new AWS tasks are submitted after expiry and non-blocking `shutdown(wait=False, cancel_futures=True)` cleanup on interrupts and exceptional paths.
- Separated regional scan failure reporting into distinct categories (scan time-budget expiration, AWS endpoint connection timeout, preflight connectivity failure, IAM permission denial, AWS throttling, and other collection errors) in both CLI output and the web dashboard.

### CloudTrail Shadow-Trail Detection & `UNVERIFIED` Status Propagation
- Updated CloudTrail discovery to use `cloudtrail:DescribeTrails(includeShadowTrails=True)` (deduplicated by ARN preferring each trail's `HomeRegion`) and resolve surviving shadow-trail logging status via `cloudtrail:GetTrailStatus` using the full `TrailARN` within the selected-region scope without contacting unselected regions.
- Marked shadow-trail `CT-001` checks whose logging status cannot be established within an explicit `--regions` scope as `UNVERIFIED` (keeping the trail and CloudTrail service `INCOMPLETE` and withholding the health score, never falsely marking them `HEALTHY` or `PASSED`, and distinguishing them from genuine permission or API failures across `service_summary`, Rules Catalog, Coverage Modal, DetailDrawer, and Scan Comparison).
- Hardened `build_cloudtrail_account_advisories()` so `CRITICAL` `CT-000` is emitted only when every target region has an explicitly `COMPLETED` CloudTrail status entry under full all-regions discovery; incomplete or explicit `--regions` scans emit non-penalizing `INFO` advisories instead.

### Dashboard Usability, Coverage Clarity & KPI Accuracy
- Surfaced all material incomplete-coverage causes together in the Account Overview and Coverage Modal (distinguishing unreachable regions, time-budget expirations, missing IAM permissions, throttling, unverified checks, and intentionally skipped optional S3 checks).
- Excluded `INFO`-only `HEALTHY` cost-review notes (`EC2-001`, `NAT-002`, `SNAP-001`, `DDB-002`) and non-cost `Operational Concern` findings (`IGW-001`) from actionable Cost Waste KPIs, report `cost_risk_findings`, and the Cost Waste table filter, and added a concise overlap note in the dashboard.
- Switched the Resource Table to stacked cards below `900px` (`@container (width < 900px)`) and tightened desktop column sizing to eliminate horizontal clipping on tablet (`768×1024`) while preserving the 6-column desktop table.
- Added plain-English severity weight definitions (`CRITICAL -10`, `WARNING -4`, `UNUSED -1`, `INFO 0`) and rating bands to the Score Modal and Checks Catalog, and kept `"How health score & severities work →"` accessible even when the numeric health score is withheld.

### CI & Infrastructure Hardening (Merged Since v1.1.7)
- Decoupled independent macOS compatibility testing (`macos-15-intel`) from release publication in GitHub Actions and added automated execution of the frontend coverage, KPI, tablet-layout, score-explanation, and `UNVERIFIED` backend-to-frontend/browser regression suites in `.github/workflows/ci-release.yml`.
- Hardened production static-hosting Terraform (`infra/s3_hosting.tf`) by setting `force_destroy = false` on the frontend S3 bucket and removing the unused destroy-time `null_resource`.

---

## [1.1.7] — 2026-12-21

- v1.1.7: corrected cost wording on the website

---

## [1.1.6] — 2026-12-20

> **Upgrade Note for Existing Users (Read-Only IAM Policy):** `v1.1.6` adds one strictly read-only AWS IAM API call, `iam:GetLoginProfile`, bringing the default zero-request-charge policy from **28 → 29 actions** (**34 → 35** with optional S3 checks). `iam:GetLoginProfile` inspects only whether a console password login profile exists (it never reads passwords and carries **\$0** incremental AWS API charges). Existing users with a custom read-only role should add `iam:GetLoginProfile` to their policy (or update from `infra/aws-clarity-readonly-role.yaml` / `aws-clarity policy`). If `iam:GetLoginProfile` is missing, AWS Clarity degrades safely—marking affected IAM users and `IAM-009` as **`INCOMPLETE` (`CHECK_FAILED`)** with the health score withheld and reporting `iam:GetLoginProfile` as a `MISSING` permission, **never** falsely marking the user `HEALTHY`.

### Must-Fix Audit Remediations
- **`F-08` (IAM-009 Console MFA Accuracy):** Updated `backend/scanner/iam.py` and `backend/scanner/misconfig.py` to call `iam:GetLoginProfile` so IAM users with a console password and `0` MFA devices trigger `CRITICAL` (`IAM-009`) even when `PasswordLastUsed` is `None` (never signed in yet). `NoSuchEntity` is handled cleanly as a normal non-console user (`has_login_profile: False`), while `AccessDenied`, throttling, 5xx, or timeouts fail closed to `CHECK_FAILED` / `INCOMPLETE` with the health score withheld. Added `iam:GetLoginProfile` to `backend/api_guard.py` (29 default / 35 total), `aws-clarity doctor`, `infra/aws-clarity-readonly-role.yaml`, `frontend/src/utils/constants.js`, and documentation.
- **`F-15` (Multi-Permission Service `AccessDenied` Attribution):** Fixed `_SERVICE_OWN_PERMISSIONS` in `backend/lambda_handler.py` to split comma-separated permission strings so genuine `AccessDenied` failures on `S3`, `IAM`, `DynamoDB`, and `CloudTrail` are accurately classified as `MISSING` rather than `UNAVAILABLE`.
- **`F-07` (Throttling, 5xx & Scan-Budget Timeout Attribution):** Gated `MISSING` permission status and `required_permission` behind `_is_authorization_denial_message()` in `backend/lambda_handler.py` and `backend/local_engine.py` so throttling (`ThrottlingException`), transient AWS 5xx (`ServiceUnavailable`, `InternalError`), and scan-budget `TIMED_OUT` failures report `UNAVAILABLE` with `required_permission: null`. Updated `frontend/src/utils/coverageSummary.js` and `frontend/src/components/CoverageModal.jsx` to render `Required IAM action(s)` strictly when `category === "PERMISSION_DENIED"`.
- **`F-01` (Responsive Feedback Button Layout):** Replaced the fixed bottom-right `Feedback` overlay in `frontend/src/App.jsx` with an in-flow `frontend/src/components/FeedbackMenu.jsx` footer control in `SetupScreen.jsx` and `DashboardScreen.jsx` (verified with zero overlap and zero menu clipping at `1280`, `1024`, `768`, and `390` viewport widths).

### Quick Wins & Polish
- **`F-05` (CLI & Doc Alignment):** Aligned `aws-clarity policy` default output with `scan`/`doctor` (29 zero-cost default actions; `--include-s3-checks` for 35 actions; `--zero-cost-only` retained for compatibility); updated `IAM-009`/`IAM-010` verify text from `"re-scan in AWS Clarity"` to `aws-clarity scan` + import; unified `"Explore the demo, no AWS needed"` wording; added `--ignore-missing` to `shasum` commands in `SECURITY.md` and `.github/workflows/ci-release.yml`; added `docs/AUDIT.md` to `README.md`; refreshed `docs/THREAT_MODEL.md`.
- **`F-12` (Unicode Bidi Hardening):** Stripped Unicode bidirectional override/isolate characters (`U+202A`–`U+202E`, `U+2066`–`U+2069`, `U+200E`, `U+200F`) in `backend/utils.py` and `frontend/src/utils/reportImporter.js`.
- **`F-09` (Rule Interaction Accuracy):** Marked `SG-002`–`SG-004` as `SUPERSEDED` (instead of `PASSED`) when `SG-001` (`IpProtocol: "-1"`) fires so they never appear under "Verified Passing Checks"; replaced `break` in `IAM-005` so `IAM-008` continues evaluating subsequent trust statements.
- **`F-17` (CloudWatch Cost Disclosure):** Added a footnote in `docs/COST_TRANSPARENCY.md` explaining Amazon CloudWatch's 1,000,000 requests/month Always-Free API request pool for very high-volume accounts.
- **`F-14` (Shallow Source Clone):** Recommended `git clone --depth 1` in `README.md` Option B.
- **`F-06` (Copy Singularization):** Singularized `"1 action"` vs `"N actions"` in `frontend/src/pages/SetupScreen.jsx` and verified zero empty `<a>` anchors.
- **`F-16` (Deterministic Ordering):** Sorted `resources[*]` by `(region, id)`, `coverage.scanner_statuses` by `(service, key, region)`, and `coverage.failures` deterministically in `backend/local_engine.py`.

---

## [1.1.5] — 2026-12-20

### VPC-001 Cross-Service Dependency Classification
- Preserved the actual failing upstream service (`EC2` and/or `RDS`) and underlying error reason when `VPC-001` cannot verify public workloads in a default VPC (`backend/scanner/misconfig.py`), instead of collapsing failures to a generic message.
- Added shared failure-permission and service-permission derivation helpers (`backend/lambda_handler.py`, `backend/local_engine.py`) so `VPC-001` never attributes cross-service dependency failures to `ec2:DescribeVpcs` (which already succeeded to discover the default VPC).
- Propagated an upstream IAM action (`ec2:DescribeInstances` and/or `rds:DescribeDBInstances`) on `VPC-001` **only** when the underlying error explicitly indicates an authorization denial (`AccessDenied` / `AccessDeniedException`, `Access denied`, `UnauthorizedOperation` / `Client.UnauthorizedOperation`, `UnauthorizedException`, `not authorized`, `explicit deny`, `AuthFailure`).
- Ensured connectivity timeouts, AWS API throttling (`ThrottlingException`, `RequestLimitExceeded`), scanner time-budget exhaustion (`Collector exceeded scan time budget`), and temporary service errors leave `VPC-001` `required_permission` as `null` (`None`) and `permission_checks["VPC"]["status"]` as `UNAVAILABLE` while preserving genuine EC2 and RDS authorization-denial reporting.

### Coverage Dashboard & Report Compatibility
- Updated frontend coverage failure grouping and modal rendering (`frontend/src/utils/coverageSummary.js`, `frontend/src/components/CoverageModal.jsx`) to group connectivity-blocked `VPC-001` checks alongside same-region upstream collection failures under **Regional Connectivity Issues** (`N dependent check(s) could not be verified`), suppress stale `ec2:DescribeVpcs` permission labels, and preserve backwards-compatible handling when importing older `v1.1.4` / `v1.1.3` reports.
- Aligned frontend `PERMISSION_DENIED_PATTERN` with backend authorization-denial patterns without altering IAM permissions (28 default + 6 optional S3 disabled by default), the 43 deterministic rules, the `aws-clarity-report/v1` schema, or the local-first `connect-src 'none'` privacy architecture.
- *(Note: This release improves how AWS Clarity classifies and displays cross-service dependency failures; it does not alter underlying AWS regional network connectivity or expand service/rule coverage.)*

### Test & Maintenance Improvements
- Added backend and frontend regression tests (`backend/test_regional_coverage_diagnostics.py`, `frontend/scripts/verify-phase2-correctness.mjs`) covering connectivity timeouts, genuine EC2/RDS authorization denials, scanner time-budget exhaustion, throttling/service errors, mixed failures, and healthy/violated default VPC evaluation.
- Updated the Phase 5 browser test's synthetic fixtures (`frontend/scripts/verify-phase5-browser.mjs`) to include canonical `coverage.service_summary` entries derived from `SERVICE_COVERAGE_MATRIX`, resolving the pre-existing fixture failure without weakening `validateServiceCoverageMetadata` or any report validation checks.
- Updated transitive frontend dev dependency `semver` (`6.3.1` → `6.3.2`) in `frontend/package-lock.json` to resolve `GHSA-rfgr-cjwv-66j6` (`npm audit`: 0 vulnerabilities).

---

## [1.1.4] — 2026-12-15

### Botocore Endpoint Timeout Classification & Coverage Accuracy
- Updated backend connectivity error classification (`backend/lambda_handler.py`, `backend/local_engine.py`) to recognize Botocore's `Connect timeout on endpoint URL` and `Read timeout on endpoint URL` (plus `read timed out`) case-insensitively across both `ScannerError` and generic exception paths, distinguishing endpoint connectivity failures from IAM authorization denials.
- Set `required_permission` to `null` (`None`) for recognized connectivity failures and updated service `permission_checks` derivation so services whose permissions cannot be verified due exclusively to endpoint connectivity report `UNAVAILABLE` instead of `MISSING` (while preserving `INCOMPLETE` scan status and withheld health scores).
- Updated frontend coverage classification and modal rendering (`frontend/src/utils/coverageSummary.js`, `frontend/src/components/CoverageModal.jsx`) so `Connect timeout on endpoint URL` and `Read timeout on endpoint URL` classify as `ENDPOINT_UNREACHABLE`, group under **Regional Connectivity Issues** (`Network / Timeout · Not an IAM Error`), and never display misleading `Required IAM action(s)` labels—including when importing existing `v1.1.3` reports that recorded static permission metadata.
- Preserved genuine IAM authorization (`AccessDenied`, `UnauthorizedOperation`, explicit deny, `AuthFailure`) and AWS API throttling (`ThrottlingException`, `RequestLimitExceeded`, `TooManyRequestsException`) classifications without changing IAM permissions (28 default + 6 optional S3), collectors, the 43 deterministic rules, or the `aws-clarity-report/v1` schema.
- *(Note: This release improves how AWS Clarity detects and reports endpoint timeouts; it does not alter underlying AWS regional network connectivity.)*

---

## [1.1.3] — 2026-12-14

### Scanner Regional Connectivity & Doctor Diagnostics
- Hardened dual-stack regional endpoint probing in `backend/lambda_handler.py` and `backend/local_engine.py`: interleaved IPv4/IPv6 candidate selection (up to 4 addresses), bounded single retry on transient TCP timeouts within a 4.0s per-probe budget (no retry on hard DNS/immediate socket errors), and multi-wave fair wait budgets capped by the overall scan deadline.
- Added a service-aware regional connectivity fallback when `ec2.<region>.amazonaws.com:443` fails: EC2, VPC, and EBS collectors are marked connectivity-failed (`required_permission: null`) while `lambda`, `rds`, `dynamodb`, `monitoring` (CloudWatch Alarms), `logs` (CloudWatch Log Groups), and `cloudtrail` endpoints are independently probed under bounded concurrency and timeouts so reachable services are still assessed without adding extra probes on the healthy fast path.
- Classified direct botocore/network endpoint connectivity failures with `required_permission: null` and explicit `(not a missing IAM permission)` messaging so network issues are never misattributed to missing IAM permissions.
- Clarified `aws-clarity doctor` scope output (`backend/aws_clarity_cli.py`) to distinguish single-region permission checks (plus global IAM) from full multi-region scans across all enabled regions, and updated `docs/TROUBLESHOOTING.md`.
- Added 13 controlled-mock regression tests in `backend/test_regional_coverage_diagnostics.py` covering dual-stack fallback, transient timeout recovery, multi-wave 32-region budgets, doctor scope messaging, and all service-aware partial/total regional failure scenarios.

### Coverage Reporting Accuracy & Onboarding v2 Redesign
- Updated dashboard coverage and checks modals (`frontend/src/utils/coverageSummary.js`, `frontend/src/utils/securityChecksCatalog.js`, `frontend/src/components/CoverageModal.jsx`, `frontend/src/components/ChecksCatalogModal.jsx`) to distinguish unverified checks caused by unreachable regions (`not fully verified — N region(s) unreachable`) from genuine security findings, group regional connectivity issues cleanly without `Required IAM action(s)`, and continue preserving `INCOMPLETE` status and withheld health scores whenever applicable checks are unverified.
- Integrated the approved **Onboarding v2** technical field-manual redesign (`frontend/src/pages/SetupScreen.jsx`, `frontend/src/styles/onboarding-v2.css`, `frontend/src/components/onboarding/`, and self-hosted OFL fonts `Newsreader`, `Instrument Sans`, and `IBM Plex Mono` with zero external requests): clearer local-first privacy explanation distinguishing AWS Clarity's website and project servers from the local scanner, static data-flow diagram, guided 3-step workflow (`Install → Connect → Scan & review`), visible 9-service default coverage disclosure (`28` default read-only IAM actions, optional S3 checks disabled by default), dedicated read-only IAM role guidance, and preserved `connect-src 'none'` CSP.
- Updated open public beta documentation (`docs/BETA_TESTER_GUIDE.md`, `docs/BETA_OPERATIONS_PLAN.md`, `docs/BETA_FEEDBACK.md`) without altering IAM permissions (28 default + 6 optional S3), AWS collector behavior, dashboard functionality, or the `aws-clarity-report/v1` report schema.

---

## [1.1.2] — 2026-12-07

### Authentication Hardening & Beta Readiness
- Tightened explicit `--external-id` validation across `backend/utils.py`, `backend/local_engine.py`, and `backend/aws_clarity_cli.py`: omitted `ExternalId` (`None`) preserves optional behavior without injecting a default, while explicitly supplied empty (`""`) or whitespace-only (`"   "`) values are rejected before any AWS API call instead of falling back to a legacy default `ExternalId`.
- Added strict error-redaction checks ensuring invalid `ExternalId` values are never echoed in CLI or exception messages, plus regression tests covering omitted, empty, whitespace-only, valid, invalid-character, missing-`--role-arn`, and missing-required-`ExternalId` trust scenarios (`backend/test_customer_onboarding_hardening.py`).
- Added controlled external beta documentation (`docs/BETA_TESTER_GUIDE.md`, `docs/BETA_FEEDBACK.md`) and GitHub Issue templates (`.github/ISSUE_TEMPLATE/bug_report.md`, `.github/ISSUE_TEMPLATE/feature_request.md`) with prominent privacy warnings against posting AWS credentials, account identifiers, or raw private scan reports.

---

## [1.1.1] — 2026-12-03

### Report Integrity, Coverage & Privacy
- Enforced strict `aws-clarity-report/v1` schema validation in the frontend importer, rejecting missing or unrecognized/future report schema versions while keeping `aws-clarity-report/v1` backwards-compatible.
- Fixed dashboard coverage summary calculation (`coverageSummary.js`) to validate against the canonical 10-service catalogue so incomplete or truncated service metadata is never displayed as complete.
- Masked IAM Access Key IDs (`AKIA************XXXX`) across collector output, findings, and JSON reports rather than storing full 20-character Access Key IDs, and clarified `Name`-tag collection disclosures in CLI confirmation and documentation.
- Enforced commercial AWS partition (`aws`) scope consistently across CLI validation, frontend validation, and the customer CloudFormation role template (`infra/aws-clarity-readonly-role.yaml`).

### Onboarding, CLI Diagnostics & Reliability
- Added AWS CLI v2 prerequisite checks, `venv`-first installation guidance (with `pipx` clearly optional), guided CloudFormation read-only role walkthroughs distinguishing STS assumed-role ARNs from IAM Role ARNs, and canonical CloudFront dashboard references (`https://dmydkbmdw1lzr.cloudfront.net`).
- Expanded `aws-clarity doctor` to probe all 34 allowlisted read-only actions (28 default + 6 optional S3) with distinct `PASSED`, `MISSING`, `UNAVAILABLE`, `NOT_TESTED`, and `SKIPPED_OPTIONAL` classifications so network/throttling errors are not misreported as missing IAM permissions.
- Added proxy-aware (`HTTPS_PROXY` / `NO_PROXY`) dual-stack IPv4/IPv6 endpoint probing with bounded DNS timeouts, transient retry handling for non-permission errors, and clearer MFA/SSO assume-role error guidance.

### Local File-Write Security & Release Packaging
- Hardened `_write_secure_json()`, `_write_secure_text()`, `cmd_scan --output`, and `cmd_policy --output` against leaf and parent-directory symlinks, Windows NTFS symlinks/junctions, non-regular files, and TOCTOU races using component-wise directory validation, `dir_fd` pinning with `O_DIRECTORY | O_NOFOLLOW` on Linux and macOS, CSPRNG `O_CREAT | O_EXCL` temp files, descriptor-based `os.fchmod(fd, 0o600)`, `fsync`, and atomic `os.replace`.
- Added top-level `aws-clarity --version` / `-V` CLI flags matching `aws-clarity version`.
- Suppressed macOS AppleDouble (`._*`) metadata files in standalone local release tarballs (`COPYFILE_DISABLE=1`) and marked legacy migration and `v1.1.0` pre-release preparation docs clearly as historical archives.

---

## [1.1.0] — 2026-11-26 (Published Tag `v1.1.0`)

### Versioning Rationale (`1.0.0` → `1.1.0`)
- Existing tag `v1.0.0` points to commit `5917933`, which predates the UI/rule updates on `main` (`64671bd`) and all Phase 1–4 security, correctness, browser, and supply-chain hardening work.
- **`1.1.0` (MINOR)** is recommended over `1.0.1` because this release introduces new user-facing CLI flags (`--allow-root`, `--yes`), interactive pre-scan confirmation, a client-layer API allowlist, a new CloudFormation read-only role template, new report fields (`impact`, `finding_counts`), and heuristic rule reclassifications—while keeping the `aws-clarity-report/v1` schema and core read-only CLI workflow backwards-compatible.
- **Automation note:** Non-interactive scripts invoking `aws-clarity scan` must now pass `--yes` (`-y`) to confirm the pre-scan identity and scope summary.

### Security (Phase 1)
- Added `docs/THREAT_MODEL.md` covering 13 unknown-environment threats with Enforced / Recommended / Residual Risk separation.
- Added default AWS account root refusal (`RootIdentityBlockedError`, exit code `2`) in both `doctor` and `scan`, with explicit `--allow-root` override.
- Added name-only admin heuristic warning (`WARNING (name heuristic only)`) making zero extra IAM calls.
- Added transparent pre-scan confirmation prompt (`[y/N]` default No; `--yes` for non-interactive shells) with masked Account IDs (`********9012`) and Caller ARNs.
- Added strict credential string redaction (`redact_credential_strings`) and explicit `ProfileNotFound` refusal (no silent credential fallback).
- Added authoritative client-layer AWS API operation allowlist (`backend/api_guard.py`) enforcing exact 28 default / 34 optional-S3 read-only operations via botocore `before-call` hooks and proxy interception, with isolated `sts:AssumeRole` only for `--role-arn`.
- Implemented field-level data minimization across all 15 collectors and post-evaluation pruning of raw IAM inline/trust policy documents.
- Added customer-deployable read-only IAM role CloudFormation template (`infra/aws-clarity-readonly-role.yaml`) with `TrustedPrincipalArn`, optional `ExternalId`, and `IncludeS3Checks`.
- Added visible read-only role callout (outside collapsed sections) and highlighted `--include-s3-checks` badge in onboarding Step 2.

### Scanner Correctness & Remediation Safety (Phase 2)
- Fixed Security Group checks (`SG-002`, `SG-003`, `SG-004`) to handle omitted TCP/UDP port ranges (`0–65535`), numeric protocols (`"6"`, `"17"`), and avoid false positives on UDP-only SSH/DB rules.
- Hardened IAM rules (`IAM-001`, `IAM-002`, `IAM-005`, `IAM-006`, `IAM-008`, `IAM-010`, `IAM-011`) for case-insensitive `iam:*` / service wildcards, `NotResource`, list-wrapped `Principal: {"AWS": ["*"]}`, multi-partition/STS account extraction, rejection of negated/`Null`/`*IfExists` condition bypasses, fail-closed `IAM-009` when policy inspection fails, and `CHECK_FAILED` on unparseable access key dates.
- Fixed `VPC-001` to mark `CHECK_FAILED` instead of false `HEALTHY` when EC2 or RDS discovery failed in that region.
- Fixed `_parse_datetime` crash on naive ISO timestamps and non-fractional timezone offsets.
- Scoped `CT-000` missing-trail advisory strictly to clean all-regions scans (preventing false alarms on single-region subsets) and accounted for critical advisories in health score calculation.
- Added consequences & dependencies (`impact`) guidance to all 43 rules and `CT-000`, rendered in `DetailDrawer` and `DashboardScreen`.
- Fixed `evaluateCheckStatus` so failed collectors with 0 resources or partial failures report `CHECK_FAILED` rather than `No resources in account` or `PASSED`.
- Documented heuristic rule reclassifications (`S3-004`, `EC2-001`, `DDB-002` → `INFO`; exact counts: `13 CRITICAL / 20 WARNING / 3 UNUSED / 7 INFO`).

### Browser & Report Security (Phase 3)
- Hardened `reportImporter.js` with separator/case-normalized credential key detection, secret/STS-token value blocking, strict `status`/`severity` validation, unassessed `HEALTHY`→`INCOMPLETE` normalization, resource deduplication, filename sanitization, and pre-read 25 MB size checks.
- Hardened `reportSanitizer.js` to redact all finding text, `impact`, `account_advisories`, assessment reasons, scanner status reasons, IAM access key IDs, AWS resource IDs, and IPv6 addresses, fixing ARN-before-account-ID redaction ordering.
- Hardened `neutralizeCsvCell()` against leading whitespace/newline formula prefixes across every CSV column.
- Hardened `scanComparison.js` with cross-account comparison refusal, `unverified` tracking for disappeared/incomplete/skipped-optional findings (never falsely marked resolved), region-aware fallback IDs, and score-delta withholding.
- Added explicit best-effort redaction disclaimer and private-only Full Export warnings in the Export Modal.
- Added reproducible local production-build headless Chrome verifier (`frontend/scripts/verify-phase3-browser.mjs`).

### Release Integrity, Supply-Chain & Hosting (Phase 4)
- Fixed `pyproject.toml` (`py-modules` now includes `api_guard`) and `scripts/build-release-artifacts.sh` (dynamic version from `pyproject.toml`, includes `backend/api_guard.py`, `LICENSE`, `CHANGELOG.md`).
- Hardened `.github/workflows/ci-release.yml` (branch trigger, tag-to-version check, installed-wheel flag verification, all Phase 1–3 frontend checks, and `actions/attest-build-provenance` build provenance attestations).
- Added `.github/workflows/publish-pypi.yml` for OIDC PyPI Trusted Publishing gated on published releases and manual `pypi` environment approval.
- Pinned GitHub Actions in `.github/workflows/pages.yml` to full commit SHAs and added Phase 1–3 checks to `pages.yml` and `deploy.yml`.
- Prepared HTTP security response headers (`aws_cloudfront_response_headers_policy`) in `infra/cloudfront.tf` (not yet applied to AWS).
- Added independent audit guide (`docs/AUDIT.md`) and refined cost/security disclosures (`docs/COST_TRANSPARENCY.md`, `SECURITY.md`).

### Usability, Onboarding & Accessibility (Phase 5)
- Added 5-second plain-English overview grid on the landing screen answering scope, privacy, local execution, AWS cost, and out-of-scope boundaries.
- Updated Step 1 onboarding with honest `v1.1.0` release-pending status (no silent fallback to pre-hardening `v1.0.0`, no invented release download URLs), local source install tabs (`pipx`, macOS/Linux venv, Windows PowerShell), and a visible **Verify Before Installing** section with macOS, Linux, and Windows PowerShell SHA-256 commands (explicitly noting checksums are not digital signatures).
- Expanded Step 2 pre-scan guidance (SSO, regions, collected vs. excluded data, `ReadOnly` role-name honesty) and Step 3 offline guarantee ("You can turn off your Wi-Fi before dropping your report file. It works the same.").
- Added an honest, balanced **Can I use AWS Clarity with a production AWS account?** FAQ.
- Added structured, non-sensitive CLI scan progress (`[1/5]`–`[5/5]` and per-service status markers), a detailed final scan summary (severity + category counts, coverage, failed regions, optional S3 status, configurable `AWS_CLARITY_DASHBOARD_URL`), and actionable What/Why/Next error messages.
- Improved dashboard state clarity (`CRITICAL`, `WARNING`, `UNUSED`, `INFO · Review Note`, `HEALTHY`, `INCOMPLETE`, `CHECK_FAILED`, `SKIPPED_OPTIONAL`, `No Resources`), added optional quick-wins disclosure, gated subtle verified-progress feedback strictly on complete verified Scan Diffs, and improved empty-account and zero-filter states.
- Added WCAG accessibility improvements: skip-to-main-content controls, `<main>`/`<header>`/`<footer>` landmarks, dynamic SPA `<title>`, high-contrast `:focus-visible` outlines, modal/drawer keyboard focus management (`useDialogFocus`), coarse-pointer 44px touch targets, `prefers-reduced-motion` opt-in, and verified zero horizontal overflow from 320px to 1440px.
- Expanded **Known Limitations** and troubleshooting documentation across `README.md` and `docs/`.

---

## [1.0.0] — 2026-11-22 (Published Tag `5917933`)

- Initial local-first, read-only `aws-clarity` Python CLI (`doctor`, `scan`, `policy`, `version`), 10 AWS services, 17 resource types, 43 deterministic rules + `CT-000` advisory, static React report viewer with production `<meta>` CSP `connect-src 'none'`, local Scan Diff, and full/sanitized JSON & CSV exports.
- Note: Published `v1.0.0` artifacts on GitHub Releases were built from commit `5917933` and do **not** include the post-tag UI/rule commits on `main` (`c248e94`, `0d943d8`, `64671bd`) or Phases 1–4 hardening.
