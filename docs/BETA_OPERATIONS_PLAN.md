# AWS Clarity — Stage 5 Controlled External Beta Operations Plan (`v1.1.2`)

**Production Website:** [https://dmydkbmdw1lzr.cloudfront.net](https://dmydkbmdw1lzr.cloudfront.net)  
**Published Scanner Release:** [`v1.1.2`](https://github.com/DavidDanso/aws-clarity/releases/tag/v1.1.2)  
**Beta Tester Guide:** [docs/BETA_TESTER_GUIDE.md](./BETA_TESTER_GUIDE.md)  
**Beta Feedback Rubric:** [docs/BETA_FEEDBACK.md](./BETA_FEEDBACK.md)

---

## 1. Objective & Cohort Design

This plan governs AWS Clarity's initial **controlled external beta** with **5–8 independent AWS practitioners**. The goal is not publicity or positive reviews—the goal is to test whether experienced practitioners can independently understand, install, authenticate, run, and interpret AWS Clarity `v1.1.2` without hand-holding, and to surface genuine usability, onboarding, accuracy, or trust gaps before considering a wider public launch.

### Target Cohort Composition (5–8 Practitioners)
Aim for a practical cross-section of AWS operators who can evaluate the tool independently:
- **AWS Cloud Engineers**
- **Cloud Security Practitioners**
- **DevOps Engineers**
- **AWS Consultants or Platform Engineers**
- **Startup or Small-Team AWS Operators**

*(Cohort roster is maintained privately by the maintainer using anonymous IDs `T-01` through `T-08`; no real names, emails, or affiliations are committed to this repository.)*

### Participation Requirements
Every participating tester must:
1. Own—or hold explicit authorization to assess—a **commercial AWS account (`arn:aws:...`)**.
2. Understand that AWS Clarity is in an **early controlled beta** and that honest criticism is welcome.
3. Follow the published installation and authentication instructions using the published **`v1.1.2`** GitHub Release (with SHA-256 checksum / optional SLSA provenance verification).
4. Understand that while the scanner is strictly **read-only**, it still executes **real AWS API calls** against their account.
5. Understand that the assessment is **not exhaustive** (10 v1 services, 17 resource types, 43 rules + `CT-000`).
6. Be willing to report friction, bugs, false positives, or unclear documentation using sanitized details only.

**Account-scope guidance:** A **sandbox or non-production commercial AWS account** is the recommended starting point for initial beta runs. Production accounts are within AWS Clarity's intended product scope, but should only be assessed when the account owner explicitly authorizes it and understands the documented read-only scope and limitations.

---

## 2. Mandatory Product Disclosures

All beta communications and support interactions must preserve AWS Clarity's verified behavior without overstating guarantees:

- **Local-first architecture:** The CLI scanner runs locally on the tester's workstation; the static website parses imported JSON strictly in browser memory (`Content-Security-Policy: ... connect-src 'none'`).
- **Zero backend uploads, telemetry, or database:** No scan reports, credentials, or analytics are transmitted to any AWS Clarity server.
- **Strict read-only permission model:** **28 default zero-request-charge read-only actions** across 9 services; **6 optional S3 metadata actions** disabled by default (`SKIPPED_OPTIONAL`) and requiring explicit opt-in and cost confirmation.
- **Zero write, remediation, or resource modification operations:** All remediation guidance is manual and must be reviewed against the tester's architecture before acting.
- **Commercial AWS partition only (`arn:aws:...`):** GovCloud (`aws-us-gov`), China (`aws-cn`), and isolated partitions are unsupported and rejected before scanning.
- **Coverage & assurance limitations:** AWS Clarity does **not** inspect services outside the 10 supported v1 services, customer-managed IAM policy documents (`iam:GetPolicyVersion`), IAM group inheritance, SCPs/permission boundaries, account-level S3 Public Access Block, CloudWatch composite/log alarms, or Organization trails / CloudTrail Lake. It is **never** a penetration test, compliance certification, or exhaustive AWS security audit.

---

## 3. Feedback Collection & Anonymous Beta Tracker

Feedback is collected solely through existing low-friction channels—[docs/BETA_FEEDBACK.md](./BETA_FEEDBACK.md), [GitHub Bug Reports](https://github.com/DavidDanso/aws-clarity/issues/new?template=bug_report.md), [GitHub Feature Requests](https://github.com/DavidDanso/aws-clarity/issues/new?template=feature_request.md), and private [GitHub Security Advisories](https://github.com/DavidDanso/aws-clarity/security/advisories/new). No external survey platform, telemetry, or feedback database is introduced.

### Strict Tracker Privacy Rules
- Identify testers **only** by anonymous ID (`T-01` .. `T-08`).
- **NEVER** record AWS account IDs, access keys, secret keys, session tokens, complete ARNs, raw private scan reports, or private infrastructure details in the tracker or public issues.
- Testers must always be able to submit complete feedback without sharing raw AWS assessment reports.

### Beta Cohort Tracker Template

| Tester ID | Invitation Status | AWS Experience | Installation | Authentication | Assessment | Dashboard Review | Feedback Received | Issues Discovered | Overall Outcome |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `T-01` | `Not contacted` | — | `Not started` | `Not started` | `Not started` | `Not started` | `No` | — | — |
| `T-02` | `Not contacted` | — | `Not started` | `Not started` | `Not started` | `Not started` | `No` | — | — |
| `T-03` | `Not contacted` | — | `Not started` | `Not started` | `Not started` | `Not started` | `No` | — | — |
| `T-04` | `Not contacted` | — | `Not started` | `Not started` | `Not started` | `Not started` | `No` | — | — |
| `T-05` | `Not contacted` | — | `Not started` | `Not started` | `Not started` | `Not started` | `No` | — | — |
| `T-06` | `Not contacted` | — | `Not started` | `Not started` | `Not started` | `Not started` | `No` | — | — |
| `T-07` | `Not contacted` | — | `Not started` | `Not started` | `Not started` | `Not started` | `No` | — | — |
| `T-08` | `Not contacted` | — | `Not started` | `Not started` | `Not started` | `Not started` | `No` | — | — |

**Allowed field values:**
- **Invitation Status:** `Not contacted` / `Invited` / `Accepted`
- **AWS Experience:** Broad category only (e.g., `Cloud Engineer`, `Cloud Security`, `DevOps`, `Consultant / Platform`, `Startup Operator`)
- **Installation / Authentication / Assessment:** `Not started` / `Completed` / `Blocked`
- **Dashboard Review:** `Not started` / `Completed`
- **Feedback Received:** `Yes` / `No`
- **Issues Discovered:** Sanitized GitHub issue/advisory IDs (e.g., `#15`)
- **Overall Outcome:** `Completed` / `Partial` / `Abandoned`

---

## 4. Measurable Beta Success Criteria

Every funnel and quality metric below must explicitly classify status as **`Not attempted`**, **`Attempted`**, **`Completed`**, **`Blocked`**, or **`Unknown`**. Missing or unreported information is recorded as **`Unknown`** or **`Not attempted`**—never counted as success.

| # | Metric | Current Status | Count / Rate | Notes |
| --- | --- | --- | --- | --- |
| 1 | Practitioners invited | `Not attempted` | `0` | Target initial cohort: `5–8` |
| 2 | Practitioners who accept | `Not attempted` | `0` | — |
| 3 | Practitioners who visit onboarding | `Not attempted` | `0` | — |
| 4 | Practitioners who successfully install `v1.1.2` CLI | `Not attempted` | `0` | Target `≥80%` of installers (per [BETA_FEEDBACK.md](./BETA_FEEDBACK.md)) |
| 5 | Practitioners who successfully authenticate | `Not attempted` | `0` | Track profile/SSO vs. `--role-arn` vs. MFA |
| 6 | Practitioners who complete an assessment | `Not attempted` | `0` | Target `≥80%` of scan attempts |
| 7 | Practitioners who import & understand report | `Not attempted` | `0` | Target `100%` import, `≥90%` coverage & finding comprehension, `100%` read-only/privacy understanding |
| 8 | Practitioners who provide structured feedback | `Not attempted` | `0` | — |
| 9 | Usability blockers discovered (`P1`/`P2`) | `Not attempted` | `0` | Any `P1` resolved before expanding cohort |
| 10 | Security or correctness defects discovered (`P0`/`P1`) | `Not attempted` | `0` | Target `0` leaks, `0` unexpected mutations, `0` critical incorrect findings |

---

## 5. Issue Triage, Classification & Escalation Procedures

### Severity Model & Response Targets
- **P0 — Critical:** Credential or report exposure, unexpected AWS mutation, bypass of the read-only API guard, or fundamental privacy/CSP failure.
  - *Action:* **Immediately suspend further beta invitations**, handle privately via [GitHub Security Advisories](https://github.com/DavidDanso/aws-clarity/security/advisories/new) if security/privacy-related, root-cause and remediate via reviewed PR + verified release/deploy before resuming.
- **P1 — High:** Core workflow broken (installation, authentication, `doctor`, `scan`, report import, or materially false `CRITICAL` finding) for a supported platform or configuration.
  - *Action:* Investigate and resolve before expanding the beta cohort.
- **P2 — Medium:** Significant usability, diagnostic clarity, or presentation defect with a documented workaround.
  - *Action:* Prioritize for the next beta patch based on cohort frequency.
- **P3 — Low:** Cosmetic polish or minor enhancement.
  - *Action:* Backlog for post-beta polish (do not destabilize active beta builds).

### Root-Cause Classification (Separate Product Defects from Environment Factors)
Before opening a code change, classify every incoming report into one of these categories:
1. **Product Defect:** Bug in CLI, allowlist, rule logic, coverage calculation, or browser dashboard.
2. **Unsupported AWS Configuration:** Non-commercial partition, out-of-scope AWS service, or unsupported IAM/CloudTrail feature (verify it is clearly disclosed).
3. **Permission Limitation:** Missing IAM action, SCP denial, or permissions boundary in the tester's account (verify `doctor` / Coverage Modal reported it honestly).
4. **Network Connectivity Problem:** Corporate proxy, firewall, DNS, or unreachable opt-in region endpoint (verify diagnostics were clear).
5. **Incomplete Scanner Coverage:** Timeout or partial collection (verify health score was withheld and gaps surfaced honestly).
6. **Documentation Problem:** Unclear, missing, or ambiguous setup/auth/troubleshooting instructions.
7. **User Misunderstanding:** Expected behavior misunderstood by tester (evaluate whether UI/docs phrasing should be clarified).

### Permission & Scope Governance Rule
- **Never** add new scanner rules, AWS API calls, or IAM permissions automatically based on a single tester request.
- Every proposed scanner or permission change must first be reviewed against AWS Clarity's strict **read-only**, **least-privilege (28 default + 6 optional S3)**, **zero-cost-default**, and **local-first** invariants.

---

## 6. Wider Public Launch Exit Criteria (Stage 6 Go/No-Go)

Transitioning from controlled external beta (5–8 practitioners) to a wider public launch requires producing a **Stage 5 Beta Exit Report** grounded in real cohort evidence (never fabricated or premature):

| Exit Dimension | Required Evidence for Stage 6 Go Decision |
| --- | --- |
| **Core Workflow Completion** | Independent practitioners consistently complete install (`≥80%`), scan (`≥80%`), and browser import (`100%`) without extensive direct hand-holding. |
| **Installation & Auth Friction** | No unresolved `P1` blockers across macOS, Linux, or Windows `venv`/wheel installs, AWS SSO/CLI profiles, or customer read-only IAM role workflows. |
| **Finding Accuracy** | `0` unresolved materially incorrect `CRITICAL` findings; reported false positives/false negatives triaged and documented or fixed. |
| **Remediation & Coverage Clarity** | `≥90%` of responding testers clearly distinguish assessed (`COMPLETE`), incomplete (`INCOMPLETE` with withheld score), skipped (`SKIPPED_OPTIONAL`), and unsupported services, and understand that remediation is manual. |
| **Trust & Privacy Confidence** | `100%` of responding testers understand what stays local vs. what is never transmitted; `0` credential/report leaks and `0` unexpected AWS mutations. |
| **Compatibility & Documentation** | Observed cross-OS / cross-account edge cases and doc friction points resolved or transparently documented. |
| **Open Defect Bar** | `0` open `P0` defects and `0` open `P1` defects. |

If cohort evidence reveals a `P0`/`P1` defect or systemic onboarding friction, remain in controlled beta, remediate via focused PRs + verified release, and re-verify before widening availability.
