# AWS Clarity — Open Public Beta Feedback & Evaluation Guide (`v1.1.7`)

Thank you for trying **AWS Clarity `v1.1.7`** during our **open, self-selected public beta**. Participation and feedback are completely voluntary—and honest, critical feedback is welcome even if you only explored the Live Demo or ran into a blocker during installation, authentication, or scanning.

- **Open Beta Tester Guide:** [docs/BETA_TESTER_GUIDE.md](./BETA_TESTER_GUIDE.md)
- **Open Beta Operations Plan:** [docs/BETA_OPERATIONS_PLAN.md](./BETA_OPERATIONS_PLAN.md)
- **Exact Read-Only IAM Permissions:** [docs/IAM_PERMISSIONS.md](./IAM_PERMISSIONS.md)
- **Customer Read-Only Role Template (CloudFormation):** [infra/aws-clarity-readonly-role.yaml](../infra/aws-clarity-readonly-role.yaml)

> **Account Choice, Scope & Operational Safety Reminder:**
> - **Account choice:** You may test any **commercial AWS account (`arn:aws:...`)** you own or are explicitly authorized to assess (personal, development, staging, startup, production, or authorized company accounts). A sandbox account is recommended for first-time users, but is **not mandatory**.
> - **Scope & permissions:** AWS Clarity supports **10 AWS services overall**—**9 default service groups** assessed by default (**29 default read-only IAM actions**, with billable optional S3 checks disabled; see [docs/COST_TRANSPARENCY.md](./COST_TRANSPARENCY.md) for AWS API pricing details and the CloudWatch Always-Free pool footnote) plus **S3 as the optional tenth service** (**6 optional S3 metadata actions**, disabled by default; **35 total IAM actions** when explicitly enabled with `--include-s3-checks`; **no S3 object-content access**).
> - **Read-only ≠ zero operational risk:** Real AWS API calls can still encounter **throttling or service-side limits**. Coverage depends on granted permissions, supported services, account configuration, and selected regions; incomplete coverage is disclosed honestly (`INCOMPLETE`, health score withheld). AWS Clarity is **not** an exhaustive audit, penetration test, or compliance certification.
> - **Local-first & zero telemetry:** The CLI runs locally, the static website parses imported JSON strictly in browser memory (`CSP connect-src 'none'`), and there are no report uploads or telemetry.

---

## Strict Privacy Rules for All Beta Feedback

Before sharing any feedback, logs, or screenshots, **remove all sensitive account data**:

- **DO NOT** share AWS access keys, secret access keys, session tokens, MFA codes, or `~/.aws/*` files.
- **DO NOT** share full 12-digit AWS account IDs (mask them as `********1234` or `123456789012`).
- **DO NOT** attach or paste raw private `aws-clarity-report.json` files.
- **DO NOT** include unnecessary complete ARNs or private infrastructure configurations.
- **DO** share sanitized reproduction steps, redacted terminal errors, masked ARNs, and cropped/redacted screenshots (or screenshots of the synthetic **Live Demo**).

---

## 1. Structured Practitioner Feedback Rubric

Please evaluate AWS Clarity across all 10 areas below. Short, direct answers (including what broke or felt confusing) are far more valuable than polite summaries.

### 1. Installation
- Could you download, verify (`SHA256SUMS.txt` / `gh attestation verify`), and install `v1.1.7` smoothly on your OS (`macOS` / `Linux` / `Windows`)?
- Which method did you use (`venv` + wheel, `pipx` + wheel, or source checkout)? Did any step fail or feel unnecessarily complex?

### 2. Authentication
- Were the AWS CLI profile, IAM Identity Center (AWS SSO), and customer read-only IAM role (`infra/aws-clarity-readonly-role.yaml` / `--role-arn` / `--external-id` / MFA `~/.aws/config`) instructions clear and accurate?
- Did anything cause confusion around `TrustedPrincipalArn`, SSO assumed-role ARNs, or root-account restrictions?

### 3. `doctor` Diagnostics
- Did `aws-clarity doctor` clearly explain your active identity, commercial partition check, enabled regions, and any permission or connectivity problems?
- Were any diagnostic messages misleading, noisy, or missing actionable next steps?

### 4. Scanning
- Did `aws-clarity scan` discover the expected resources across your targeted region(s)?
- Was the pre-scan confirmation prompt clear and appropriately detailed?
- Did you hit any timeouts, unexpected errors, or confusing progress output?
- Did you test default scanning (9 default service groups, 29 default read-only actions, S3 skipped as `SKIPPED_OPTIONAL`) only, or also explicitly enable optional S3 metadata checks (`--include-s3-checks`, 6 additional S3 actions / 35 total)?

### 5. Findings
- Were the reported findings (`CRITICAL`, `WARNING`, `UNUSED`, `INFO`) accurate and useful for your account?
- Did you encounter **any false positives, false negatives within the 43 supported rules, or misleading remediation guidance**? (Please flag any incorrect `CRITICAL` finding immediately as **P0/P1**.)

### 6. Coverage
- Could you clearly distinguish between:
  - **Assessed (`COMPLETE`)** services/resources,
  - **Unassessed / Failed (`INCOMPLETE`)** regions/services/checks,
  - **Optional Skipped (`SKIPPED_OPTIONAL`)** S3 checks, and
  - **Unsupported** AWS services outside the 10 supported v1 services (9 default service groups plus optional S3)?
- If your scan was incomplete, was the withheld health score explanation clear?

### 7. Dashboard & Report Import
- Was importing `aws-clarity-report.json` into [https://dmydkbmdw1lzr.cloudfront.net](https://dmydkbmdw1lzr.cloudfront.net) straightforward?
- Were the Account Overview, `What to fix first`, Resource Inventory table, Detail Drawer, Coverage Modal, and Checks Catalog Modal easy to navigate?
- Did you also try the **Live Demo**? Was it unmistakably distinct from real account data?

### 8. Trust & Privacy
- Did you clearly understand what stays strictly local on your computer/browser and what is never transmitted?
- Did the read-only permission model (29 default read-only actions across 9 default service groups + 6 optional S3 metadata actions disabled by default = 35 total when enabled, zero S3 object-content access), optional S3 cost disclosures, operational-risk disclosures (throttling / coverage limits), and `connect-src 'none'` CSP give you sufficient confidence (or what felt missing)?

### 9. Usability
- What was confusing, unnecessary, broken, clipped/awkward on your screen size, or missing?
- What is the single highest-value friction point we should fix first?

### 10. Overall Assessment
- **Would you use AWS Clarity again** (or recommend it to a colleague for quick local AWS configuration visibility)? Why or why not?

---

## 2. Copy-Paste Feedback Submission Template

You can return this completed template directly to the maintainer or open a sanitized [GitHub Issue](https://github.com/DavidDanso/aws-clarity/issues/new?template=feature_request.md):

```markdown
## AWS Clarity v1.1.7 Beta Feedback (Sanitized)

**Environment (no secrets or full account IDs):**
- OS & shell: (e.g., macOS 15 zsh / Ubuntu 24.04 bash / Windows 11 PowerShell)
- Python version: (e.g., 3.12.x)
- Install method: (venv + v1.1.7 wheel / pipx + wheel / source)
- Auth method: (AWS SSO profile / IAM user profile / --role-arn / MFA profile / Demo only)
- Account type: (Personal / Sandbox / Dev / Staging / Startup / Production / Authorized company account / Demo only)
- Scope tested: (e.g., single region / all enabled regions / optional S3 checks yes/no)
- Browser & viewport: (e.g., Chrome desktop / Firefox / Safari / mobile)

**Status by Area (`Completed` / `Attempted` / `Blocked` / `Not attempted` / `Not applicable`):**
1. Installation:
2. Authentication:
3. `doctor` diagnostics:
4. Scanning:
5. Findings accuracy:
6. Coverage clarity:
7. Dashboard & report import:
8. Trust & privacy understanding:
9. Usability / layout:
10. Would you use AWS Clarity again? (Yes / Maybe / No — why):

**Top 1–3 issues, false positives, or confusing moments (sanitized):**
- ...

**Sanitized reproduction steps / redacted screenshots (if applicable):**
- ...
```

---

## 3. Open-Beta Funnel & Success Measurement (Zero Telemetry)

Because AWS Clarity enforces zero telemetry and zero analytics, open-beta progress is tracked strictly from **voluntary participant feedback and non-sensitive GitHub issue/advisory records**—never by adding tracking or assuming that a website visitor completed a scan.

**Status legend (every metric and participant step is classified explicitly):**
- **`Not attempted`** — Step has not been attempted or no voluntary data exists yet.
- **`Attempted`** — Step was started by one or more participants (outcome may be partial or in progress).
- **`Completed`** — Step succeeded with verified voluntary evidence.
- **`Blocked`** — Step failed or encountered a blocker.
- **`Unknown`** — Funnel step was not reported (never counted as success).

| # | Metric | Current Status | Observed Count | Source (Zero Telemetry) |
| --- | --- | --- | --- | --- |
| 1 | LinkedIn post published | `Not attempted` | `0` | Maintainer publication record |
| 2 | Interested participants | `Not attempted` | `0` | Voluntary LinkedIn responses / GitHub inquiries |
| 3 | Production website visits | `Unknown` | `0` | Voluntary reports only (no website analytics added) |
| 4 | Live Demo usage | `Not attempted` | `0` | Voluntary feedback only |
| 5 | CLI installation attempts | `Not attempted` | `0` | Voluntary feedback / GitHub issues |
| 6 | Successful installations (`v1.1.7`) | `Not attempted` | `0` | Voluntary feedback confirming `v1.1.7` install |
| 7 | Authentication attempts & outcomes | `Not attempted` | `0` | Voluntary feedback / issues (profile/SSO vs. `--role-arn` vs. MFA) |
| 8 | Completed assessments | `Not attempted` | `0` | Voluntary feedback confirming completed local scan |
| 9 | Successful report imports | `Not attempted` | `0` | Voluntary feedback confirming browser import |
| 10 | Feedback submissions | `Not attempted` | `0` | Sanitized feedback replies & GitHub issues |
| 11 | Product defects discovered | `Not attempted` | `0` | Triaged GitHub issues (`P1`–`P3`) |
| 12 | Security or privacy concerns discovered | `Not attempted` | `0` | Private GitHub Security Advisories (`P0`) |

*(No participant results are recorded yet; metrics are updated strictly from real voluntary feedback and non-sensitive GitHub issue records.)*

---

## 4. Issue Reporting & Severity Triage Process

| Channel | When to Use |
| --- | --- |
| **[GitHub Bug Report](https://github.com/DavidDanso/aws-clarity/issues/new?template=bug_report.md)** | Functional bugs, CLI install/auth/scan errors, false positives, dashboard or coverage issues (sanitized only). |
| **[GitHub Feature Request](https://github.com/DavidDanso/aws-clarity/issues/new?template=feature_request.md)** | Usability improvements, missing rules/services, documentation gaps, or general beta feedback. |
| **[GitHub Security Advisory (Private)](https://github.com/DavidDanso/aws-clarity/security/advisories/new)** | Any suspected security, privacy, credential handling, or CSP issue. **Do not post security bugs publicly.** |

### Severity Classification
- **P0 — Critical:** Security, privacy, credential/report leakage, unexpected AWS write, or fundamental product-guarantee failure. *(Action: pause beta promotion immediately, post notice if needed, and remediate via reviewed PR + verified release/deploy.)*
- **P1 — High:** Core onboarding, installation, authentication, scanning, or report import broken for a supported platform or workflow. *(Action: investigate and remediate promptly via focused PR and verified release if confirmed.)*
- **P2 — Medium:** Significant usability, diagnostic clarity, or presentation issue with a workaround. *(Action: prioritize for next beta maintenance patch.)*
- **P3 — Low:** Cosmetic polish or minor enhancement. *(Action: backlog for post-beta polish.)*
