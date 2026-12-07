# AWS Clarity — Controlled External Beta Feedback & Evaluation Guide (`v1.1.2`)

Thank you for participating in the controlled external beta of **AWS Clarity `v1.1.2`** (target cohort: 5–8 AWS practitioners). Honest, critical technical feedback is the entire goal of this beta.

---

## Strict Privacy Rules for All Beta Feedback

Before sharing any feedback, logs, or screenshots, **remove all sensitive account data**:

- **DO NOT** share AWS access keys, secret access keys, session tokens, MFA codes, or `~/.aws/*` files.
- **DO NOT** share full 12-digit AWS account IDs (mask them as `********1234` or `123456789012`).
- **DO NOT** attach or paste raw private `aws-clarity-report.json` files.
- **DO** share sanitized reproduction steps, redacted terminal errors, masked ARNs, and cropped/redacted screenshots (or screenshots of the synthetic **Live Demo**).

---

## 1. Structured Practitioner Feedback Rubric

Please evaluate AWS Clarity across all 10 areas below. Short, direct answers (including what broke or felt confusing) are far more valuable than polite summaries.

### 1. Installation
- Could you download, verify (`SHA256SUMS.txt` / `gh attestation verify`), and install `v1.1.2` smoothly on your OS (`macOS` / `Linux` / `Windows`)?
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
- Did you test default (S3 skipped) only, or also optional `--include-s3-checks`?

### 5. Findings
- Were the reported findings (`CRITICAL`, `WARNING`, `UNUSED`, `INFO`) accurate and useful for your account?
- Did you encounter **any false positives, false negatives within the 43 supported rules, or misleading remediation guidance**? (Please flag any incorrect `CRITICAL` finding immediately as **P0/P1**.)

### 6. Coverage
- Could you clearly distinguish between:
  - **Assessed (`COMPLETE`)** services/resources,
  - **Unassessed / Failed (`INCOMPLETE`)** regions/services/checks,
  - **Optional Skipped (`SKIPPED_OPTIONAL`)** S3 checks, and
  - **Unsupported** AWS services outside the v1 10-service scope?
- If your scan was incomplete, was the withheld health score explanation clear?

### 7. Dashboard & Report Import
- Was importing `aws-clarity-report.json` into [https://dmydkbmdw1lzr.cloudfront.net](https://dmydkbmdw1lzr.cloudfront.net) straightforward?
- Were the Account Overview, `What to fix first`, Resource Inventory table, Detail Drawer, Coverage Modal, and Checks Catalog Modal easy to navigate?
- Did you also try the **Live Demo**? Was it unmistakably distinct from real account data?

### 8. Trust & Privacy
- Did you clearly understand what stays strictly local on your computer/browser and what is never transmitted?
- Did the read-only guarantees, optional S3 cost disclosures, and `connect-src 'none'` CSP give you sufficient confidence (or what felt missing)?

### 9. Usability
- What was confusing, unnecessary, broken, clipped/awkward on your screen size, or missing?
- What is the single highest-value friction point we should fix first?

### 10. Overall Assessment
- **Would you use AWS Clarity again** (or recommend it to a colleague for quick local AWS configuration visibility)? Why or why not?

---

## 2. Copy-Paste Feedback Submission Template

You can return this completed template directly to the maintainer or open a sanitized [GitHub Issue](https://github.com/DavidDanso/aws-clarity/issues/new?template=feature_request.md):

```markdown
## AWS Clarity v1.1.2 Beta Feedback (Sanitized)

**Environment (no secrets or full account IDs):**
- OS & shell: (e.g., macOS 15 zsh / Ubuntu 24.04 bash / Windows 11 PowerShell)
- Python version: (e.g., 3.12.x)
- Install method: (venv + v1.1.2 wheel / pipx + wheel / source)
- Auth method: (AWS SSO profile / IAM user profile / --role-arn / MFA profile / Demo only)
- Account type: (Sandbox / Non-prod / Prod / Demo only)
- Scope tested: (e.g., single region / all enabled regions / optional S3 checks yes/no)
- Browser & viewport: (e.g., Chrome desktop / Firefox / Safari / mobile)

**Status by Area (`Passed` / `Failed` / `Not attempted` / `Not applicable`):**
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

## 3. Beta Success Criteria & Cohort Tracking Rubric

The initial controlled beta cohort (5–8 AWS practitioners) is evaluated against these minimum quantitative and safety thresholds before deciding whether to expand beta access or proceed toward a wider public launch.

**Status legend (every metric and tester result must be classified explicitly):**
- **`Not attempted`** — No cohort data collected yet or tester did not run this step.
- **`Not applicable`** — Step did not apply to the tester's test path (e.g., demo-only reviewer).
- **`Failed`** — Step failed or fell below threshold.
- **`Passed`** — Verified evidence met or exceeded the target threshold.

| Metric | Target | Current Cohort Status | Notes / Evidence |
| --- | --- | --- | --- |
| Installation success | `≥80%` | `Not attempted` | Measured across testers attempting `v1.1.2` CLI install |
| Successful scan | `≥80%` | `Not attempted` | Measured across testers running `aws-clarity scan` against a commercial AWS account |
| Report import | `100%` | `Not attempted` | Measured across all generated valid reports imported into `dmydkbmdw1lzr.cloudfront.net` |
| Read-only / privacy understanding | `100%` | `Not attempted` | Confirmed via Rubric §8 (local-only CLI + browser memory + zero credential upload) |
| Coverage understanding | `≥90%` | `Not attempted` | Confirmed via Rubric §6 (assessed vs. incomplete vs. skipped vs. unsupported) |
| Finding interpretation | `≥90%` | `Not attempted` | Confirmed via Rubric §5 (severity, evidence, and manual remediation clarity) |
| Credential or report leakage | `0` | `Not attempted` | Any leak is an automatic **P0** beta halt |
| Unexpected infrastructure mutations | `0` | `Not attempted` | Any unexpected AWS write/mutation is an automatic **P0** beta halt |
| Critical incorrect findings | `0` | `Not attempted` | Any materially false `CRITICAL` finding requires root-cause remediation before expansion |

*(No tester results are recorded yet; this tracker will be updated strictly from real verified cohort responses.)*

---

## 4. Issue Reporting & Severity Triage Process

| Channel | When to Use |
| --- | --- |
| **[GitHub Bug Report](https://github.com/DavidDanso/aws-clarity/issues/new?template=bug_report.md)** | Functional bugs, CLI errors, false positives, dashboard or coverage issues (sanitized only). |
| **[GitHub Feature Request](https://github.com/DavidDanso/aws-clarity/issues/new?template=feature_request.md)** | Usability improvements, missing rules/services, documentation gaps. |
| **[GitHub Security Advisory (Private)](https://github.com/DavidDanso/aws-clarity/security/advisories/new)** | Any suspected security, privacy, credential handling, or CSP issue. **Do not post security bugs publicly.** |

### Severity Classification
- **P0 — Critical:** Security, privacy, credential/report leakage, unexpected AWS write, or fundamental product-guarantee failure. *(Action: pause beta invitations immediately and remediate via reviewed PR + verified release/deploy.)*
- **P1 — High:** Core onboarding, installation, authentication, scanning, or report import broken for a supported platform or workflow. *(Action: fix before expanding beta cohort.)*
- **P2 — Medium:** Significant usability, diagnostic clarity, or presentation issue with a workaround. *(Action: prioritize for next beta patch.)*
- **P3 — Low:** Cosmetic polish or minor enhancement. *(Action: backlog for post-beta polish.)*
