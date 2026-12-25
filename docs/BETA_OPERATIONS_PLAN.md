# AWS Clarity — Stage 5.1 Open Public Beta Operations Plan (`v1.1.7`)

**Production Website & Live Demo:** [https://dmydkbmdw1lzr.cloudfront.net](https://dmydkbmdw1lzr.cloudfront.net)  
**Published Scanner Release (`v1.1.7`):** [https://github.com/DavidDanso/aws-clarity/releases/tag/v1.1.7](https://github.com/DavidDanso/aws-clarity/releases/tag/v1.1.7)  
**Open Beta Tester Guide:** [docs/BETA_TESTER_GUIDE.md](./BETA_TESTER_GUIDE.md)  
**Open Beta Feedback Guide:** [docs/BETA_FEEDBACK.md](./BETA_FEEDBACK.md)  
**Exact Read-Only IAM Policy:** [docs/IAM_PERMISSIONS.md](./IAM_PERMISSIONS.md)  
**Customer Read-Only Role Template (CloudFormation):** [infra/aws-clarity-readonly-role.yaml](../infra/aws-clarity-readonly-role.yaml)

---

## 1. Open, Self-Selected Beta Model

AWS Clarity's beta is an **open, self-selected public beta** recruited through LinkedIn and public repository documentation—not a closed or fixed-size cohort.

- **No preselected tester group or fixed participant cap:** Any AWS practitioner who discovers AWS Clarity may voluntarily inspect the project and decide whether to test it.
- **Inspect first, connect only if comfortable:** Practitioners can explore the static website, run the synthetic **Live Demo** (`000000000000`) without connecting AWS, inspect the exact IAM actions and open-source code, and decide independently whether to run the local CLI.
- **Voluntary participation and feedback:** Participation is self-directed and feedback is optional. Participants can submit feedback at any point—including demo-only impressions or reports where installation, authentication, or scanning failed.
- **Evidence over assumptions:** Track actual voluntary participation and non-sensitive GitHub issue activity without imposing an artificial tester quota and without inventing participants or feedback.

### Independent Practitioner Journey
1. Discover AWS Clarity through LinkedIn or GitHub.
2. Visit the production website ([https://dmydkbmdw1lzr.cloudfront.net](https://dmydkbmdw1lzr.cloudfront.net)).
3. Explore the **Live Demo** without AWS authentication.
4. Review the security, privacy, permission, and limitation disclosures.
5. Decide independently whether to test the scanner.
6. Select a commercial AWS account they own or are explicitly authorized to assess.
7. Download, verify (`SHA256SUMS.txt` / optional `gh attestation verify`), and run the published `v1.1.7` CLI locally.
8. Import the local `aws-clarity-report.json` file into the browser dashboard.
9. Optionally submit sanitized feedback or bug reports without sharing raw reports.

---

## 2. Account Choice, Authorization & Operational Safety Disclosures

### Account Eligibility & User Choice
Participants may test AWS Clarity against **any standard commercial AWS account (`arn:aws:...`) that they own or are explicitly authorized to assess**, including:
- Personal AWS accounts
- Development or sandbox accounts
- Staging or pre-production accounts
- Startup accounts
- Production accounts
- Company or client accounts, **provided the participant holds explicit authorization from the account owner or appropriate administrator**

**Recommended starting point (not mandatory):** A sandbox or non-production account is a sensible first test for practitioners unfamiliar with AWS Clarity, but sandbox accounts are **not** mandatory and production accounts are **not** unsupported.

**Supported AWS partition:** Standard **commercial AWS (`aws`, `arn:aws:...`) only**. AWS GovCloud (`aws-us-gov`), AWS China (`aws-cn`), and isolated partitions (`aws-iso`, `aws-eusc`) are unsupported in `v1.1.7` and are rejected before scanning.

### Transparent Operational & Assurance Limitations
Read-only design reduces risk, but **read-only does not mean zero operational risk**:
- AWS Clarity executes **real read-only AWS API calls** against the selected account and regions, which can encounter **AWS API throttling or service-side rate limits**.
- Assessment coverage depends on **granted IAM permissions, supported v1 services, account configuration, and selected regions**.
- **Unsupported AWS configurations** (services outside the 10 supported v1 services—9 default service groups plus S3 as the optional tenth service—customer-managed IAM policy document bodies, IAM group inheritance, SCPs, permission boundaries, account-level S3 Public Access Block, CloudWatch composite/log alarms, Organization trails, CloudTrail Lake) and **inaccessible or timed-out regions** can result in `INCOMPLETE` coverage (with the numeric health score withheld).
- AWS Clarity **does not guarantee** that every security issue or misconfiguration in an AWS account will be detected.
- An AWS Clarity assessment is **not** a penetration test, compliance certification, or substitute for an organization's formal security review. All remediation guidance is manual and must be reviewed against the account's architecture before making changes.

---

## 3. Verifiable Trust Model & User Control

Every beta communication and onboarding page must accurately reflect the verified `v1.1.7` implementation without making stronger claims than the code proves.

### Execution & Data Privacy
- **Local CLI execution:** The Python CLI (`aws-clarity` `v1.1.7`) runs directly on the participant's machine and connects only to official AWS service endpoints.
- **Local JSON report:** Writes `aws-clarity-report.json` locally (`0600` permissions on POSIX systems, symlink-safe atomic writes).
- **In-memory browser dashboard:** The static website parses imported JSON strictly in browser memory with `Content-Security-Policy: ... connect-src 'none'`.
- **Zero backend, uploads, or telemetry:** There is no backend report-processing service, no report upload, no central database, and no analytics or telemetry.
- **Credential boundary:** AWS Clarity never asks users to share AWS credentials with the maintainer, and users must never send raw reports or credentials when submitting feedback.

### Exact Read-Only Permission Model (Verified Against `backend/api_guard.py` & `infra/aws-clarity-readonly-role.yaml`)
- **29 default read-only IAM actions** across **9 default service groups** (`EC2`, `VPC`, `EBS`, `IAM`, `Lambda`, `RDS`, `DynamoDB`, `CloudWatch`, `CloudTrail`, plus `sts:GetCallerIdentity` and `ec2:DescribeRegions` identity/region discovery)—control-plane read APIs with optional billable S3 checks disabled by default (see [docs/COST_TRANSPARENCY.md](./COST_TRANSPARENCY.md) for AWS API pricing details and the CloudWatch Always-Free pool footnote).
- **6 optional S3 metadata actions** (`s3:ListAllMyBuckets`, `s3:GetBucketLocation`, `s3:GetBucketPolicyStatus`, `s3:GetBucketAcl`, `s3:GetEncryptionConfiguration`, `s3:GetBucketPublicAccessBlock`) for **S3 as the optional tenth supported service**, **disabled by default (`SKIPPED_OPTIONAL`)** and requiring explicit `--include-s3-checks` opt-in and cost confirmation.
- **35 total IAM actions** when optional S3 checks are explicitly enabled (**10 supported services overall**: 9 default service groups plus optional S3).
- **No S3 object-content access:** Never requests `s3:ListBucket` or `s3:GetObject`.
- **Zero write, delete, remediation, or infrastructure modification actions.**
- **Inspect before granting access:** Review [docs/IAM_PERMISSIONS.md](./IAM_PERMISSIONS.md), inspect [infra/aws-clarity-readonly-role.yaml](../infra/aws-clarity-readonly-role.yaml), or run `aws-clarity policy` (29 default actions) / `aws-clarity policy --include-s3-checks` (35 actions with optional S3) locally.
- **`ExternalId` & cross-account role option:** Participants can use an existing read-only AWS CLI/SSO profile or deploy the customer-owned CloudFormation role template (`infra/aws-clarity-readonly-role.yaml`) and assume it locally via `--role-arn`. `sts:ExternalId` is an optional confused-deputy mitigation for cross-account trust policies (not a password or secret); leave it blank for same-account assumption with an exact IAM user/role ARN, or pass `--external-id` (or `external_id` in `~/.aws/config`) when the target role's trust policy requires it.

### Explicit User Control
At every step, the participant controls:
- **Which AWS account** is assessed (confirmed in the pre-scan summary before collectors run)
- **Which regions** are assessed (all enabled commercial regions or an explicit `--regions` subset)
- **Which optional checks** are enabled (S3 checks remain off unless explicitly opted in)
- **Which permissions** the scanner receives (via the participant's own profile, SSO permission set, or dedicated read-only role)
- **Where the local report is stored** (`--output <path>`) and when to delete it
- **Whether to explore the Live Demo first** without connecting AWS, and **how to share sanitized feedback** without exposing sensitive account data

---

## 4. Voluntary Feedback Process & Privacy Boundaries

Feedback is strictly voluntary and uses existing repository channels—no external survey platform, telemetry, or feedback database is added:

| Channel | Purpose |
| --- | --- |
| **[docs/BETA_FEEDBACK.md](./BETA_FEEDBACK.md)** | Structured voluntary rubric & copy-paste sanitized template (works for demo-only, failed install/scan, or completed runs). |
| **[GitHub Bug Report](https://github.com/DavidDanso/aws-clarity/issues/new?template=bug_report.md)** | Sanitized functional bugs, install/auth/scan blockers, false positives, or coverage/dashboard issues. |
| **[GitHub Feature Request](https://github.com/DavidDanso/aws-clarity/issues/new?template=feature_request.md)** | Usability suggestions, documentation improvements, or structured general beta feedback. |
| **[GitHub Security Advisory (Private)](https://github.com/DavidDanso/aws-clarity/security/advisories/new)** | Any suspected security, privacy, credential-handling, or CSP defect. **Never report security issues publicly.** |

### Strict Privacy Rules (Never Requested, Never Stored)
AWS Clarity and its maintainer must **never** request or store:
- AWS access keys (`AKIA...` / `ASIA...`)
- AWS secret access keys
- AWS session tokens or MFA codes
- Raw `aws-clarity-report.json` scan reports
- Full 12-digit AWS account IDs
- Unnecessary complete ARNs
- Private infrastructure configurations or internal network details

### Anonymous Open-Beta Participation Log Template
*(Maintained privately by the maintainer as voluntary feedback or GitHub issues arrive; append rows dynamically—no fixed participant cap. Never store real PII, account IDs, credentials, or raw reports.)*

| Participant ID | Source | Account Type (Broad) | Live Demo | CLI Install | Auth | Assessment | Report Import | Feedback Channel | Linked Issue / Advisory | Outcome |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| *(No participants recorded yet)* | — | — | `Not attempted` | `Not attempted` | `Not attempted` | `Not attempted` | `Not attempted` | — | — | — |

**Allowed step states:** `Not attempted` / `Attempted` / `Completed` / `Blocked` / `Unknown`

---

## 5. Open-Beta Funnel & Success Measurement (Zero Telemetry)

All metrics are derived **exclusively from voluntary feedback, LinkedIn engagement visible to the maintainer, and non-sensitive GitHub issue/advisory records**—never by introducing website analytics, CLI telemetry, or user tracking.

Every metric uses the explicit five-state classification: **`Not attempted`**, **`Attempted`**, **`Completed`**, **`Blocked`**, or **`Unknown`**. Never assume that a website visitor installed the CLI or completed an assessment; unreported funnel steps must remain **`Unknown`** or **`Not attempted`**.

| # | Open-Beta Funnel Metric | Current Status | Observed Count | Measurement Source (Zero Telemetry) |
| --- | --- | --- | --- | --- |
| 1 | LinkedIn beta announcement published | `Not attempted` | `0` | Maintainer publication record |
| 2 | Interested practitioners responding | `Not attempted` | `0` | Voluntary LinkedIn comments/DMs or GitHub inquiries |
| 3 | Production website visits | `Unknown` | `0` | Only if voluntarily reported (or aggregate non-PII hosting totals if checked without adding tracking) |
| 4 | Live Demo usage | `Not attempted` | `0` | Voluntary participant feedback only |
| 5 | CLI installation attempts | `Not attempted` | `0` | Voluntary feedback / GitHub issues (including install failures) |
| 6 | Successful CLI installations (`v1.1.7`) | `Not attempted` | `0` | Voluntary feedback confirming `v1.1.7` install |
| 7 | Authentication attempts & outcomes | `Not attempted` | `0` | Voluntary feedback / issues (track profile/SSO vs. `--role-arn` vs. MFA; completed vs. blocked) |
| 8 | Completed assessments (`aws-clarity scan`) | `Not attempted` | `0` | Voluntary feedback confirming completed local scan |
| 9 | Successful local report imports | `Not attempted` | `0` | Voluntary feedback confirming browser import |
| 10 | Voluntary feedback submissions | `Not attempted` | `0` | Sanitized feedback replies & GitHub issues |
| 11 | Product defects discovered (`P1`–`P3`) | `Not attempted` | `0` | Triaged GitHub issues (product defects separated from environment factors) |
| 12 | Security or privacy concerns discovered (`P0`) | `Not attempted` | `0` | Private GitHub Security Advisories |

---

## 6. Issue Triage, Classification & Escalation Procedures

### Severity Model & Escalation
- **`P0` — Critical (Security / Privacy / Read-Only Guarantee Failure):** Credential or report exposure, unexpected AWS mutation, bypass of `backend/api_guard.py`, or CSP/privacy failure.
  - *Action:* **Immediately pause beta promotion** (and post a visible notice if active users are affected), handle privately via [GitHub Security Advisories](https://github.com/DavidDanso/aws-clarity/security/advisories/new), and ship a reviewed fix + verified release/deploy before resuming.
- **`P1` — High (Core Workflow Blocker):** Broken install, authentication, `doctor`, `scan`, report import, or materially incorrect `CRITICAL` finding on a supported platform or configuration.
  - *Action:* Investigate and remediate promptly via focused PR and verified release if a code defect is confirmed.
- **`P2` — Medium (Usability / Clarity Defect with Workaround):** Confusing diagnostics, layout/accessibility friction, or documentation gap with a workaround.
  - *Action:* Prioritize for the next maintenance patch based on practitioner impact.
- **`P3` — Low (Polish / Enhancement):** Cosmetic improvements or feature requests.
  - *Action:* Backlog without destabilizing active beta releases.

### Root-Cause Classification
Classify every report before proposing changes:
1. **Product Defect:** Bug in CLI, allowlist, rule logic, coverage calculation, or browser dashboard.
2. **Unsupported AWS Configuration:** Non-commercial partition, out-of-scope AWS service, or documented v1 IAM/CloudTrail/S3/CloudWatch limitation.
3. **Permission Limitation:** Missing IAM action, SCP denial, or permissions boundary in the participant's account (verify `doctor` / Coverage Modal reported it clearly).
4. **Network or Throttling Factor:** Corporate proxy/firewall, unreachable opt-in region, or AWS API throttling/rate limiting.
5. **Incomplete Scanner Coverage:** Scan budget timeout or partial regional collection (verify health score was withheld and gaps surfaced honestly).
6. **Documentation Problem:** Ambiguous or missing setup, auth, or troubleshooting guidance.
7. **User Misunderstanding:** Expected behavior misunderstood (assess whether UI or doc wording should be made clearer).

### Permission & Scope Governance
- **Never** expand IAM permissions (`29` default + `6` optional S3 = `35` total IAM actions) or add scanner API calls reactively from a single request.
- Any proposed change to permissions or architecture must preserve AWS Clarity's strict **read-only**, **least-privilege**, **no-billable-S3-default**, **local-first**, and **zero-telemetry** invariants.

---

## 7. Open-Beta Exit Criteria (Moving Beyond Beta)

Transitioning from open beta to a stable general release requires an evidence-based **Beta Exit Report** grounded in real voluntary participant outcomes (never fabricated or premature):

| Exit Dimension | Required Evidence |
| --- | --- |
| **Independent Workflow Viability** | Independent practitioners consistently complete installation, authentication, scanning, and browser report import without maintainer hand-holding. |
| **Cross-Platform & Auth Reliability** | Zero unresolved `P1` blockers across supported OSes (`macOS` / `Linux` / `Windows`) and documented auth paths (CLI profile, SSO, customer read-only IAM role, MFA profile). |
| **Finding & Coverage Integrity** | `0` unresolved materially incorrect `CRITICAL` findings; coverage states (`COMPLETE`, `INCOMPLETE` with withheld score, `SKIPPED_OPTIONAL`, unsupported services) are clearly understood. |
| **Trust & Privacy Record** | `0` credential or report leaks, `0` unexpected AWS mutations, and clear practitioner understanding of local-only execution and operational boundaries. |
| **Open Defect Bar** | `0` open `P0` defects and `0` open `P1` defects. |

---

## 8. Preserved Project Boundaries During Beta

During Stage 5.1 open beta operations:
- No AWS infrastructure modifications or Terraform applies.
- No IAM permission expansion beyond the verified `29` default + `6` optional S3 (`35` total) read-only actions.
- No scanner architecture changes, backend services, databases, telemetry, analytics, or report uploads.
- No weakening of `Content-Security-Policy` (`connect-src 'none'`) or read-only API allowlist enforcement.
- No new scanner release unless a verified defect requires one, and no production frontend deployment or external publication without explicit owner approval.
