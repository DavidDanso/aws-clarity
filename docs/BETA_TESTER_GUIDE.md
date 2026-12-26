# AWS Clarity — Open Public Beta Tester Guide (`v1.1.8`)

Thank you for exploring **AWS Clarity `v1.1.8`** during our **open, self-selected public beta**. You do not need to take our word for how it works—you can inspect the permissions, review the open-source architecture, explore the synthetic Live Demo without connecting AWS, and decide independently whether you want to test the local CLI.

- **Production Dashboard & Live Demo (Static Website):** [https://dmydkbmdw1lzr.cloudfront.net](https://dmydkbmdw1lzr.cloudfront.net)
- **Published Scanner Release (`v1.1.8`):** [https://github.com/DavidDanso/aws-clarity/releases/tag/v1.1.8](https://github.com/DavidDanso/aws-clarity/releases/tag/v1.1.8)
- **Exact Read-Only IAM Permissions:** [docs/IAM_PERMISSIONS.md](./IAM_PERMISSIONS.md)
- **Customer Read-Only IAM Role Template (CloudFormation):** [infra/aws-clarity-readonly-role.yaml](../infra/aws-clarity-readonly-role.yaml)
- **Voluntary Feedback Guide & Template:** [docs/BETA_FEEDBACK.md](./BETA_FEEDBACK.md)

> **Account Choice, Authorization & Operational Safety (Please Read First):**
> - **Choose any authorized commercial AWS account (`arn:aws:...`):** You may test with a personal, development, staging, startup, production, or company commercial AWS account that you **own** or are **explicitly authorized by the account owner/administrator to assess**. A sandbox or non-production account is a sensible first test if you are unfamiliar with the tool, but it is **not mandatory**.
> - **Read-only does not mean zero operational risk:** AWS Clarity executes strictly read-only AWS API calls, but real API calls can still encounter **throttling or service-side limits**, and assessment coverage depends on granted permissions, supported services, account configuration, and selected regions. Unsupported configurations or inaccessible regions can produce incomplete coverage, and the tool does not guarantee detection of every security issue or replace an organization's formal security review.
> - **User control & credential safety:** Use an **authorized read-only AWS identity** — never use AWS root credentials, and never share AWS access keys, secret keys, session tokens, full account IDs, raw scan reports, or private infrastructure configurations in any feedback channel.
> - **Local-first by design:** Run the scanner **locally on your computer** and keep generated JSON reports **local**. You choose which account, which regions (`--regions`), and whether to enable optional S3 metadata checks (disabled by default).
> - **Validate before changing AWS:** Review reported **coverage and known limitations**, and independently validate findings before applying manual remediation steps.

---

## 1. What AWS Clarity Does — and Does Not Do

### What AWS Clarity Does
- **Local-first, read-only CLI scanner (`aws-clarity` `v1.1.8`):** Runs directly on your workstation using your existing AWS CLI profile, IAM Identity Center (AWS SSO) session, or customer-owned read-only IAM role. Every AWS API call is restricted by a client-layer allowlist ([`backend/api_guard.py`](../backend/api_guard.py)).
- **Local JSON report generation:** Writes a local `aws-clarity-report/v1` JSON report to your machine (with owner-only `0600` permissions on POSIX systems and symlink-safe atomic file writes).
- **Local-only browser dashboard:** Opens your local JSON report strictly in browser memory at [https://dmydkbmdw1lzr.cloudfront.net](https://dmydkbmdw1lzr.cloudfront.net), enforced by a strict Content Security Policy (`connect-src 'none'`).
- **Interactive synthetic Live Demo:** Lets you explore the dashboard with clearly labelled synthetic data (`000000000000`) before connecting any AWS account.

### What AWS Clarity Does NOT Do
- **Never uploads scan reports** or transmits AWS account data to any backend server.
- **Never accepts AWS access keys or credentials** through the website.
- **Never modifies, stops, deletes, or provisions** customer AWS infrastructure.
- **Never applies automatic fixes** — all remediation steps are manual and must be reviewed by you first.
- **Never reads customer data payloads** (no S3 object contents or object listings, no RDS/DynamoDB rows, no Lambda source code, no CloudWatch log events).
- **Is NOT a penetration test, compliance certification, or exhaustive guarantee:** AWS Clarity inspects only its supported v1 rules and available evidence. It does **not** guarantee detection of every misconfiguration in an AWS account and does not replace AWS security services or professional security assessments.

---

## 2. Supported AWS Partition, Services, and Known Limitations

### Supported AWS Partition
- **Standard commercial AWS partition (`aws`, `arn:aws:...`) only.**
- AWS GovCloud (`aws-us-gov`), AWS China (`aws-cn`), and isolated partitions (`aws-iso`, `aws-eusc`) are **not supported** in `v1.1.8` and are rejected before scanning.

### Supported Services (v1)
AWS Clarity v1 supports **10 AWS services overall** (**9 default service groups** assessed by default using **29 read-only control-plane IAM actions** with optional S3 checks disabled, plus **S3 as the optional tenth service**, disabled by default), covering **17 resource types** and **43 deterministic rules** (plus the `CT-000` account-level CloudTrail advisory). Enabling optional S3 checks (`--include-s3-checks`) adds **6 optional S3 metadata actions** (**35 total IAM actions** when enabled) and grants **no S3 object-content access** (`s3:ListBucket` / `s3:GetObject` are never requested). See [docs/COST_TRANSPARENCY.md](./COST_TRANSPARENCY.md) for current AWS API pricing details and free-tier caveats:

| Service | Default / Optional | Resource Types Checked |
| --- | --- | --- |
| **EC2** | Default (control-plane APIs*) | EC2 Instances, Elastic IPs, Security Groups |
| **VPC** | Default (control-plane APIs*) | VPCs, Internet Gateways, NAT Gateways |
| **EBS** | Default (control-plane APIs*) | EBS Volumes, Self-Owned Snapshots |
| **IAM** | Default (control-plane APIs*) | IAM Roles, IAM Users |
| **Lambda** | Default (control-plane APIs*) | Lambda Functions |
| **RDS** | Default (control-plane APIs*) | RDS DB Instances |
| **DynamoDB** | Default (control-plane APIs*) | DynamoDB Tables |
| **CloudWatch** | Default (see [Cost Transparency](./COST_TRANSPARENCY.md)*) | Metric Alarms, Log Groups |
| **CloudTrail** | Default (control-plane APIs*) | CloudTrail Trails |
| **S3** | **Optional (`--include-s3-checks`)** | S3 Buckets (metadata only — no `s3:ListBucket` / `s3:GetObject`) |

*\*Default scans use read-only control-plane APIs that are not expected to add request charges for typical accounts; actual AWS costs depend on account usage, AWS pricing, and applicable free allowances (see [docs/COST_TRANSPARENCY.md](./COST_TRANSPARENCY.md)).*

### Known Limitations to Keep in Mind
- **Unsupported AWS services:** Services outside the 10 supported v1 services listed above (9 default service groups plus optional S3)—such as EKS, ECS, KMS, Route 53, CloudFront, API Gateway, SQS, SNS, Secrets Manager, and ElastiCache—are **not** inspected and are never marked healthy.
- **IAM policy depth:** Inspects attached AWS-managed policy ARNs and inline policy documents, but intentionally does **not** call `iam:GetPolicyVersion`, `iam:ListGroupsForUser`, or `organizations:*` — so it cannot evaluate customer-managed policy document bodies, IAM group-inherited permissions, IAM permission boundaries, or AWS Organizations SCPs.
- **Account-level S3 Public Access Block:** Evaluates bucket-level Block Public Access only; does not query `s3control:GetPublicAccessBlock`.
- **CloudWatch alarm types:** Evaluates **metric alarms** only (composite alarms and log alarms are not assessed).
- **CloudTrail Organizations & CloudTrail Lake:** Does not detect AWS Organizations management-account trails or CloudTrail Lake Event Data Stores; verify those separately before acting on `CT-000`.
- **Scan time budget:** Default local scans use a region-scaled budget between 90 and 180 seconds based on target region count (for example, 174 seconds across 32 regions); in large accounts or slow/unreachable regions, coverage is marked `INCOMPLETE` and you can scope runs with `--regions us-east-1,eu-west-1`.
- **Security assurance & operational risk disclosure:** AWS Clarity has undergone maintainer-led security hardening and automated testing, but has **not** undergone an independent third-party penetration test or formal certification. Read-only API calls can still experience AWS API throttling or service-side limits, and an AWS Clarity assessment is **not** a substitute for an organization's formal security review.

For the full rule catalog and coverage details, see [docs/SUPPORTED_SERVICES_AND_RULES.md](./SUPPORTED_SERVICES_AND_RULES.md).

---

## 3. System Prerequisites

Verify these tools on your computer before installing:

- **Python 3.10 or newer** (macOS, Linux, or Windows)
- **AWS CLI v2** (for AWS CLI profiles and IAM Identity Center / `aws sso login`)
- **An authorized read-only AWS CLI profile or SSO session** (do **not** create permanent AWS access keys for AWS Clarity)

```bash
# macOS / Linux
python3 --version
aws --version
aws configure list-profiles
```

```powershell
# Windows (PowerShell)
py --version
aws --version
aws configure list-profiles
```

---

## 4. Download, Verify Checksums & Provenance, and Install (`v1.1.8`)

> **Distribution note:** `aws-clarity` `v1.1.8` is distributed via GitHub Releases (not PyPI). Do not install `v1.0.0`, which predates the read-only API allowlist, root-account refusal, and pre-scan confirmation.

### Step 4.1 — Download `v1.1.8` Release Assets
Download `aws_clarity-1.1.8-py3-none-any.whl` and `SHA256SUMS.txt` from the [GitHub Release `v1.1.8`](https://github.com/DavidDanso/aws-clarity/releases/tag/v1.1.8):

- **Wheel:** `https://github.com/DavidDanso/aws-clarity/releases/download/v1.1.8/aws_clarity-1.1.8-py3-none-any.whl`
- **SHA-256 Manifest:** `https://github.com/DavidDanso/aws-clarity/releases/download/v1.1.8/SHA256SUMS.txt`

### Step 4.2 — Verify SHA-256 Checksum and Build Provenance
Before installing, verify download integrity against `SHA256SUMS.txt`:

- **macOS:**
  ```bash
  cd ~/Downloads
  shasum -a 256 -c SHA256SUMS.txt --ignore-missing
  ```
- **Linux:**
  ```bash
  cd ~/Downloads
  sha256sum -c SHA256SUMS.txt --ignore-missing
  ```
- **Windows (PowerShell):**
  ```powershell
  Set-Location "$HOME\Downloads"
  (Get-FileHash .\aws_clarity-1.1.8-py3-none-any.whl -Algorithm SHA256).Hash.ToLower()
  Get-Content .\SHA256SUMS.txt
  ```
  Compare the 64-character hex digest printed by PowerShell against the `aws_clarity-1.1.8-py3-none-any.whl` entry in `SHA256SUMS.txt`.

- **Optional cryptographic provenance check (if GitHub CLI `gh` is installed):**
  ```bash
  gh attestation verify aws_clarity-1.1.8-py3-none-any.whl --repo DavidDanso/aws-clarity
  ```
  *(A SHA-256 checksum verifies download integrity against the release manifest; `gh attestation verify` verifies GitHub Actions SLSA build provenance tied to tag `v1.1.8`.)*

### Step 4.3 — Install in an Isolated Virtual Environment

- **macOS / Linux (`venv`, no `pipx` required):**
  ```bash
  cd ~/Downloads
  python3 -m venv ~/.aws-clarity
  ~/.aws-clarity/bin/pip install ./aws_clarity-1.1.8-py3-none-any.whl
  ~/.aws-clarity/bin/aws-clarity --version
  ```
- **Windows PowerShell (`venv`, no `pipx` required):**
  ```powershell
  Set-Location "$HOME\Downloads"
  py -m venv "$HOME\.aws-clarity"
  & "$HOME\.aws-clarity\Scripts\pip.exe" install .\aws_clarity-1.1.8-py3-none-any.whl
  & "$HOME\.aws-clarity\Scripts\aws-clarity.exe" --version
  ```
- **Optional `pipx` (if already installed):**
  ```bash
  cd ~/Downloads
  pipx install ./aws_clarity-1.1.8-py3-none-any.whl
  aws-clarity --version
  ```

Expected version output:
```text
aws-clarity 1.1.8 (local-first, read-only, zero telemetry)
```

*(Examples below write `aws-clarity` for brevity; substitute `~/.aws-clarity/bin/aws-clarity` or `& "$HOME\.aws-clarity\Scripts\aws-clarity.exe"` if you used `venv`.)*

---

## 5. Authenticate Using an Authorized Read-Only Identity

Choose the authentication option that fits your AWS setup:

1. **Existing read-only IAM Identity Center (AWS SSO) or AWS CLI profile (simplest):**
   ```bash
   aws sso login --profile my-readonly-profile
   aws sts get-caller-identity --profile my-readonly-profile
   ```
2. **Dedicated customer-owned least-privilege read-only IAM role (recommended for strict least privilege):**
   - Inspect the exact **29 default read-only IAM actions** across the 9 default service groups via `aws-clarity policy` (or all **35 IAM actions** including the 6 optional S3 metadata actions via `aws-clarity policy --include-s3-checks`) and review [docs/IAM_PERMISSIONS.md](./IAM_PERMISSIONS.md).
   - Optionally deploy [`infra/aws-clarity-readonly-role.yaml`](../infra/aws-clarity-readonly-role.yaml) in your own target commercial AWS account using an **exact IAM user ARN or IAM role ARN** as `TrustedPrincipalArn` (leave `IncludeS3Checks=false` initially).
   - Assume it locally with `--role-arn`:
     ```bash
     aws-clarity doctor --profile my-source-profile --role-arn arn:aws:iam::123456789012:role/AWSClarityLocalReadOnlyRole
     ```
   - If your role's trust policy requires `sts:ExternalId`, pass `--external-id <value>`. (`ExternalId` is an optional confused-deputy control, not a password or secret.)
   - **If your role requires MFA (`aws:MultiFactorAuthPresent = true`):** Configure a shared-config role profile in `~/.aws/config` (`source_profile`, `role_arn`, `mfa_serial`, optional `external_id`) and run `aws-clarity` with `--profile <mfa-role-profile>` **without** `--role-arn`.

> **Root account protection:** `aws-clarity` refuses to run with AWS account root credentials by default. Also note that role names containing `ReadOnly` do not prove effective permissions (SCPs, permission boundaries, and attached policies determine actual access).

---

## 6. Run `doctor`, Run a Default Scan, and Generate a Local Report

### Step 6.1 — Run `doctor` Diagnostics First
Verify your identity, commercial partition, enabled regions, and read-only permissions before scanning:

```bash
aws-clarity doctor --profile my-readonly-profile
```

Review the output for missing permissions, expired SSO sessions, or network/region reachability issues.

### Step 6.2 — Run a Default Read-Only Scan (S3 Disabled)
Run the default scan (**9 default service groups** using **29 default read-only IAM actions**, with billable optional S3 checks disabled by default and marked `SKIPPED_OPTIONAL`; see [docs/COST_TRANSPARENCY.md](./COST_TRANSPARENCY.md) for AWS API pricing details):

```bash
aws-clarity scan --profile my-readonly-profile --output aws-clarity-report.json
```

*(Tip: To test a single region quickly first, add `--regions us-east-1` or `--regions eu-west-1`.)*

Before calling any service collectors, `aws-clarity scan` prints a **pre-scan confirmation** showing your masked account ID, masked caller ARN, credential source, target regions, service scope, what is/isn't collected, and AWS API cost profile. Type `y` to proceed (or cancel cleanly with `n`).

When complete, `aws-clarity-report.json` is written locally (`mode 0600` on macOS/Linux) and is **never uploaded anywhere**.

---

## 7. Import the Report Locally & Interpret Results

1. Open [https://dmydkbmdw1lzr.cloudfront.net](https://dmydkbmdw1lzr.cloudfront.net) in a modern browser.
2. Click **I already have a report** (or navigate to **Step 03 — Import**).
3. Select your local `aws-clarity-report.json` file.
4. *(Optional verification)* Open your browser's **DevTools → Network** tab before importing to verify that **zero outbound network requests** occur when importing and navigating the dashboard.

### Interpreting Findings
- **Severities:**
  - `CRITICAL` (`-10` pts): High-priority exposures (for example, unrestricted SSH/RDP/DB ports, public RDS, IAM users without MFA, wildcard admin policies, stopped CloudTrail).
  - `WARNING` (`-4` pts): Important hygiene and defense-in-depth gaps (for example, IMDSv2 not enforced, unencrypted EBS, deprecated Lambda runtimes, old access keys, Log Groups with never-expire retention).
  - `UNUSED` (`-1` pt): Likely cost waste (unassociated Elastic IPs, detached Internet Gateways, unattached EBS volumes).
  - `INFO` (`0` pts): Non-penalizing review notes for configurations that are often legitimate.
- **Inspect evidence before acting:** Click any finding row to open the Detail Drawer (`What was found`, `Evidence`, `Impact`, `Fix steps`, and `How to verify`). Treat remediation steps as engineering guidance to validate against your architecture—not blind automated instructions.

### Interpreting Incomplete Coverage
- AWS Clarity separates **coverage** from **findings** so gaps are never disguised as healthy results.
- If **any** mandatory region, service, or rule check fails (for example, due to an unreachable opt-in region or `AccessDenied`), the assessment status is **`INCOMPLETE`** and the numeric health score is **withheld** (`"Health score unavailable — assessment incomplete"`).
- Click **See incomplete regions & details →** to inspect the exact failed region/service and required IAM action.
- Services marked **`SKIPPED_OPTIONAL`** (such as S3 during a default scan) are never counted as healthy or passed.

---

## 8. Optional S3 Checks and Cost Warning

By default, optional S3 checks are **disabled**, so default scans make **no billable S3 API requests** and avoid paid AWS security/billing APIs (Cost Explorer, GuardDuty, Config, Security Hub). However, AWS Clarity cannot guarantee universally zero AWS charges in every account—actual AWS API costs depend on your account usage and current AWS pricing (for example, CloudWatch's 1,000,000 Always-Free monthly API request pool in very high-volume accounts). Review [docs/COST_TRANSPARENCY.md](./COST_TRANSPARENCY.md) for the full action-by-action pricing audit and CloudWatch Always-Free pool footnote.

If you later choose to evaluate S3 bucket configuration (`S3-002` through `S3-005`), opt in explicitly (optional S3 checks can incur AWS S3 LIST/GET request charges outside Free Tier):

```bash
aws-clarity scan --profile my-readonly-profile --include-s3-checks --output aws-clarity-report.json
```

- **Exact API calls (6 optional S3 metadata actions; 35 total IAM actions when explicitly enabled):** `1 × s3:ListAllMyBuckets` (LIST) plus `5 × GetBucket*` metadata calls per bucket (`GetBucketLocation`, `GetBucketPolicyStatus`, `GetBucketAcl`, `GetEncryptionConfiguration`, `GetBucketPublicAccessBlock`). Never grants or calls S3 object-content or object-listing operations (`s3:ListBucket` or `s3:GetObject`).
- **Possible AWS request charges:** Outside an account's 12-month S3 Free Tier (2,000 LIST / 20,000 GET requests/month), standard AWS list pricing is `$0.005 / 1,000 LIST` and `$0.0004 / 1,000 GET` requests (for example, `~$0.00004` for 20 buckets). The CLI prompts for explicit confirmation before running S3 checks.

---

## 9. Privacy & Credential Handling Summary

- **No backend / no telemetry:** The static website enforces `Content-Security-Policy: ... connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`.
- **In-memory processing:** Imported JSON reports are parsed strictly in browser memory and never persisted to remote servers.
- **Credential isolation:** Temporary STS credentials from `--role-arn` live only in CLI process memory, never on disk; terminal output masks 12-digit account IDs (`********1234`) and scrubs secret/token patterns from error messages.
- **Your local report file:** Treat `aws-clarity-report.json` as sensitive internal infrastructure metadata. Delete it locally when you are finished reviewing it, and **never** attach raw private reports to GitHub issues or feedback messages.

See [docs/SECURITY_AND_PRIVACY.md](./SECURITY_AND_PRIVACY.md) and [docs/AUDIT.md](./AUDIT.md) for full verification details.

---

## 10. Voluntary Feedback, Bug Reporting & Troubleshooting

Feedback is completely voluntary—and helpful at any stage, including if you only explored the Live Demo or ran into a problem during installation, authentication, or scanning.

- **Common issues & fixes:** [docs/TROUBLESHOOTING.md](./TROUBLESHOOTING.md)
- **Voluntary structured beta feedback:** Follow [docs/BETA_FEEDBACK.md](./BETA_FEEDBACK.md)
- **Bug reports (sanitized only):** [Open a Bug Report on GitHub](https://github.com/DavidDanso/aws-clarity/issues/new?template=bug_report.md)
- **Feature requests / general feedback:** [Open a Feature Request on GitHub](https://github.com/DavidDanso/aws-clarity/issues/new?template=feature_request.md)
- **Security or privacy vulnerabilities (private):** [Report a Security Advisory](https://github.com/DavidDanso/aws-clarity/security/advisories/new)

> **Never share** AWS access keys, secret access keys, session tokens, full 12-digit AWS account IDs, unnecessary complete ARNs, raw private scan reports, or private infrastructure configurations in any feedback channel or GitHub issue.
