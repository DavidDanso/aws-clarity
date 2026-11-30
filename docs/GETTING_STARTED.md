# Getting Started & Local Scanner Installation

AWS Clarity runs **locally on your computer** using your existing AWS CLI or IAM Identity Center (AWS SSO) credentials. Your AWS credentials and account inventory never leave your environment.

> **Published release (`v1.1.0`):** The hardened **`v1.1.0`** scanner package (`aws-clarity` `1.1.0` — `aws_clarity-1.1.0-py3-none-any.whl`, `aws_clarity-1.1.0.tar.gz`, `aws-clarity-local-1.1.0.tar.gz`, `SHA256SUMS.txt` with GitHub Actions SLSA build provenance) is published on [GitHub Releases (`v1.1.0`)](https://github.com/DavidDanso/aws-clarity/releases/tag/v1.1.0). Avoid the older `v1.0.0` release, which predates the read-only API allowlist, root-account block, and pre-scan confirmation. (`aws-clarity` is distributed via GitHub Releases and source checkout, not PyPI.)

### Published `v1.1.0` Release Assets

- **Release Page:** https://github.com/DavidDanso/aws-clarity/releases/tag/v1.1.0
- **Wheel Asset:** https://github.com/DavidDanso/aws-clarity/releases/download/v1.1.0/aws_clarity-1.1.0-py3-none-any.whl
- **Source Distribution:** https://github.com/DavidDanso/aws-clarity/releases/download/v1.1.0/aws_clarity-1.1.0.tar.gz
- **Standalone Source Tarball:** https://github.com/DavidDanso/aws-clarity/releases/download/v1.1.0/aws-clarity-local-1.1.0.tar.gz
- **SHA-256 Manifest:** https://github.com/DavidDanso/aws-clarity/releases/download/v1.1.0/SHA256SUMS.txt

## Prerequisites

- **Python 3.10+** (macOS, Linux, or Windows)
- **AWS CLI v2** configured with a profile or IAM Identity Center (`aws sso login`)
- **Recommended:** a dedicated read-only IAM role or IAM Identity Center permission set (see [IAM Permissions](./IAM_PERMISSIONS.md) and `infra/aws-clarity-readonly-role.yaml`)

## 1. Install the Local Scanner

### Option A — `pipx` (Recommended)

```bash
git clone https://github.com/DavidDanso/aws-clarity.git
cd aws-clarity
pipx install .
```

*(After downloading and verifying `aws_clarity-1.1.0-py3-none-any.whl` from GitHub Release `v1.1.0`: `pipx install ./aws_clarity-1.1.0-py3-none-any.whl`.)*

### Option B — macOS / Linux Virtual Environment (`venv` + `pip`)

```bash
git clone https://github.com/DavidDanso/aws-clarity.git
cd aws-clarity
python3 -m venv ~/.aws-clarity
~/.aws-clarity/bin/pip install .
```

### Option C — Windows PowerShell Virtual Environment

```powershell
git clone https://github.com/DavidDanso/aws-clarity.git
cd aws-clarity
py -m venv "$HOME\.aws-clarity"
& "$HOME\.aws-clarity\Scripts\pip.exe" install .
```

Verify installation and CLI help:

```bash
aws-clarity version
# Expected: aws-clarity 1.1.0 (local-first, read-only, zero telemetry)

aws-clarity --help
aws-clarity scan --help
```

### Verify Before Installing (`v1.1.0`)

Before installing a downloaded release file (`aws_clarity-1.1.0-py3-none-any.whl`), verify its SHA-256 checksum against `SHA256SUMS.txt`:

- **macOS:**
  ```bash
  shasum -a 256 -c SHA256SUMS.txt
  ```
- **Linux:**
  ```bash
  sha256sum -c SHA256SUMS.txt
  ```
- **Windows (PowerShell):**
  ```powershell
  (Get-FileHash .\aws_clarity-1.1.0-py3-none-any.whl -Algorithm SHA256).Hash.ToLower()
  ```
  Compare the 64-character hex digest printed by PowerShell against the `aws_clarity-1.1.0-py3-none-any.whl` entry in `SHA256SUMS.txt`.

> **Checksum vs. signature:** A SHA-256 checksum verifies download integrity against the release manifest—it is **not** a cryptographic digital signature. Once `v1.1.0` is published via GitHub Actions, you can also verify SLSA build provenance with `gh attestation verify aws_clarity-1.1.0-py3-none-any.whl --repo DavidDanso/aws-clarity`.

## 2. Authenticate With a Dedicated Read-Only AWS Identity

AWS Clarity uses the standard AWS SDK (`boto3`) credential provider chain. Avoid using AWS account root credentials (refused by default) or `AdministratorAccess`. Note that a role is not automatically safe simply because its name contains `ReadOnly`, and AWS Clarity cannot prove your identity's complete effective IAM permissions.

```bash
# If using IAM Identity Center (AWS SSO):
aws sso login --profile my-readonly-profile

# Confirm which AWS account you are targeting before scanning:
aws sts get-caller-identity --profile my-readonly-profile
```

## 3. Check Permissions Locally (`doctor`)

Run `doctor` first to probe enabled regions and read-only permissions:

```bash
aws-clarity doctor --profile my-readonly-profile
```

Optional: also probe S3 permissions if you intend to opt into S3 checks:

```bash
aws-clarity doctor --profile my-readonly-profile --include-s3-checks
```

## 4. Run a Local Read-Only Assessment (`scan`)

Default scan (**9 zero-request-charge control-plane services**, S3 intentionally skipped as `SKIPPED_OPTIONAL`):

```bash
aws-clarity scan --profile my-readonly-profile --output aws-clarity-report.json
```

Before calling any service collector, `aws-clarity scan` displays a pre-scan confirmation showing your masked account ID, masked caller ARN, credential source, target regions, service scope, what is collected vs. deliberately not collected, and potential AWS API fees. Confirm interactively (`y`) or pass `--yes` in non-interactive shells after reviewing scope.

Optional: include S3 bucket configuration checks (displays AWS S3 request pricing and requires explicit consent):

```bash
aws-clarity scan --profile my-readonly-profile --include-s3-checks --output aws-clarity-report.json
```

For non-interactive automation after reviewing scope and S3 request pricing:

```bash
aws-clarity scan --profile my-readonly-profile --yes --include-s3-checks --confirm-s3-request-costs --output aws-clarity-report.json
```

### Using a Customer-Owned Read-Only IAM Role (`infra/aws-clarity-readonly-role.yaml`)

#### A. Role without an MFA trust requirement (`--role-arn`)

Use your normal AWS profile with `--role-arn` (no AWS Clarity central AWS account is involved; `--role-arn` validates standard `aws`, GovCloud `aws-us-gov`, and China `aws-cn` partitions—for specialized isolated partitions such as `aws-iso` or `aws-eusc`, authenticate directly with `--profile`):

```bash
aws-clarity scan --profile my-profile --role-arn arn:aws:iam::123456789012:role/AWSClarityLocalReadOnlyRole --output aws-clarity-report.json
```

If your role trust policy explicitly requires `sts:ExternalId`, supply the matching `--external-id` flag:

```bash
aws-clarity scan --profile my-profile --role-arn arn:aws:iam::123456789012:role/AWSClarityLocalReadOnlyRole --external-id your-role-external-id --output aws-clarity-report.json
```

#### B. Role requiring MFA (`aws:MultiFactorAuthPresent = true`)

Customer MFA is **not** required unless you configure it in your own role's trust policy. If your role trust policy requires MFA, do **not** use `--role-arn` (the custom `--role-arn` call does not supply `SerialNumber`/`TokenCode`). Instead, configure an AWS CLI shared-config role profile in `~/.aws/config`:

```ini
[profile my-mfa-readonly-role]
role_arn = arn:aws:iam::123456789012:role/CustomerReadOnlyRole
source_profile = my-aws-profile
mfa_serial = arn:aws:iam::123456789012:mfa/my-device
duration_seconds = 3600
external_id = your-customer-specific-external-id
```

- **`external_id` is optional** (omit or remove that line if your role's trust policy does not require `sts:ExternalId`). When required by the target role's trust policy, `external_id` works alongside `mfa_serial` in `~/.aws/config`, must match the trust policy's `sts:ExternalId` condition value, and is **not** a password or secret.

Then run AWS Clarity using **only** `--profile`:

```bash
aws-clarity scan --profile my-mfa-readonly-role --output aws-clarity-report.json
```

- **Shared-config MFA profile:** configure `external_id` (if required) in `~/.aws/config` and run `aws-clarity scan --profile <mfa-role-profile>`. Do **not** combine this profile with `--role-arn` (which would initiate a second, conflicting role assumption).
- **Custom role-assumption flow:** the CLI `--external-id` option applies **only** when used with `--role-arn` (passing `--external-id` without `--role-arn` is rejected with a validation error directing you to configure `external_id` in `~/.aws/config`).

The AWS SDK (`botocore`) prompts for your 6-digit MFA code using masked terminal input (`getpass`), so the code is never echoed or handled by AWS Clarity CLI flags.

#### Trust Policy & `ExternalId` Guidance

- **TrustedPrincipalArn (prefer an exact IAM user or role ARN):** When deploying `infra/aws-clarity-readonly-role.yaml`, enter an exact IAM role ARN (for example, `arn:aws:iam::123456789012:role/YourSSOPermissionSetRole`) or exact IAM user ARN. Account-root ARNs (`arn:aws:iam::123456789012:root`) remain accepted for backward compatibility, but in AWS IAM an account-root ARN **delegates trust to the entire AWS account**—not only the root user—allowing any IAM user or role in that account with `sts:AssumeRole` permission to assume the role. AWS does not block root delegation.
- **`ExternalId` is optional and is not a password or secret:** AWS defines `sts:ExternalId` as a confused-deputy mitigation mechanism for cross-account third-party delegation where a shared principal assumes roles across multiple customer accounts. Because the local-first `aws-clarity` CLI runs on your own workstation rather than from a shared central AWS account, `ExternalId` is optional in `aws-clarity-readonly-role.yaml` and is generally unnecessary for same-account local assumption using an exact trusted IAM principal. When a target role's trust policy does require `sts:ExternalId`, you must pass the matching `--external-id` (or set `external_id` in your AWS CLI profile)—the local CLI never silently substitutes a shared default `ExternalId`.

Reports are saved locally with owner-only `0600` file permissions on macOS/Linux (POSIX); on Windows, standard user directory ACLs apply. Reports never contain AWS credentials.

## 5. View & Compare Reports Offline in Your Browser

You can turn off your Wi-Fi before dropping your report file. It works the same.

1. Open the AWS Clarity dashboard (locally via `cd frontend && npm run dev`, or the deployed static site once updated).
2. Click **Choose Local Report File** (or drag and drop `aws-clarity-report.json`).
3. Reports stay strictly in browser memory (never uploaded, never automatically saved in browser storage; closing the tab clears active state).
4. After applying manual fixes in AWS, run `aws-clarity scan` again and click **Compare Scan** in the dashboard to review verified **Resolved**, **Unverified**, **New**, and **Unchanged** findings locally in memory.

## Team Usage & Sharing

- Individual engineers and teams can run `aws-clarity scan` locally using their own authorized AWS CLI / IAM Identity Center profiles.
- Use **Export → Download Sanitized JSON** (or **Download Sanitized CSV**) when sharing findings. Sanitized exports use best-effort redaction and are **not** guaranteed to be completely anonymous—always inspect the file before sharing. Full exports contain sensitive infrastructure identifiers and should remain private.
- AWS Clarity v1 intentionally does **not** include user login, shared team databases, multi-account org dashboards, or automatic remediation.

## Security Assurance and Limitations

AWS Clarity has undergone extensive project-maintainer-led security hardening, automated testing, and release verification. However, it has **not** undergone an independent third-party penetration test or received a formal security certification.

AWS Clarity provides visibility and assessment of supported AWS configurations. It does not guarantee that an AWS account is secure, replace AWS security services, or substitute for an independent professional security assessment. Users should independently validate important findings and carefully review remediation guidance before making changes to their AWS environments.
