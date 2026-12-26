# Troubleshooting

Every common setup, AWS authentication, scanning, and browser import issue—with **what happened**, **why**, and **what to do next**.

## 1. Python 3.10+ Is Missing
- **What happened:** `python3: command not found`, `py: command not found`, or `requires-python >=3.10` error.
- **Why:** AWS Clarity requires Python 3.10 or newer.
- **Next:** Install Python 3.10+ from `https://www.python.org/downloads/` (on Windows, check "Add Python to PATH"), restart your terminal, and verify with `python3 --version` (macOS/Linux) or `py --version` (Windows).

## 2. `pipx` Is Missing or Installation Fails
- **What happened:** `pipx: command not found` or wheel installation fails.
- **Why:** `pipx` is optional and not installed by default on most machines, or network/proxy settings blocked downloading `boto3`.
- **Next:** Switch to the built-in Python virtual environment method (`python3 -m venv ~/.aws-clarity && ~/.aws-clarity/bin/pip install .` on macOS/Linux, or `py -m venv "$HOME\.aws-clarity"` on Windows PowerShell). If behind a corporate proxy, configure `HTTPS_PROXY` / pip certificate settings first.

## 3. AWS CLI Profile Not Found
- **What happened:** `AWS CLI profile '<name>' was not found in ~/.aws/config or ~/.aws/credentials.`
- **Why:** The profile name is misspelled or not configured. AWS Clarity intentionally refuses to fall back to default credentials so it never scans the wrong AWS account.
- **Next:** Run `aws configure list-profiles` to see valid profile names, then re-run with `--profile <exact-name>`.

## 4. Expired AWS SSO / IAM Identity Center Token
- **What happened:** `Your AWS SSO / IAM Identity Center token has expired or could not be retrieved.`
- **Why:** Short-lived SSO sessions expire periodically for security.
- **Next:** Refresh your session and confirm identity:
  ```bash
  aws sso login --profile my-profile
  aws sts get-caller-identity --profile my-profile
  ```

## 5. AWS Account Root Credentials Refused
- **What happened:** `Refused to run with AWS account root credentials (arn:aws:iam::********XXXX:root).`
- **Why:** AWS account root credentials have unrestricted control over your account and billing.
- **Next:** Switch to a dedicated read-only IAM role or IAM Identity Center permission set (see `docs/IAM_PERMISSIONS.md` and `infra/aws-clarity-readonly-role.yaml`).

## 6. Missing Permissions or Interpreting `aws-clarity doctor` Statuses
- **What happened:** `aws-clarity doctor` exits with code `2` (`MISSING`), exits with code `1` (`UNAVAILABLE`), or reports services/actions as `NOT_TESTED` or `SKIPPED_OPTIONAL`.
- **Why:** `aws-clarity doctor` probes every safe resource-independent read-only action across the 29 default actions (plus the 6 optional S3 actions only when `--include-s3-checks` is passed and S3 request-cost consent is confirmed) and reuses real discovered resource identifiers to test resource-dependent actions without inventing fake resource names. Each action and service reports one of five exact statuses:
  - **`PASSED`**: Every required read-only action for that service was tested and succeeded.
  - **`MISSING`** *(exit code `2`)*: One or more required actions returned an explicit AWS authorization denial (`AccessDenied`, `AccessDeniedException`, `UnauthorizedOperation`, or `UnauthorizedException`). For resource-specific operations, note that denial may stem from IAM identity policies, resource-based policies, SCPs, VPC endpoint policies, or explicit denies.
  - **`UNAVAILABLE`** *(exit code `1` when no actions are `MISSING`)*: One or more probes could not verify permissions because of a non-authorization error—such as AWS throttling (`ThrottlingException`), temporary service failures (`ServiceUnavailable`), timeouts (`RequestTimeout`, `ConnectTimeoutError`, `ReadTimeoutError`), DNS/proxy/TLS failures, or unknown AWS service errors. Do **not** modify IAM policies for `UNAVAILABLE` probes.
  - **`NOT_TESTED`**: Resource-independent actions passed, but one or more resource-dependent actions (such as `dynamodb:DescribeTable` when no tables exist, `cloudtrail:GetTrailStatus` when no trails exist, or `iam:GetRolePolicy` when a sampled role has no inline policies) could not be tested because no suitable resource existed in the probe region. AWS Clarity never labels a partially verified service `PASSED`; those permissions are verified during `aws-clarity scan` if matching resources exist in scanned regions.
  - **`SKIPPED_OPTIONAL`**: Optional S3 probes are disabled by default to avoid potential AWS S3 API request charges. Pass `--include-s3-checks` and confirm the cost prompt (or `--confirm-s3-request-costs` in non-interactive shells) to probe S3.
  - **Probe-region scope:** `aws-clarity doctor` probes regional permissions in a single discovered probe region (typically `us-east-1`, plus global IAM) to stay fast and read-only. Passing `doctor` confirms your permissions in that probe region, whereas `aws-clarity scan` attempts all discovered enabled regions, subject to regional endpoint connectivity and region-specific policies.
- **Next:** For `MISSING` permissions, generate the exact least-privilege policy (`aws-clarity policy --zero-cost-only` or `aws-clarity policy`) and check attached IAM policies, SCPs, resource policies, or explicit denies. For `UNAVAILABLE` probes, verify network/proxy/DNS/TLS connectivity or AWS service health and re-run `aws-clarity doctor`.

## 7. Role Assumption (`--role-arn`) Fails or Target Role Requires MFA
- **What happened:** `Could not assume role 'arn:aws:iam::********XXXX:role/...' (AccessDenied)` (or `ExpiredToken`).
- **Why:** Common causes are: (1) your active AWS identity lacks `sts:AssumeRole` permission, (2) the target role's trust policy (`TrustedPrincipalArn`) does not trust your IAM user or underlying IAM role ARN, (3) a required `sts:ExternalId` is missing or mismatched, (4) your source AWS CLI profile credentials expired, or (5) the target role's trust policy requires MFA (`aws:MultiFactorAuthPresent = true`). The custom `--role-arn` CLI flow does **not** supply MFA `SerialNumber`/`TokenCode`.
- **Next:**
  - Verify your source session first (`aws sts get-caller-identity --profile my-profile`, or refresh with `aws sso login --profile my-profile`).
  - Verify `TrustedPrincipalArn` and `--external-id` match the target role's trust policy.
  - **If the target role requires MFA:** Do **not** combine an MFA role profile with `--role-arn`. Instead, configure an AWS CLI shared-config role profile in `~/.aws/config`:
    ```ini
    [profile my-mfa-readonly-role]
    role_arn = arn:aws:iam::123456789012:role/AWSClarityLocalReadOnlyRole
    source_profile = my-aws-profile
    mfa_serial = arn:aws:iam::123456789012:mfa/my-device
    duration_seconds = 3600
    ```
    (Add `external_id = ...` in `~/.aws/config` only if the trust policy also requires `sts:ExternalId`.) Then run `aws-clarity doctor --profile my-mfa-readonly-role` or `aws-clarity scan --profile my-mfa-readonly-role --output aws-clarity-report.json`. The AWS SDK prompts for your MFA code via masked input without passing MFA codes through CLI flags.

## 8. Corporate HTTPS Proxy, IPv4/IPv6 Connectivity, and Region Timeouts
- **What happened:** Coverage shows `INCOMPLETE`, `Failed Regions` lists one or more regions, or the CLI reports an unreachable AWS regional endpoint or HTTPS proxy error.
- **Why:**
  - **Corporate HTTPS proxies:** AWS Clarity's regional preflight probe honors `HTTPS_PROXY` / `https_proxy` (and `ALL_PROXY` / `all_proxy`) as well as `NO_PROXY` / `no_proxy` (exact hosts, `.domain` suffixes, optional `:port`, IP/CIDR, and `*`). When an HTTPS proxy applies, AWS Clarity probes proxy reachability instead of failing because a corporate firewall blocks direct outbound port 443 sockets, and always redacts embedded proxy credentials (`user:pass@`) from error messages. If your corporate proxy performs TLS inspection with a custom CA, botocore also needs `AWS_CA_BUNDLE=/path/to/corp-ca.pem`.
  - **IPv4 / IPv6 environments & DNS timeouts:** The regional probe uses dual-stack address resolution (`AF_UNSPEC`), interleaves IPv4 and IPv6 candidates so an unreachable address family does not starve a reachable one, and performs at most 1 bounded retry on transient TCP timeouts within the per-region timeout budget (`4.0s` for local scans) with fair multi-wave scheduling across all enabled regions. On the normal fast path, only the regional EC2 endpoint is probed; if `ec2.<region>.amazonaws.com` fails, AWS Clarity marks EC2/VPC/EBS unavailable and independently checks the non-EC2 regional service endpoints (`lambda`, `rds`, `dynamodb`, `monitoring`, `logs`, `cloudtrail`) so reachable services in that region are still assessed. Any genuinely unreachable service endpoint is recorded as a **regional connectivity issue** (not a missing IAM permission), overall coverage stays `INCOMPLETE` (withholding the health score), and affected rules display as **not fully verified** rather than security vulnerabilities. The underlying OS `getaddrinfo()` syscall cannot be forcibly killed in Python, so the probe releases the caller at timeout while the OS resolver finishes in the background.
  - **Transient throttling, connection resets, and retries:** Both `LOCAL_BOTO_CONFIG` and `SCAN_BOTO_CONFIG` use botocore `standard` retry mode with `max_attempts=2` (1 initial request plus at most 1 retry). Botocore automatically retries transient throttling (`Throttling`, `RequestLimitExceeded`, `TooManyRequestsException`), HTTP 5xx service errors, and transient connection resets, while **never** retrying persistent permission errors (`AccessDenied`, `UnauthorizedOperation`). Local regional scanning caps concurrency at 12 workers with fair round-robin scheduling across regions to limit connection/DNS bursts.
  - **SCP / opt-in region restrictions or large accounts:** An opt-in region may be restricted by an SCP, unreachable, or a large account may exceed the local scan time budget (90-second minimum, scaled by selected region count via `max(90, min(180, 30 + 4.5 × N))` up to 180 seconds, e.g., 174 seconds across 32 regions). Time-budget expirations are reported separately from endpoint connection timeouts and IAM permission errors.
- **Next:**
  - Verify your proxy and CA environment variables (`HTTPS_PROXY`, `NO_PROXY`, `AWS_CA_BUNDLE`) work with `aws sts get-caller-identity --profile my-profile`.
  - Open **Coverage** in the dashboard to inspect the exact failing service/region, or scope the scan to specific active regions:
    ```bash
    aws-clarity scan --profile my-profile --regions us-east-1,eu-west-1 --output aws-clarity-report.json
    ```

## 9. Account Shows 0 Discovered Resources
- **What happened:** The dashboard reports 0 resources.
- **Why:** Either the scanned regions genuinely contain no resources across the 9 default services (or S3 was skipped as optional), **or** collection failed due to permissions/timeouts.
- **Next:** Check the coverage status banner: if `INCOMPLETE`, open **Coverage** to inspect failures. If `COMPLETE` and you expected S3 buckets, re-run with `--include-s3-checks`; if you expected resources in another service (e.g. EKS, Route 53), check **Known Limitations** in `docs/SUPPORTED_SERVICES_AND_RULES.md`.

## 10. S3 Shows `SKIPPED_OPTIONAL` in Coverage
- **What happened:** S3 is listed as `SKIPPED_OPTIONAL` (never marked healthy).
- **Why:** By design, S3 checks are skipped on default scans so AWS Clarity never generates AWS S3 API request charges without explicit consent.
- **Next:** Re-run with `--include-s3-checks` and confirm the cost prompt (or pass `--yes --include-s3-checks --confirm-s3-request-costs` in non-interactive shells).

## 11. Browser Rejects Report Import
- **"Invalid JSON file":** Select the `.json` file generated by `aws-clarity scan --output aws-clarity-report.json` (not a CSV export or truncated file).
- **"Blocked import: this file appears to contain AWS credential fields":** AWS Clarity refuses files containing `SecretAccessKey`, `SessionToken`, or temporary STS credential patterns so secrets are never imported into the browser.
- **"Report file exceeds the 25 MB local browser safety limit":** Re-run `aws-clarity scan` with `--regions <subset>` and `--compact`.
- **"Demo fixtures cannot be imported":** Use **Explore Live Demo** on the home screen for synthetic sample data.

## 12. Scan Comparison Withheld or Findings Marked "Unverified"
- **What happened:** Scan Diff displays `Comparison withheld` or lists prior findings under `? Unverified` instead of `✓ Resolved`.
- **Why:** Comparison is withheld when two reports belong to **different AWS accounts** (to prevent misleading diffs), and prior findings are marked `Unverified` when the newer scan was `INCOMPLETE`, failed a rule check (`CHECK_FAILED`), or skipped an optional service (such as S3) that was previously scanned.
- **Next:** Import two complete reports from the **same AWS account** with matching service/region scope to verify resolved findings.
