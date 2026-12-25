# Customer IAM Permissions (Strictly Read-Only)

AWS Clarity uses **29 read-only IAM actions by default** (9 default control-plane service groups, with optional billable S3 checks disabled; see [docs/COST_TRANSPARENCY.md](./COST_TRANSPARENCY.md) for AWS API pricing details and free-tier notes) or **35 actions** if you explicitly opt into S3 bucket configuration checks (`--include-s3-checks`).

- **No cross-account trust to AWS Clarity:** Attach this policy to your own IAM Identity Center permission set or existing read-only IAM role.
- **Zero write, modify, stop, delete, or data-read actions:** Never requests `s3:GetObject`, `s3:ListBucket`, `dynamodb:Scan`/`GetItem`, `logs:GetLogEvents`, `lambda:GetFunction`, `ce:*`, `guardduty:*`, `config:*`, or `securityhub:*`.

## Action-by-Action Reference

| Service | Actions | Purpose | Customer-Side API Cost |
| --- | --- | --- | --- |
| **STS / EC2 (Discovery)** | `sts:GetCallerIdentity`, `ec2:DescribeRegions` | Verify active AWS account locally & list enabled regions | Control-plane read APIs (no added charge expected for typical accounts) |
| **EC2** | `ec2:DescribeInstances`, `ec2:DescribeAddresses`, `ec2:DescribeSecurityGroups` | Inspect instance state, IMDSv2, Elastic IPs, and firewall ingress rules | Control-plane read APIs (no added charge expected for typical accounts) |
| **VPC** | `ec2:DescribeVpcs`, `ec2:DescribeInternetGateways`, `ec2:DescribeNatGateways` | Inspect default VPC exposure, unattached IGWs, and NAT Gateways | Control-plane read APIs (no added charge expected for typical accounts) |
| **EBS** | `ec2:DescribeVolumes`, `ec2:DescribeSnapshots` | Inspect volume encryption, unattached volumes, and self-owned snapshots | Control-plane read APIs (no added charge expected for typical accounts) |
| **IAM** | `iam:ListRoles`, `iam:ListRolePolicies`, `iam:GetRolePolicy`, `iam:ListAttachedRolePolicies`, `iam:ListUsers`, `iam:GetLoginProfile`, `iam:ListMFADevices`, `iam:ListAccessKeys`, `iam:ListAttachedUserPolicies`, `iam:ListUserPolicies`, `iam:GetUserPolicy` | Inspect role/user policies, trusts, console login-profile presence (`GetLoginProfile` returns existence metadata only; never reads passwords), MFA status, and access key age (`AccessKeyId` values are read solely to identify keys >90 days old and are masked in reports; never reads secret access keys, session tokens, or IAM passwords) | Standard AWS IAM read APIs (no added charge expected under published IAM pricing) |
| **Lambda** | `lambda:ListFunctions` | Inspect runtimes and `LastModified` dates (never downloads code) | Control-plane read API (no added charge expected for typical accounts) |
| **RDS** | `rds:DescribeDBInstances` | Inspect public access, encryption, deletion protection, and backup retention | Control-plane read API (no added charge expected for typical accounts) |
| **DynamoDB** | `dynamodb:ListTables`, `dynamodb:DescribeTable` | Inspect encryption and empty provisioned tables (never reads items) | Control-plane read APIs (no added charge expected for typical accounts) |
| **CloudWatch** | `cloudwatch:DescribeAlarms`, `logs:DescribeLogGroups` | Inspect alarm state/actions and Log Group retention (never calls `GetMetricData` or reads logs) | Control-plane APIs (see [Cost Transparency](./COST_TRANSPARENCY.md) for CloudWatch 1M/mo Always-Free request pool footnote) |
| **CloudTrail** | `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus` | Inspect multi-region coverage, log validation, and active logging | Control-plane read APIs (no added charge expected for typical accounts) |
| **S3 (Optional Opt-In)** | `s3:ListAllMyBuckets`, `s3:GetBucketLocation`, `s3:GetBucketPolicyStatus`, `s3:GetBucketAcl`, `s3:GetEncryptionConfiguration`, `s3:GetBucketPublicAccessBlock` | Inspect bucket public policy, ACL, Block Public Access, and encryption config (**no `s3:ListBucket` or `s3:GetObject`**) | **Optional (`--include-s3-checks`):** S3 LIST (\$0.005/1,000) & GET (\$0.0004/1,000) outside 12-month S3 Free Tier |

## Generating the Exact Policy JSON via CLI

```bash
# 29 default read-only actions (optional S3 off — matches `scan` and `doctor` defaults)
aws-clarity policy --output aws-clarity-policy-default.json

# 35 actions (including 6 optional S3 metadata checks)
aws-clarity policy --include-s3-checks --output aws-clarity-policy-with-s3.json
```

## Important Permission & Scope Notes

- **Dedicated read-only role template:** Deploy [infra/aws-clarity-readonly-role.yaml](../infra/aws-clarity-readonly-role.yaml) in your own AWS account if you want a scoped, customer-owned read-only IAM role without granting cross-account trust to any third party.
- **Trusted principal (avoid account-root ARNs when possible):** Specify an **exact IAM role ARN or IAM user ARN** for `TrustedPrincipalArn`. Although account-root ARNs (`arn:aws:iam::<ACCOUNT_ID>:root`) remain accepted for backward compatibility, AWS IAM treats an account-root ARN as delegating trust to the **entire AWS account** (not just the root user), allowing any IAM principal in that account whose identity-based policies allow `sts:AssumeRole` to assume the role. AWS IAM does not block root delegation.
- **`ExternalId` guidance:** `ExternalId` is **not** a password or secret—AWS defines `sts:ExternalId` as a confused-deputy mitigation mechanism for cross-account third-party delegation where a shared principal assumes roles across multiple accounts. It is **optional** in `infra/aws-clarity-readonly-role.yaml` and generally unnecessary for same-account local assumption using an exact trusted principal (the local-first CLI does not run from a shared central AWS account). If your target role's trust policy requires `sts:ExternalId`, supply it explicitly via `--external-id` (or `external_id` in `~/.aws/config`); the local CLI never silently substitutes a shared default `ExternalId`.
- **Customer MFA-protected roles:** Customer MFA is only required if configured in your own role's trust policy. For a role without an MFA trust requirement, use `--profile <source> --role-arn <RoleArn>` (with `--external-id` only when required by the target trust policy). For a role that requires MFA (`aws:MultiFactorAuthPresent = true`), configure an AWS CLI shared-config role profile in `~/.aws/config` containing `source_profile`, `role_arn`, `mfa_serial`, `duration_seconds`, and optional `external_id = your-customer-specific-external-id` (include `external_id` when the target trust policy requires `sts:ExternalId`; it works alongside `mfa_serial` and is not a password or secret), then run `aws-clarity scan --profile <mfa-role-profile>` **without** `--role-arn` (combining both would trigger a second, conflicting role assumption, and passing CLI `--external-id` without `--role-arn` is rejected with a validation error pointing to `~/.aws/config`). The AWS SDK handles the MFA prompt with masked input.
- **Supported AWS partition (commercial AWS only):** AWS Clarity currently supports the **standard commercial AWS partition (`aws`, `arn:aws:...`) only** across commercial AWS regions. AWS GovCloud (`aws-us-gov`), AWS China (`aws-cn`), and isolated partitions (`aws-iso`, `aws-eusc`) are not supported in this release and are rejected with a clear error before scanning.
- **Role names do not prove permissions:** A role is not safe merely because its name contains `ReadOnly`. AWS Clarity does **not** evaluate your identity's full effective IAM permissions (SCPs, permission boundaries, and attached policies determine real access).
- **What IAM checks cannot inspect:** Because AWS Clarity deliberately keeps IAM permissions minimal, it does **not** request `iam:GetPolicyVersion`, `iam:ListGroupsForUser`, or `organizations:*`. As a result, IAM checks cannot inspect customer-managed policy documents, IAM permission boundaries, or permissions inherited through IAM groups.
