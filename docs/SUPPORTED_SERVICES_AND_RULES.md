# Supported Services, Resource Types & Assessment Rules (v1)

AWS Clarity v1 intentionally focuses on **10 core AWS services**, **17 resource types**, and **43 deterministic rules** (plus the `CT-000` account-level CloudTrail advisory).

## Finding Categories, Severity Distribution & Status Model

- **Categories:** `Security Risk`, `Operational Concern`, `Potential Cost Waste`.
- **Rule Severity Breakdown (43 resource rules + 1 account-level advisory `CT-000`):**
  - **13 `CRITICAL`:** `SG-001`, `SG-002`, `SG-003`, `SG-004`, `S3-002`, `S3-003`, `IAM-001`, `IAM-003`, `IAM-005`, `IAM-009`, `IAM-011`, `RDS-001`, `CT-001` (plus account-level `CT-000` when scanning all enabled regions cleanly with 0 trails).
  - **20 `WARNING`:** `EC2-002`, `VPC-001`, `NAT-001`, `S3-005`, `IAM-002`, `IAM-004`, `IAM-006`, `IAM-007`, `IAM-008`, `IAM-010`, `LAM-002`, `RDS-002`, `RDS-003`, `RDS-004`, `DDB-001`, `EBS-001`, `CW-001`, `CW-003`, `CT-002`, `CT-003`.
  - **3 `UNUSED`:** `EIP-001`, `IGW-001`, `EBS-002`.
  - **7 `INFO`:** `EC2-001`, `NAT-002`, `S3-004`, `LAM-001`, `DDB-002`, `SNAP-001`, `CW-002`.
- **Resource Statuses:** `CRITICAL`, `WARNING`, `UNUSED`, `HEALTHY`, `INCOMPLETE` (no `NOT_ASSESSED` status).
- **Informational Observations (`INFO`):** Non-penalizing (`0` score deduction) review notes for configurations that are often legitimate (`NAT-002`, `LAM-001`, `SNAP-001`, `CW-002`, `EC2-001`, `DDB-002`, and `S3-004` default encryption verification). Resources with only `INFO` notes remain `HEALTHY` if all mandatory checks passed.
- **Coverage & Check Statuses:** `COMPLETE`, `INCOMPLETE`, `SKIPPED_OPTIONAL` (optional S3 checks not enabled; never counted as healthy or passed), `No Resources` (collection succeeded with 0 resources of that type), and `Check Failed` (collection or rule evaluation failed due to missing permissions, unreachable region, or missing evidence).

## 10-Service Coverage Matrix

| # | Service | Default / Optional | Resource Types | Rules |
| --- | --- | --- | --- | --- |
| 1 | **EC2** | Default (Control-plane read APIs*) | EC2 Instances, Elastic IPs, Security Groups | `SG-001`–`SG-004`, `EC2-001` (`INFO`), `EC2-002`, `EIP-001` |
| 2 | **VPC** | Default (Control-plane read APIs*) | VPCs, Internet Gateways, NAT Gateways | `VPC-001` (empty default VPCs pass; marks `CHECK_FAILED` if EC2/RDS discovery fails), `IGW-001`, `NAT-001`, `NAT-002` (`INFO`) |
| 3 | **S3** | **Optional (`--include-s3-checks`)** | S3 Buckets | `S3-002`, `S3-003`, `S3-004` (`INFO`), `S3-005` (`S3-001` removed to avoid `ListObjectsV2` charges) |
| 4 | **IAM** | Default (Control-plane read APIs*) | IAM Roles, IAM Users | `IAM-001`–`IAM-011` (context-aware: excludes read-only `Describe/List/Get` & service-linked roles; checks restrictive conditions) |
| 5 | **Lambda** | Default (Control-plane read APIs*) | Lambda Functions | `LAM-001` (`INFO`, >90d unmodified), `LAM-002` (deprecated runtime) |
| 6 | **RDS** | Default (Control-plane read APIs*) | RDS DB Instances | `RDS-001`–`RDS-004` (public access, encryption, deletion protection, automated backups) |
| 7 | **DynamoDB** | Default (Control-plane read APIs*) | DynamoDB Tables | `DDB-001` (AWS-owned default encryption passes), `DDB-002` (`INFO`, empty provisioned table) |
| 8 | **EBS** | Default (Control-plane read APIs*) | EBS Volumes, EBS Snapshots | `EBS-001`, `EBS-002`, `SNAP-001` (`INFO`, snapshot without original volume) |
| 9 | **CloudWatch** | Default (Control-plane read APIs*) | CloudWatch Metric Alarms, CloudWatch Log Groups | `CW-001`, `CW-002` (`INFO`, `INSUFFICIENT_DATA`), `CW-003` (Never Expire). **Metric alarms:** assessed; **composite alarms:** not assessed; **log alarms:** not assessed. |
| 10 | **CloudTrail** | Default (Control-plane read APIs*) | CloudTrail Trails | `CT-001`–`CT-003` + `CT-000` missing-trail advisory (all-regions scans only; verify Organization trails / CloudTrail Lake separately) |

*\*Default scans use read-only control-plane APIs that are not expected to add request charges for typical accounts; actual AWS costs depend on account usage, AWS pricing, and applicable free allowances (see [docs/COST_TRANSPARENCY.md](./COST_TRANSPARENCY.md)).*

## Health Score Formula

```text
Score = max(0, 100 - [10 * Critical + 4 * Warnings + 1 * Unused])
```

- `INFO` observations deduct **0 points**.
- Account-level `CRITICAL` advisories (such as `CT-000` when scanning all enabled regions cleanly with 0 trails) are included in Critical deductions so an unlogged account is not scored `100/100`.
- If **any** mandatory service, region, or resource check is `INCOMPLETE`, the numeric score is withheld and the UI displays: `"Health score unavailable — assessment incomplete."`
- The score describes **only AWS Clarity's supported v1 checks and available evidence**—it is an operational visibility metric, never a security certification or guarantee that the entire AWS account is secure.

## Known Limitations (v1)

- **Commercial AWS partition only:** AWS Clarity v1 supports the **standard commercial AWS partition (`aws`) only** across commercial AWS regions. AWS GovCloud (`aws-us-gov`), AWS China (`aws-cn`), and isolated partitions are not supported in this release.
- **Supported services & resource types:** Covers only the **10 AWS services** and **17 resource types** listed above (43 resource rules + `CT-000`).
- **Unsupported AWS services:** Does **not** inspect EKS, ECS, KMS, Route 53, CloudFront, API Gateway, SQS, SNS, Secrets Manager, ElastiCache, or any AWS service outside the 10 listed above.
- **IAM policy document & boundary limits:** IAM rules (`IAM-001`–`IAM-011`) inspect attached AWS-managed policy ARNs and inline policy documents, but **cannot** inspect customer-managed policy document bodies (`iam:GetPolicyVersion` is intentionally not requested) and **cannot** evaluate IAM permission boundaries or AWS Organizations SCPs.
- **IAM group inheritance:** IAM user rules do **not** detect permissions inherited through IAM groups (`iam:ListGroupsForUser` / `iam:ListGroupPolicies` are not requested).
- **Account-level S3 Public Access Block:** S3 rules inspect bucket-level Public Access Block (`s3:GetBucketPublicAccessBlock`) and cannot detect account-level S3 Public Access Block overrides (`s3control:GetPublicAccessBlock`).
- **CloudWatch alarm type coverage:** The CloudWatch collector calls `DescribeAlarms` without supplying `AlarmTypes` and parses `MetricAlarms` returned by default:
  - **Metric alarms:** assessed (`CW-001`, `CW-002`).
  - **Composite alarms:** not assessed (not returned by `DescribeAlarms` when `AlarmTypes` is omitted).
  - **Log alarms:** not assessed.
- **CloudTrail Organizations & CloudTrail Lake:** CloudTrail checks discover both local and shadow multi-region trails via `cloudtrail:DescribeTrails(includeShadowTrails=True)` (deduplicated by ARN, preferring each trail's `HomeRegion`) and check logging status via `cloudtrail:GetTrailStatus` using the full `TrailARN` within the selected-region scope (never querying regions excluded by `--regions`). If a trail's status cannot be established within the selected scope (for example, `TrailNotFoundException` on a shadow replica when its `HomeRegion` was excluded), `CT-001` is reported as `UNVERIFIED`—never falsely marked `HEALTHY` or `PASSED`, marking the trail and CloudTrail service `INCOMPLETE` and withholding the health score—while keeping it distinct from genuine permission or API failures (`CHECK_FAILED`). When discovery is incomplete or scoped via `--regions`, AWS Clarity emits a non-penalizing `INFO` advisory instead of an account-wide `CRITICAL` `CT-000` claim. Checks do **not** detect AWS Organizations management-account trails covering a member account or CloudTrail Lake Event Data Stores—verify those separately before acting on `CT-000`.
- **Regional timeout limits:** Local scans enforce a deterministic region-scaled time budget (`max(90, min(180, 30 + 4.5 × N))` seconds — a 90-second minimum for small region counts scaling up to 180 seconds for large multi-region scans, e.g., 174 seconds for 32 regions) with a 12-worker regional concurrency cap and fair round-robin scheduling across regions. If a large account or slow/unreachable region exceeds the timeout, coverage is marked `INCOMPLETE` and the health score is withheld; scope scans with `--regions us-east-1,eu-west-1` as needed.
- **Heuristic `INFO` findings:** `EC2-001`, `NAT-002`, `S3-004`, `LAM-001`, `DDB-002`, `SNAP-001`, and `CW-002` are non-penalizing (`0` score impact) review notes for configurations that are frequently legitimate.
- **Optional S3 request charges:** Default scans skip S3 (`SKIPPED_OPTIONAL`) to avoid optional S3 request charges; actual AWS API costs depend on account usage, AWS pricing, and applicable free allowances (see [docs/COST_TRANSPARENCY.md](./COST_TRANSPARENCY.md)). Opting in with `--include-s3-checks` calls `s3:ListAllMyBuckets` plus 5 `GetBucket*` APIs per bucket, which may incur small AWS S3 LIST/GET request charges outside the 12-month S3 Free Tier.
- **No AWS cost estimation or automatic remediation:** Does not call AWS Cost Explorer or modify AWS resources. All remediation is manual.
- **What the health score does not mean:** The numeric score summarizes only AWS Clarity's supported v1 rules and available evidence—it is never a security certification, compliance audit, or guarantee that an AWS account is secure.

### Security Assurance and Limitations

AWS Clarity has undergone extensive project-maintainer-led security hardening, automated testing, and release verification. However, it has **not** undergone an independent third-party penetration test or received a formal security certification.

AWS Clarity provides visibility and assessment of supported AWS configurations. It does not guarantee that an AWS account is secure, replace AWS security services, or substitute for an independent professional security assessment. Users should independently validate important findings and carefully review remediation guidance before making changes to their AWS environments.
