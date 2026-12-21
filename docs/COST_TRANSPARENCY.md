# Cost Transparency (Hosting & Customer AWS Accounts)

AWS Clarity has a **\$0 subscription fee** for users (free, open-source MIT software with no paid AI and no hosted backend database). Actual operating costs are split cleanly between **owner-operated static website hosting** and **customer-side local AWS scanning**. Both sides are documented transparently below.

---

## 1. Canonical Environments & Website Hosting (Owner-Operated)

Because scanning runs locally via the Python CLI and report viewing runs 100% in the browser, AWS Clarity requires **only static file hosting** (~390 KB built bundle).

- **Canonical production website (deployed static dashboard):** https://dmydkbmdw1lzr.cloudfront.net (hosted by the project owner on AWS CloudFront + private S3 with Origin Access Control and HTTP response security headers)
- **GitHub source repository:** https://github.com/DavidDanso/aws-clarity
- **Local development server (Vite):** `cd frontend && npm run dev` (runs strictly on `localhost` for development/testing)

### Owner-Operated Static Hosting Comparison

| Static Host | Role | Published Free Tier / Plan Limits *(verified 2026-12-02)* | Automatic Paid Overage? | Operational Notes |
| --- | --- | --- | --- | --- |
| **AWS CloudFront + S3** | **Current canonical production host** (`https://dmydkbmdw1lzr.cloudfront.net`) | CloudFront Always-Free tier: **1 TB** data transfer out + **10M** HTTP/HTTPS requests + **2M** CloudFront Function invocations per month; S3 origin-to-CloudFront transfer is free. S3 Free Tier (5 GB storage, 20,000 GET, 2,000 PUT requests/month) applies only to eligible accounts under AWS Free Tier terms. | **Yes** (billed to the project owner's AWS account for S3 storage/requests outside Free Tier and any CloudFront usage above free allowances) | Enforces HTTP security headers (`Content-Security-Policy` with `connect-src 'none'` and `frame-ancestors 'none'`, HSTS, etc.) via `aws_cloudfront_response_headers_policy`. Customers are **never** billed for visiting the dashboard. |
| **GitHub Pages** | Optional self-hosting alternative | Public repo static hosting: **1 GB** published site size limit; soft limits of **100 GB/month** bandwidth and **10 builds/hour** (custom GitHub Actions deployments are not subject to the 10 builds/hour soft limit; 10-minute deployment timeout). | **No** (no credit card required for public repos; subject to rate limiting / HTTP 429 if quotas are exceeded) | Does not support custom HTTP response headers (relies on HTML `<meta>` CSP). |
| **Cloudflare Pages (Free)** | Optional self-hosting alternative | **Unlimited** static asset requests and bandwidth; **500 builds/month** (1 concurrent build, 20-minute timeout); **25 MiB** max single file size; 20,000 max files per site. | **No** (static asset tier stays free unless paid add-ons are enabled) | Supports custom HTTP response headers (`Content-Security-Policy`, HSTS, etc.). |

> **Honest hosting cost qualification:** Hosting cost is **not** guaranteed to remain permanently \$0. The canonical production website runs on AWS CloudFront + S3 in the project owner's AWS account, where S3 storage/requests outside Free Tier or CloudFront traffic exceeding monthly free allowances incur AWS charges to the project owner. Any third-party provider can also update pricing or free-tier terms, enforce soft bandwidth caps, or rate-limit traffic. Optional extras such as a custom domain name carry registrar fees paid by the project owner.

---

## 2. Customer-Side Local Requirements & AWS API Pricing Audit

Users need only a workstation with Python 3.10+, AWS CLI v2, and their existing authorized AWS CLI / IAM Identity Center setup. AWS Clarity never creates billable resources in customer AWS accounts and never calls paid AWS security/billing APIs (Cost Explorer, GuardDuty, AWS Config, Security Hub).

### Default Scan (9 Services — Control-Plane Read APIs)

The default `aws-clarity scan` runs **29 AWS control-plane read actions** that are **not expected to add incremental AWS API request charges for typical accounts** (actual costs depend on your account usage, AWS pricing, and applicable free allowances):
- `sts:GetCallerIdentity` *(plus `sts:AssumeRole` only when `--role-arn` is explicitly passed)*
- `ec2:DescribeRegions`, `DescribeInstances`, `DescribeAddresses`, `DescribeSecurityGroups`, `DescribeVpcs`, `DescribeInternetGateways`, `DescribeNatGateways`, `DescribeVolumes`, `DescribeSnapshots`
- `iam:ListRoles`, `ListRolePolicies`, `GetRolePolicy`, `ListAttachedRolePolicies`, `ListUsers`, `GetLoginProfile`, `ListMFADevices`, `ListAccessKeys`, `ListAttachedUserPolicies`, `ListUserPolicies`, `GetUserPolicy` *(standard AWS IAM core APIs are provided at no additional charge under published AWS IAM pricing — verified 2026-12-21)*
- `lambda:ListFunctions`
- `rds:DescribeDBInstances`
- `dynamodb:ListTables`, `DescribeTable`
- `cloudwatch:DescribeAlarms`, `logs:DescribeLogGroups` *(CloudWatch's published API pricing bills `GetMetricData`/`GetInsightRuleReport` and `GetMetricStatistics`/`ListMetrics` beyond 1,000,000 Always-Free requests/month; AWS Clarity never calls those APIs. Even if `DescribeAlarms` were conservatively pooled under CloudWatch's 1,000,000 monthly Always-Free API request allowance, a 32-region scan uses 32 requests — \$0.00 under normal usage, or ~\$0.00032 only for very high-volume enterprise accounts already exceeding 1,000,000 CloudWatch API requests/month.)*
- `cloudtrail:DescribeTrails`, `GetTrailStatus`

*(Note: AWS can change service pricing at any time; verify current AWS pricing documentation if running at large enterprise scale.)*

### Optional Opt-In Checks (S3)

AWS S3 standard list pricing *(verified 2026-12-02)* bills S3 Standard `LIST`/`PUT`/`COPY`/`POST` requests at **\$0.005 per 1,000 requests** and `GET`/`SELECT` requests at **\$0.0004 per 1,000 requests** outside applicable AWS Free Tier allowances:
- **`s3:ListBucket` (`ListObjectsV2`) & `S3-001` (empty bucket):** **Permanently removed** to avoid per-bucket object-listing charges.
- **`s3:GetBucketVersioning`:** **Removed** because no rule required it.
- **Remaining S3 checks (`S3-002`–`S3-005`):** Make `1 ListAllMyBuckets` (LIST) + `5 GetBucket*` (GET) calls per bucket (roughly \$0.00004 per scan for 20 buckets outside Free Tier).
  - **Skipped by default** (`SKIPPED_OPTIONAL` — never marked `HEALTHY` or `PASSED`).
  - Requires explicit `--include-s3-checks` flag **plus** interactive confirmation (`[y/N]`) or `--confirm-s3-request-costs`.

---

## 3. Pricing Sources (Verified 2026-12-20)

- **AWS IAM Pricing / FAQs (No Additional Charge for Standard IAM APIs including `GetLoginProfile`):** https://aws.amazon.com/iam/faqs/
- **Amazon CloudWatch Pricing (API Requests & 1,000,000 Always-Free Tier):** https://aws.amazon.com/cloudwatch/pricing/
- **Amazon CloudFront Pricing (Always-Free Tier & Pay-As-You-Go):** https://aws.amazon.com/cloudfront/pricing/
- **Amazon S3 Pricing (Standard Requests & Free Tier):** https://aws.amazon.com/s3/pricing/
- **GitHub Pages Usage Limits:** https://docs.github.com/en/pages/getting-started-with-github-pages/github-pages-limits
- **Cloudflare Pages Platform Limits:** https://developers.cloudflare.com/pages/platform/limits/
