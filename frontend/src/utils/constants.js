export const SUPPORTED_SERVICES = [
  "EC2",
  "VPC",
  "S3",
  "IAM",
  "Lambda",
  "RDS",
  "DynamoDB",
  "EBS",
  "CloudWatch",
  "CloudTrail",
];

export const RESOURCE_COLLECTION_KEYS = [
  "ec2_instances",
  "elastic_ips",
  "security_groups",
  "vpcs",
  "internet_gateways",
  "nat_gateways",
  "s3_buckets",
  "iam_roles",
  "iam_users",
  "lambda_functions",
  "rds_instances",
  "dynamodb_tables",
  "ebs_volumes",
  "snapshots",
  "cloudwatch_alarms",
  "cloudwatch_log_groups",
  "cloudtrail_trails",
];

export const RESOURCE_TYPE_LABELS = {
  ec2_instance: "EC2 Instance",
  elastic_ip: "Elastic IP",
  security_group: "Security Group",
  vpc: "VPC",
  internet_gateway: "Internet Gateway",
  nat_gateway: "NAT Gateway",
  s3_bucket: "S3 Bucket",
  iam_role: "IAM Role",
  iam_user: "IAM User",
  lambda_function: "Lambda Function",
  rds_instance: "RDS Database",
  dynamodb_table: "DynamoDB Table",
  ebs_volume: "EBS Volume",
  ebs_snapshot: "EBS Snapshot",
  cloudwatch_alarm: "CloudWatch Alarm",
  cloudwatch_log_group: "CloudWatch Log Group",
  cloudtrail_trail: "CloudTrail Trail",
};

export const RESOURCE_SERVICE_MAP = {
  ec2_instance: "EC2",
  elastic_ip: "EC2",
  security_group: "EC2",
  vpc: "VPC",
  internet_gateway: "VPC",
  nat_gateway: "VPC",
  s3_bucket: "S3",
  iam_role: "IAM",
  iam_user: "IAM",
  lambda_function: "Lambda",
  rds_instance: "RDS",
  dynamodb_table: "DynamoDB",
  ebs_volume: "EBS",
  ebs_snapshot: "EBS",
  cloudwatch_alarm: "CloudWatch",
  cloudwatch_log_group: "CloudWatch",
  cloudtrail_trail: "CloudTrail",
};

export const SERVICE_COVERAGE_MATRIX = [
  {
    service: "EC2",
    scope: "All enabled regions",
    resources: ["EC2 Instances", "Elastic IPs", "Security Groups"],
    checks: "Open all-traffic / SSH / RDP / database ports, IMDSv2 enforcement, stopped instances & unassociated Elastic IPs",
  },
  {
    service: "VPC",
    scope: "All enabled regions",
    resources: ["VPCs", "Internet Gateways", "NAT Gateways"],
    checks: "Public workloads in default VPC (empty default VPCs pass), unattached Internet Gateways, failed NAT Gateways & ongoing NAT cost review",
  },
  {
    service: "S3",
    scope: "Global (Optional — opt-in)",
    resources: ["S3 Buckets"],
    checks: "Optional opt-in checks: public bucket policies, public ACLs, Block Public Access & encryption verification (zero object listing)",
  },
  {
    service: "IAM",
    scope: "Global",
    resources: ["IAM Roles", "IAM Users"],
    checks: "Context-aware wildcard policies, admin managed policies, public & cross-account trusts, user MFA & long-lived access keys (>90d)",
  },
  {
    service: "Lambda",
    scope: "All enabled regions",
    resources: ["Lambda Functions"],
    checks: "Deprecated runtimes & informational review for functions unchanged >90 days",
  },
  {
    service: "RDS",
    scope: "All enabled regions",
    resources: ["RDS DB Instances"],
    checks: "Publicly accessible databases, encryption at rest, deletion protection & automated backup retention",
  },
  {
    service: "DynamoDB",
    scope: "All enabled regions",
    resources: ["DynamoDB Tables"],
    checks: "Encryption status (respecting AWS-owned default encryption) & empty provisioned-capacity tables",
  },
  {
    service: "EBS",
    scope: "All enabled regions",
    resources: ["EBS Volumes", "EBS Snapshots"],
    checks: "Unencrypted volumes, unattached volumes & informational review for snapshots without their original volume",
  },
  {
    service: "CloudWatch",
    scope: "All enabled regions",
    resources: ["CloudWatch Alarms", "CloudWatch Log Groups"],
    checks: "Disabled alarm actions, INSUFFICIENT_DATA informational review & Log Groups set to Never Expire",
  },
  {
    service: "CloudTrail",
    scope: "Home-region deduplicated",
    resources: ["CloudTrail Trails"],
    checks: "Active logging status, multi-region coverage, log file integrity validation & missing account trail advisory",
  },
];

// Default zero-request-charge AWS control-plane actions (9 services, 29 actions)
export const DEFAULT_ZERO_COST_IAM_ACTIONS = [
  "sts:GetCallerIdentity",
  "ec2:DescribeRegions",
  "ec2:DescribeInstances",
  "ec2:DescribeAddresses",
  "ec2:DescribeSecurityGroups",
  "ec2:DescribeVpcs",
  "ec2:DescribeInternetGateways",
  "ec2:DescribeNatGateways",
  "ec2:DescribeVolumes",
  "ec2:DescribeSnapshots",
  "iam:ListRoles",
  "iam:ListRolePolicies",
  "iam:GetRolePolicy",
  "iam:ListAttachedRolePolicies",
  "iam:ListUsers",
  "iam:GetLoginProfile",
  "iam:ListMFADevices",
  "iam:ListAccessKeys",
  "iam:ListAttachedUserPolicies",
  "iam:ListUserPolicies",
  "iam:GetUserPolicy",
  "lambda:ListFunctions",
  "rds:DescribeDBInstances",
  "dynamodb:ListTables",
  "dynamodb:DescribeTable",
  "cloudwatch:DescribeAlarms",
  "logs:DescribeLogGroups",
  "cloudtrail:DescribeTrails",
  "cloudtrail:GetTrailStatus",
];

// Optional S3 metadata actions (1 service, 6 actions — opt-in via --include-s3-checks)
export const OPTIONAL_S3_IAM_ACTIONS = [
  "s3:ListAllMyBuckets",
  "s3:GetBucketLocation",
  "s3:GetBucketPolicyStatus",
  "s3:GetBucketAcl",
  "s3:GetEncryptionConfiguration",
  "s3:GetBucketPublicAccessBlock",
];

// Single source of truth: exact 35 least-privilege read-only IAM actions (matches infra/aws-clarity-readonly-role.yaml & local_engine.py 1:1).
export const IAM_POLICY_ACTIONS = [
  "sts:GetCallerIdentity",
  "ec2:DescribeRegions",
  "ec2:DescribeInstances",
  "ec2:DescribeAddresses",
  "ec2:DescribeSecurityGroups",
  "ec2:DescribeVpcs",
  "ec2:DescribeInternetGateways",
  "ec2:DescribeNatGateways",
  "ec2:DescribeVolumes",
  "ec2:DescribeSnapshots",
  "s3:ListAllMyBuckets",
  "s3:GetBucketLocation",
  "s3:GetBucketPolicyStatus",
  "s3:GetBucketAcl",
  "s3:GetEncryptionConfiguration",
  "s3:GetBucketPublicAccessBlock",
  "iam:ListRoles",
  "iam:ListRolePolicies",
  "iam:GetRolePolicy",
  "iam:ListAttachedRolePolicies",
  "iam:ListUsers",
  "iam:GetLoginProfile",
  "iam:ListMFADevices",
  "iam:ListAccessKeys",
  "iam:ListAttachedUserPolicies",
  "iam:ListUserPolicies",
  "iam:GetUserPolicy",
  "lambda:ListFunctions",
  "rds:DescribeDBInstances",
  "dynamodb:ListTables",
  "dynamodb:DescribeTable",
  "cloudwatch:DescribeAlarms",
  "logs:DescribeLogGroups",
  "cloudtrail:DescribeTrails",
  "cloudtrail:GetTrailStatus",
];

// Plain-language explanation of every requested permission group (with API cost transparency)
export const PERMISSION_PREVIEW_GROUPS = [
  {
    service: "Account & Regions",
    optional: false,
    costNote: "Default AWS STS / EC2 control-plane calls (no added charge expected for typical accounts)",
    summary: "Confirms your active local AWS account identity and lists enabled AWS regions.",
    actions: ["sts:GetCallerIdentity", "ec2:DescribeRegions"],
  },
  {
    service: "EC2 & EBS",
    optional: false,
    costNote: "Default EC2 Describe* control-plane calls (no added charge expected for typical accounts)",
    summary: "Reads EC2 instance metadata (state, IMDSv2), Elastic IPs, Security Group firewall rules, EBS volumes, and self-owned snapshots.",
    actions: [
      "ec2:DescribeInstances",
      "ec2:DescribeAddresses",
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeVolumes",
      "ec2:DescribeSnapshots",
    ],
  },
  {
    service: "VPC",
    optional: false,
    costNote: "Default VPC Describe* control-plane calls (no added charge expected for typical accounts)",
    summary: "Reads VPCs, Internet Gateways, and NAT Gateways to check routing hygiene and ongoing NAT costs.",
    actions: ["ec2:DescribeVpcs", "ec2:DescribeInternetGateways", "ec2:DescribeNatGateways"],
  },
  {
    service: "S3 (Optional Opt-In Metadata)",
    optional: true,
    costNote: "Optional (--include-s3-checks): S3 LIST ($0.005/1k) & GET ($0.0004/1k) outside S3 Free Tier",
    summary: "Skipped by default. When enabled with explicit consent, reads bucket names, regions, public access blocks, policy/ACL exposure, and encryption config. Never lists or reads S3 objects (no s3:ListBucket or s3:GetObject).",
    actions: [
      "s3:ListAllMyBuckets",
      "s3:GetBucketLocation",
      "s3:GetBucketPolicyStatus",
      "s3:GetBucketAcl",
      "s3:GetEncryptionConfiguration",
      "s3:GetBucketPublicAccessBlock",
    ],
  },
  {
    service: "IAM",
    optional: false,
    costNote: "Default AWS IAM read calls (no added charge expected for typical accounts)",
    summary: "Lists roles, users, console login-profile presence, attached/inline policy documents, MFA device presence, and access key age (Access Key IDs are masked in reports; never reads secret access keys, session tokens, or IAM passwords).",
    actions: [
      "iam:ListRoles",
      "iam:ListRolePolicies",
      "iam:GetRolePolicy",
      "iam:ListAttachedRolePolicies",
      "iam:ListUsers",
      "iam:GetLoginProfile",
      "iam:ListMFADevices",
      "iam:ListAccessKeys",
      "iam:ListAttachedUserPolicies",
      "iam:ListUserPolicies",
      "iam:GetUserPolicy",
    ],
  },
  {
    service: "Lambda",
    optional: false,
    costNote: "Default Lambda control-plane call (no added charge expected for typical accounts)",
    summary: "Lists function configuration metadata (runtime, memory, timeout, last modified). Never downloads Lambda source code.",
    actions: ["lambda:ListFunctions"],
  },
  {
    service: "RDS",
    optional: false,
    costNote: "Default RDS Describe* control-plane call (no added charge expected for typical accounts)",
    summary: "Reads RDS DB instance configuration (public access, encryption, deletion protection, backup retention). Never connects to or queries database rows.",
    actions: ["rds:DescribeDBInstances"],
  },
  {
    service: "DynamoDB",
    optional: false,
    costNote: "Default DynamoDB control-plane calls (never reads items; no added charge expected for typical accounts)",
    summary: "Lists table names and reads table metadata (billing mode, encryption status, approximate item count). Never reads table items.",
    actions: ["dynamodb:ListTables", "dynamodb:DescribeTable"],
  },
  {
    service: "CloudWatch",
    optional: false,
    costNote: "Default DescribeAlarms / DescribeLogGroups calls (never calls GetMetricData; see Cost Transparency for 1M/mo Always-Free pool)",
    summary: "Reads alarm state/actions and Log Group retention settings. Never reads CloudWatch log events.",
    actions: ["cloudwatch:DescribeAlarms", "logs:DescribeLogGroups"],
  },
  {
    service: "CloudTrail",
    optional: false,
    costNote: "Default CloudTrail control-plane calls (no added charge expected for typical accounts)",
    summary: "Checks trail configuration (multi-region, log validation) and whether logging is active.",
    actions: ["cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus"],
  },
];

export const IAM_POLICY_DEFAULT_JSON = JSON.stringify(
  {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "AWSClarityLocalZeroRequestCostReadOnly",
        Effect: "Allow",
        Action: DEFAULT_ZERO_COST_IAM_ACTIONS,
        Resource: "*",
      },
    ],
  },
  null,
  2
);

export const IAM_POLICY_JSON = JSON.stringify(
  {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "AWSClarityLocalReadOnlyMetadata",
        Effect: "Allow",
        Action: IAM_POLICY_ACTIONS,
        Resource: "*",
      },
    ],
  },
  null,
  2
);

export const STATUS_BADGE = {
  CRITICAL:   "bg-red-500/15 text-red-400 border-red-500/30",
  WARNING:    "bg-amber-500/15 text-amber-400 border-amber-500/30",
  UNUSED:     "bg-sky-500/15 text-sky-300 border-sky-500/30",
  INFO:       "bg-slate-500/15 text-slate-300 border-slate-500/30",
  HEALTHY:    "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
  INCOMPLETE: "bg-orange-500/15 text-orange-300 border-orange-500/30",
};

export const STATUS_COLOR = {
  CRITICAL:   "text-red-400",
  WARNING:    "text-amber-400",
  UNUSED:     "text-sky-300",
  INFO:       "text-slate-300",
  HEALTHY:    "text-emerald-400",
  INCOMPLETE: "text-orange-300",
};

// Standardized 3 finding categories (with backwards-compatible aliases for cached scans)
export const CATEGORY_BADGE = {
  "Security Risk":        "bg-rose-500/10 text-rose-300 border-rose-500/20",
  "Operational Concern":  "bg-indigo-500/10 text-indigo-300 border-indigo-500/20",
  "Potential Cost Waste": "bg-amber-500/10 text-amber-300 border-amber-500/20",
  // Legacy aliases for any pre-upgrade cached scan data
  Security:               "bg-rose-500/10 text-rose-300 border-rose-500/20",
  "Cost Risk":            "bg-amber-500/10 text-amber-300 border-amber-500/20",
  Unused:                 "bg-amber-500/10 text-amber-300 border-amber-500/20",
  Reliability:            "bg-indigo-500/10 text-indigo-300 border-indigo-500/20",
  Hygiene:                "bg-indigo-500/10 text-indigo-300 border-indigo-500/20",
};
