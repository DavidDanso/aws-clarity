import base64
import concurrent.futures
import datetime
from decimal import Decimal
import gzip
import hashlib
import ipaddress
import json
import os
import re
import socket
import threading
import time
from urllib.parse import urlsplit
import uuid
import boto3
from botocore.exceptions import ClientError

from utils import (
    CachedSession,
    SCAN_BOTO_CONFIG,
    assume_role,
    build_isolated_session,
    generate_scan_token,
    redact_credential_strings,
    validate_external_id,
    validate_role_arn,
    verify_scan_token,
)
from exceptions import InvalidRoleARNError, AssumeRoleError, PermissionDeniedError, ScannerError
from scanner import (
    ec2,
    ebs,
    snapshots,
    elastic_ip,
    security_group,
    vpcs,
    internet_gateways,
    nat_gateways,
    s3,
    rds,
    dynamodb_tables,
    lambda_functions,
    iam,
    cloudwatch,
    cloudtrail,
)
from scanner.misconfig import (
    SERVICE_COVERAGE_MATRIX,
    evaluate,
    get_rules_catalog,
)

# Default AWS regions enabled in standard accounts (fallback only if ec2:DescribeRegions is denied)
DEFAULT_ENABLED_REGIONS = [
    "us-east-1", "us-east-2", "us-west-1", "us-west-2",
    "eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-north-1",
    "ap-south-1", "ap-southeast-1", "ap-southeast-2", "ap-northeast-1",
    "ap-northeast-2", "ap-northeast-3",
    "ca-central-1", "sa-east-1",
]

TABLE_NAME = os.environ.get("SCAN_TABLE_NAME", "aws-clarity-scans")
_AWS_REGION = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1"
_dynamodb = None
_lambda_client = None

MAX_ENCODED_RESULT_BYTES = 350_000
SCAN_ID_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)


def _get_table():
    global _dynamodb
    if _dynamodb is None:
        _dynamodb = boto3.resource("dynamodb", region_name=_AWS_REGION)
    return _dynamodb.Table(TABLE_NAME)


def _get_lambda_client():
    global _lambda_client
    if _lambda_client is None:
        from botocore.config import Config
        _lambda_client = boto3.client(
            "lambda",
            region_name=_AWS_REGION,
            config=Config(connect_timeout=2, read_timeout=24, max_pool_connections=16, retries={"max_attempts": 1}),
        )
    return _lambda_client


# Representative single-operation probes for legacy hosted status reporting;
# `local_engine.run_doctor()` executes the full action-by-action audit matrix instead.
CORE_PERMISSIONS = {
    "EC2": {
        "service": "EC2",
        "action": "ec2:DescribeInstances",
        "capability": "Enabled-region discovery, EC2 instances, Elastic IPs, and Security Groups",
        "test": lambda session: session.client("ec2", region_name="us-east-1", config=SCAN_BOTO_CONFIG).describe_instances(MaxResults=5),
    },
    "VPC": {
        "service": "VPC",
        "action": "ec2:DescribeVpcs",
        "capability": "VPCs, Internet Gateways, and NAT Gateways",
        "test": lambda session: session.client("ec2", region_name="us-east-1", config=SCAN_BOTO_CONFIG).describe_vpcs(MaxResults=5),
    },
    "S3": {
        "service": "S3",
        "action": "s3:ListAllMyBuckets",
        "capability": "Global S3 bucket discovery, public exposure, and encryption checks",
        "test": lambda session: session.client("s3", config=SCAN_BOTO_CONFIG).list_buckets(),
    },
    "IAM": {
        "service": "IAM",
        "action": "iam:ListRoles",
        "capability": "IAM roles, users, MFA, access keys, policies, and trust relationships",
        "test": lambda session: session.client("iam", config=SCAN_BOTO_CONFIG).list_roles(MaxItems=1),
    },
    "Lambda": {
        "service": "Lambda",
        "action": "lambda:ListFunctions",
        "capability": "Serverless functions, runtimes, and staleness checks",
        "test": lambda session: session.client("lambda", region_name="us-east-1", config=SCAN_BOTO_CONFIG).list_functions(MaxItems=1),
    },
    "RDS": {
        "service": "RDS",
        "action": "rds:DescribeDBInstances",
        "capability": "RDS databases, public exposure, encryption, deletion protection, and backups",
        "test": lambda session: session.client("rds", region_name="us-east-1", config=SCAN_BOTO_CONFIG).describe_db_instances(MaxRecords=20),
    },
    "DynamoDB": {
        "service": "DynamoDB",
        "action": "dynamodb:ListTables",
        "capability": "DynamoDB tables, encryption, and empty provisioned capacity detection",
        "test": lambda session: session.client("dynamodb", region_name="us-east-1", config=SCAN_BOTO_CONFIG).list_tables(Limit=1),
    },
    "EBS": {
        "service": "EBS",
        "action": "ec2:DescribeVolumes",
        "capability": "EBS volume encryption, unattached volumes, and orphaned snapshots",
        "test": lambda session: session.client("ec2", region_name="us-east-1", config=SCAN_BOTO_CONFIG).describe_volumes(MaxResults=5),
    },
    "CloudWatch": {
        "service": "CloudWatch",
        "action": "cloudwatch:DescribeAlarms",
        "capability": "CloudWatch alarms and Log Group retention policies",
        "test": lambda session: session.client("cloudwatch", region_name="us-east-1", config=SCAN_BOTO_CONFIG).describe_alarms(MaxRecords=1),
    },
    "CloudTrail": {
        "service": "CloudTrail",
        "action": "cloudtrail:DescribeTrails",
        "capability": "CloudTrail audit logging, multi-region coverage, and log validation",
        "test": lambda session: session.client("cloudtrail", region_name="us-east-1", config=SCAN_BOTO_CONFIG).describe_trails(includeShadowTrails=False),
    },
}

SCANNER_METADATA = {
    "ec2_instances": {"service": "EC2", "label": "EC2 Instances", "permission": "ec2:DescribeInstances", "capability": "Virtual machines & IMDSv2"},
    "elastic_ips": {"service": "EC2", "label": "Elastic IPs", "permission": "ec2:DescribeAddresses", "capability": "Idle public IPv4 addresses"},
    "security_groups": {"service": "EC2", "label": "Security Groups", "permission": "ec2:DescribeSecurityGroups", "capability": "Firewall ingress exposure"},
    "vpcs": {"service": "VPC", "label": "VPCs", "permission": "ec2:DescribeVpcs", "capability": "Virtual private clouds"},
    "internet_gateways": {"service": "VPC", "label": "Internet Gateways", "permission": "ec2:DescribeInternetGateways", "capability": "VPC internet gateways"},
    "nat_gateways": {"service": "VPC", "label": "NAT Gateways", "permission": "ec2:DescribeNatGateways", "capability": "Outbound routing & ongoing spend risk"},
    "s3_buckets": {"service": "S3", "label": "S3 Buckets", "permission": "s3:ListAllMyBuckets, s3:GetBucketLocation, s3:GetBucketPolicyStatus, s3:GetBucketAcl, s3:GetEncryptionConfiguration, s3:GetBucketPublicAccessBlock", "capability": "S3 buckets & public exposure"},
    "iam_roles": {"service": "IAM", "label": "IAM Roles", "permission": "iam:ListRoles, iam:ListRolePolicies, iam:GetRolePolicy, iam:ListAttachedRolePolicies", "capability": "IAM roles, policies & trust relationships"},
    "iam_users": {"service": "IAM", "label": "IAM Users", "permission": "iam:ListUsers, iam:GetLoginProfile, iam:ListMFADevices, iam:ListAccessKeys, iam:ListAttachedUserPolicies, iam:ListUserPolicies, iam:GetUserPolicy", "capability": "IAM users, console login profiles, MFA & access key age"},
    "lambda_functions": {"service": "Lambda", "label": "Lambda Functions", "permission": "lambda:ListFunctions", "capability": "Serverless functions & runtimes"},
    "rds_instances": {"service": "RDS", "label": "RDS Databases", "permission": "rds:DescribeDBInstances", "capability": "Relational databases"},
    "dynamodb_tables": {"service": "DynamoDB", "label": "DynamoDB Tables", "permission": "dynamodb:ListTables, dynamodb:DescribeTable", "capability": "NoSQL tables & provisioned capacity"},
    "ebs_volumes": {"service": "EBS", "label": "EBS Volumes", "permission": "ec2:DescribeVolumes", "capability": "Block storage encryption & idle volumes"},
    "snapshots": {"service": "EBS", "label": "EBS Snapshots", "permission": "ec2:DescribeSnapshots", "capability": "Orphaned volume backups"},
    "cloudwatch_alarms": {"service": "CloudWatch", "label": "CloudWatch Alarms", "permission": "cloudwatch:DescribeAlarms", "capability": "Alarm actions & INSUFFICIENT_DATA state"},
    "cloudwatch_log_groups": {"service": "CloudWatch", "label": "CloudWatch Log Groups", "permission": "logs:DescribeLogGroups", "capability": "Log group retention & storage growth"},
    "cloudtrail_trails": {"service": "CloudTrail", "label": "CloudTrail Trails", "permission": "cloudtrail:DescribeTrails, cloudtrail:GetTrailStatus", "capability": "Audit trail logging & multi-region coverage"},
}

OUT_OF_SCOPE_DISCLOSURES = [
    {"service": "AWS Cost Explorer & Billing APIs", "reason": "Deliberately excluded to avoid paid API requests ($0.01/request in AWS). AWS Clarity detects idle and wasteful resources from read-only configuration metadata."},
    {"service": "Paid AWS Security Services (GuardDuty / Config / Security Hub)", "reason": "Excluded so scanning never relies on or triggers paid AWS services."},
    {"service": "Other AWS Services Beyond the 10 Supported v1 Services", "reason": "v1 intentionally focuses on EC2, VPC, S3, IAM, Lambda, RDS, DynamoDB, EBS, CloudWatch, and CloudTrail for complete, accurate inventory."},
    {"service": "Customer Data Contents", "reason": "AWS Clarity never reads S3 object contents, RDS/DynamoDB rows, Lambda source code, or CloudWatch log events."},
]


def discover_enabled_regions(session) -> tuple[list[str], dict]:
    """Discover all enabled AWS regions in the connected account via ec2:DescribeRegions."""
    try:
        ec2_client = session.client("ec2", region_name="us-east-1", config=SCAN_BOTO_CONFIG)
        response = ec2_client.describe_regions(
            AllRegions=False,
            Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}],
        )
        regions = sorted(
            r["RegionName"]
            for r in response.get("Regions", [])
            if r.get("RegionName")
        )
        if regions:
            return regions, {"mode": "auto_discovered", "status": "COMPLETE", "count": len(regions)}
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "ClientError")
        return list(DEFAULT_ENABLED_REGIONS), {
            "mode": "fallback_default_regions",
            "status": "INCOMPLETE",
            "error_code": code,
            "reason": f"ec2:DescribeRegions failed ({code}); fell back to {len(DEFAULT_ENABLED_REGIONS)} default AWS regions. Opt-in regions may not be included.",
            "required_permission": "ec2:DescribeRegions",
        }
    except Exception as e:
        return list(DEFAULT_ENABLED_REGIONS), {
            "mode": "fallback_default_regions",
            "status": "INCOMPLETE",
            "error_code": type(e).__name__,
            "reason": f"Region discovery failed ({redact_credential_strings(str(e))}); fell back to default AWS regions.",
            "required_permission": "ec2:DescribeRegions",
        }
    return list(DEFAULT_ENABLED_REGIONS), {"mode": "fallback_default_regions", "status": "COMPLETE", "count": len(DEFAULT_ENABLED_REGIONS)}


def _deduplicate_resources(items: list[dict]) -> list[dict]:
    """Deduplicate collected resources using canonical AWS identifier (ARN or type+region+id).

    For CloudTrail trails discovered via both their authoritative HomeRegion and shadow
    replicas in other regions, always prefer the authoritative HomeRegion record regardless
    of regional completion order.
    """
    index_by_canonical: dict[str, int] = {}
    unique: list[dict] = []
    for item in items:
        raw = item.get("raw") if isinstance(item.get("raw"), dict) else {}
        canonical = raw.get("arn") or f"{item.get('type')}::{item.get('region')}::{item.get('id')}"
        if canonical in index_by_canonical:
            existing_idx = index_by_canonical[canonical]
            existing_raw = (
                unique[existing_idx].get("raw")
                if isinstance(unique[existing_idx].get("raw"), dict)
                else {}
            )
            if existing_raw.get("discovered_via_shadow") is True and not raw.get("discovered_via_shadow"):
                unique[existing_idx] = item
            continue
        index_by_canonical[canonical] = len(unique)
        unique.append(item)
    return unique


def build_cloudtrail_account_advisories(
    trails: list[dict],
    scanner_statuses: list[dict],
    target_regions: list[str],
    *,
    scan_all_regions: bool,
    region_discovery: dict | None = None,
) -> list[dict]:
    """Build truthful account-level CT-000 advisories without overstating incomplete coverage.

    - If >=1 trail was found (direct or deduplicated shadow replica): no absence advisory.
    - All-regions scan + COMPLETE region discovery + all CloudTrail regions COMPLETED + 0 trails:
      preserve existing CRITICAL CT-000 account-wide absence finding.
    - All-regions scan + 0 CloudTrail regions COMPLETED: non-penalizing INFO STATUS_NOT_ESTABLISHED.
    - All-regions scan + partial CloudTrail coverage + 0 trails: non-penalizing INFO INCOMPLETE_DISCOVERY.
    - Explicit --regions scan + 0 trails: non-penalizing INFO SELECTED_REGIONS_ONLY (never an
      account-wide absence claim).
    """
    if len(trails or []) > 0:
        return []

    ct_statuses = [s for s in (scanner_statuses or []) if s.get("key") == "cloudtrail_trails"]
    ct_completed = [s for s in ct_statuses if s.get("status") == "COMPLETED"]
    ct_failed = [s for s in ct_statuses if s.get("status") != "COMPLETED"]
    target_region_list = [r for r in (target_regions or []) if isinstance(r, str) and r.strip()]
    target_region_set = set(target_region_list)
    completed_region_set = {
        s.get("region")
        for s in ct_completed
        if isinstance(s.get("region"), str) and s.get("region").strip()
    }
    checked_target_regions = sorted(target_region_set & completed_region_set)
    missing_target_regions = sorted(target_region_set - completed_region_set)
    ct_all_ok = (
        bool(target_region_set)
        and bool(ct_statuses)
        and len(ct_failed) == 0
        and len(missing_target_regions) == 0
    )
    discovery_complete = (region_discovery or {}).get("status") == "COMPLETE"
    total_regions = len(target_region_list)

    if scan_all_regions and discovery_complete and ct_all_ok:
        return [{
            "rule_id": "CT-000",
            "severity": "CRITICAL",
            "category": "Security Risk",
            "service": "CloudTrail",
            "title": "No CloudTrail trails configured in this AWS account",
            "why": (
                "Without an active multi-region CloudTrail trail, management API events older than 90 days are not "
                "archived to S3 and unauthorized changes are difficult to investigate."
            ),
            "evidence": {
                "RegionsChecked": str(total_regions),
                "TrailsFound": "0",
                "Scope": "All enabled regions (DescribeTrails includeShadowTrails=True)",
            },
            "impact": (
                "Your first trail delivering a copy of management events is free in CloudTrail (S3 bucket storage costs "
                "still apply); additional management-event trails incur CloudTrail fees. Dependency check: if this is "
                "an AWS Organizations member account covered by a management-account Organization trail or CloudTrail "
                "Lake Event Data Store, confirm that coverage before creating a duplicate trail."
            ),
            "fix": (
                "First verify whether an AWS Organizations trail or CloudTrail Lake Event Data Store already covers "
                "this account. If not, open CloudTrail → Trails → Create trail, enable 'Apply trail to all regions', "
                "and enable log file validation."
            ),
            "verify": "Re-run `aws-clarity scan` across all enabled regions and import the new report to confirm an active multi-region CloudTrail trail appears.",
        }]

    if not scan_all_regions:
        failed_or_missing_regions = sorted(
            {s.get("region") for s in ct_failed if s.get("region")} | set(missing_target_regions)
        )
        if len(checked_target_regions) == 0:
            return [{
                "rule_id": "CT-000",
                "severity": "INFO",
                "advisory_status": "STATUS_NOT_ESTABLISHED",
                "category": "Security Risk",
                "service": "CloudTrail",
                "title": "CloudTrail status could not be established in the selected region(s)",
                "why": (
                    "CloudTrail discovery could not complete in any of the selected region(s), so neither "
                    "selected-region nor account-wide CloudTrail status could be established."
                ),
                "evidence": {
                    "SelectedRegions": ", ".join(target_region_list),
                    "RegionsChecked": "0",
                    "RegionsFailed": str(len(failed_or_missing_regions) or total_regions),
                    "Scope": "Selected regions only (--regions)",
                },
                "fix": "Inspect Scan Coverage for the failing selected region(s) and re-run `aws-clarity scan` once connectivity or permissions are restored.",
                "verify": "Confirm CloudTrail discovery succeeds in your target regions and re-import the updated report.",
            }]
        return [{
            "rule_id": "CT-000",
            "severity": "INFO",
            "advisory_status": "SELECTED_REGIONS_ONLY",
            "category": "Security Risk",
            "service": "CloudTrail",
            "title": (
                f"No CloudTrail trail found in selected region(s) ({len(checked_target_regions)} of {total_regions} checked); "
                "account-wide status not established"
            ),
            "why": (
                "No CloudTrail trail (including replicated multi-region shadow trails) was found in the "
                "explicitly selected region(s). Because this scan covered only selected regions (`--regions`), "
                "single-region trails in other regions were not inspected and account-wide CloudTrail status "
                "remains unconfirmed."
            ),
            "evidence": {
                "SelectedRegions": ", ".join(target_region_list),
                "RegionsChecked": ", ".join(checked_target_regions),
                "RegionsFailed": ", ".join(failed_or_missing_regions) if failed_or_missing_regions else "None",
                "TrailsFound": "0",
                "Scope": "Selected regions only (DescribeTrails includeShadowTrails=True)",
            },
            "fix": (
                "Run `aws-clarity scan` without `--regions` (all enabled regions) or verify directly in the "
                "AWS CloudTrail console whether an active multi-region trail, AWS Organizations trail, or "
                "CloudTrail Lake Event Data Store covers this account."
            ),
            "verify": "Re-run an all-regions scan or confirm your trail configuration in the AWS CloudTrail console.",
        }]

    # All-regions scan with incomplete CloudTrail discovery (including any missing region status)
    unchecked_regions = sorted(
        {s.get("region") for s in ct_failed if s.get("region")} | set(missing_target_regions)
    )
    if len(checked_target_regions) == 0 or total_regions == 0:
        return [{
            "rule_id": "CT-000",
            "severity": "INFO",
            "advisory_status": "STATUS_NOT_ESTABLISHED",
            "category": "Security Risk",
            "service": "CloudTrail",
            "title": f"CloudTrail status could not be established (0 of {total_regions} regions checked)",
            "why": (
                "CloudTrail discovery failed, timed out, or had no accounted-for target regions, so account-wide "
                "CloudTrail status could not be established from available evidence."
            ),
            "evidence": {
                "RegionsChecked": "0",
                "RegionsUnchecked": str(total_regions),
                "TrailsFound": "0",
                "Scope": "Incomplete region coverage (DescribeTrails includeShadowTrails=True)",
            },
            "fix": "Review Scan Coverage to resolve regional connectivity, timeout, or IAM permission issues, then re-run `aws-clarity scan`.",
            "verify": "Confirm CloudTrail discovery succeeds across enabled regions and re-import the report.",
        }]

    return [{
        "rule_id": "CT-000",
        "severity": "INFO",
        "advisory_status": "INCOMPLETE_DISCOVERY",
        "category": "Security Risk",
        "service": "CloudTrail",
        "title": (
            f"No CloudTrail trail found in {len(checked_target_regions)} of {total_regions} checked regions; "
            "account-wide status unconfirmed"
        ),
        "why": (
            "No CloudTrail trail was identified in the available evidence (including replicated multi-region "
            "shadow trails in checked regions). Some regions could not be assessed, so single-region trails "
            "homed in unassessed regions—or trails whose replicas could not be inspected—may have been missed, "
            "and account-wide CloudTrail status remains unconfirmed."
        ),
        "evidence": {
            "RegionsChecked": str(len(checked_target_regions)),
            "RegionsUnchecked": str(max(len(unchecked_regions), total_regions - len(checked_target_regions))),
            "UncheckedRegions": ", ".join(unchecked_regions) if unchecked_regions else "Region discovery incomplete",
            "TrailsFound": "0",
            "Scope": "Partial region coverage (DescribeTrails includeShadowTrails=True)",
        },
        "fix": (
            "Check the AWS CloudTrail console (or re-run `aws-clarity scan` once unreachable/timed-out regions "
            "succeed) to verify whether an active multi-region trail, AWS Organizations trail, or CloudTrail "
            "Lake Event Data Store is configured."
        ),
        "verify": "Re-run `aws-clarity scan` with complete CloudTrail coverage and confirm a multi-region trail appears.",
    }]


def _encode_result(payload: dict) -> str:
    raw_bytes = json.dumps(payload, default=str, separators=(",", ":")).encode("utf-8")
    compressed = gzip.compress(raw_bytes, compresslevel=6)
    encoded = base64.b64encode(compressed).decode("ascii")
    if len(encoded) > MAX_ENCODED_RESULT_BYTES:
        trimmed = json.loads(raw_bytes.decode("utf-8"))
        for group in trimmed.get("resources", {}).values():
            if isinstance(group, list):
                for item in group:
                    raw = item.get("raw")
                    if isinstance(raw, dict):
                        raw.pop("inline_policies", None)
                        raw.pop("trust_policy", None)
                        raw.pop("ip_permissions", None)
        trimmed["truncated_raw_metadata"] = True
        compressed = gzip.compress(
            json.dumps(trimmed, default=str, separators=(",", ":")).encode("utf-8"),
            compresslevel=9,
        )
        encoded = base64.b64encode(compressed).decode("ascii")
    return encoded


def _decode_result(item: dict) -> dict:
    if "result_gz" in item and item["result_gz"]:
        raw_bytes = gzip.decompress(base64.b64decode(item["result_gz"]))
        return json.loads(raw_bytes.decode("utf-8"))
    return json.loads(item["result"])


def validate_permissions(session) -> dict:
    def _check_one(name: str, spec: dict) -> tuple[str, dict]:
        try:
            spec["test"](session)
            return name, {
                "service": name,
                "status": "PASSED",
                "required_permission": spec["action"],
                "capability": spec["capability"],
            }
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "AccessDenied")
            return name, {
                "service": name,
                "status": "MISSING",
                "required_permission": spec["action"],
                "capability": spec["capability"],
                "error_code": code,
                "message": str(e),
            }
        except Exception as e:
            return name, {
                "service": name,
                "status": "MISSING",
                "required_permission": spec["action"],
                "capability": spec["capability"],
                "error_code": type(e).__name__,
                "message": str(e),
            }

    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(CORE_PERMISSIONS)) as ex:
        futs = [ex.submit(_check_one, name, spec) for name, spec in CORE_PERMISSIONS.items()]
        for fut in concurrent.futures.as_completed(futs):
            name, entry = fut.result()
            results[name] = entry
    return {name: results[name] for name in CORE_PERMISSIONS if name in results}


def _host_matches_no_proxy(host: str, port: int = 443, no_proxy: str | None = None) -> bool:
    """Return True if `(host, port)` should bypass proxy per standard NO_PROXY semantics."""
    raw_no_proxy = no_proxy
    if raw_no_proxy is None:
        raw_no_proxy = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    if not raw_no_proxy.strip():
        return False

    norm_host = host.strip().lower().rstrip(".")
    host_ip = None
    try:
        host_ip = ipaddress.ip_address(norm_host.strip("[]"))
    except ValueError:
        host_ip = None

    for raw_entry in raw_no_proxy.split(","):
        entry = raw_entry.strip().lower()
        if not entry:
            continue
        if entry == "*":
            return True

        entry_host = entry
        entry_port: int | None = None
        if entry.startswith("["):
            bracket_end = entry.find("]")
            if bracket_end != -1:
                entry_host = entry[1:bracket_end]
                remainder = entry[bracket_end + 1 :]
                if remainder.startswith(":") and remainder[1:].isdigit():
                    entry_port = int(remainder[1:])
        elif entry.count(":") == 1:
            candidate_host, candidate_port = entry.rsplit(":", 1)
            if candidate_port.isdigit():
                entry_host = candidate_host
                entry_port = int(candidate_port)

        if entry_port is not None and entry_port != port:
            continue

        if host_ip is not None:
            try:
                if "/" in entry_host:
                    if host_ip in ipaddress.ip_network(entry_host, strict=False):
                        return True
                    continue
                if host_ip == ipaddress.ip_address(entry_host.strip("[]")):
                    return True
                continue
            except ValueError:
                pass

        clean_entry = entry_host.rstrip(".")
        if not clean_entry:
            continue
        if clean_entry.startswith("."):
            suffix = clean_entry[1:]
            if norm_host == suffix or norm_host.endswith("." + suffix):
                return True
        else:
            if norm_host == clean_entry or norm_host.endswith("." + clean_entry):
                return True
    return False


def _resolve_https_proxy(host: str, port: int = 443) -> tuple[str | None, int | None, str | None]:
    """Resolve active HTTPS proxy `(proxy_host, proxy_port, scheme)` honoring NO_PROXY.

    Never returns proxy credentials (username/password) so callers cannot log or leak them.
    """
    if _host_matches_no_proxy(host, port):
        return None, None, None

    raw_proxy = (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("ALL_PROXY")
        or os.environ.get("all_proxy")
        or ""
    ).strip()
    if not raw_proxy:
        return None, None, None

    candidate = raw_proxy if "://" in raw_proxy else f"http://{raw_proxy}"
    try:
        parsed = urlsplit(candidate)
        proxy_host = parsed.hostname
        if not proxy_host:
            return None, None, None
        scheme = (parsed.scheme or "http").lower()
        default_port = 443 if scheme == "https" else (1080 if scheme.startswith("socks") else 8080)
        proxy_port = parsed.port or default_port
        return proxy_host, proxy_port, scheme
    except ValueError:
        return None, None, None


def _resolve_addrinfo_with_timeout(
    connect_host: str,
    connect_port: int,
    timeout: float,
) -> tuple[list | None, BaseException | None, bool]:
    """Run `socket.getaddrinfo(..., AF_UNSPEC, SOCK_STREAM)` with a bounded caller wait.

    Note: Python's underlying OS `getaddrinfo()` syscall cannot be forcibly interrupted if an
    unresponsive DNS server stalls; executing it on a daemon thread guarantees the caller
    observes `timeout` without hanging the probe or outer scan deadline while the OS resolver
    finishes cleaning up in the background.
    """
    result_box: dict[str, object] = {"infos": None, "error": None}
    done = threading.Event()

    def _worker() -> None:
        try:
            result_box["infos"] = socket.getaddrinfo(
                connect_host,
                connect_port,
                socket.AF_UNSPEC,
                socket.SOCK_STREAM,
            )
        except BaseException as exc:  # noqa: BLE001
            result_box["error"] = exc
        finally:
            done.set()

    worker = threading.Thread(target=_worker, daemon=True)
    worker.start()
    finished = done.wait(timeout=max(0.05, float(timeout)))
    if not finished:
        return None, None, True
    return result_box["infos"], result_box["error"], False


def _interleave_addrinfos(infos: list, max_candidates: int = 4) -> list:
    """Interleave IPv4/IPv6 candidates so unreachable addresses of one family never starve the other.

    Preserves the first-returned family's priority (so IPv4-first or IPv6-first OS order is
    respected) while alternating families and capping candidates to avoid over-splitting
    the connection timeout budget across many DNS A/AAAA records.
    """
    if not infos:
        return []
    buckets: dict[int, list] = {}
    family_order: list[int] = []
    for item in infos:
        af = item[0]
        if af not in buckets:
            buckets[af] = []
            family_order.append(af)
        buckets[af].append(item)

    interleaved = []
    idx = 0
    while len(interleaved) < max_candidates:
        added_any = False
        for af in family_order:
            if idx < len(buckets[af]):
                interleaved.append(buckets[af][idx])
                added_any = True
                if len(interleaved) >= max_candidates:
                    break
        if not added_any:
            break
        idx += 1
    return interleaved


def _connect_tcp_dual_stack(
    connect_host: str,
    connect_port: int,
    timeout: float,
    label: str,
    max_attempts: int = 2,
) -> tuple[bool, str | None]:
    """Dual-stack IPv4/IPv6 TCP connectivity check (`socket.AF_UNSPEC`) with bounded deadline and retry.

    - Bounds DNS resolution and all TCP connect attempts within a single total `timeout` budget.
    - Interleaves IPv4 and IPv6 candidates so a silent blackhole in one address family never
      starves a reachable address in the other family.
    - Performs at most 1 bounded retry (`max_attempts=2`) strictly on transient TCP connect
      timeouts when sufficient budget remains; never retries hard DNS failures or immediate
      socket errors when no timeout occurred.
    """
    budget = max(0.1, float(timeout))
    deadline = time.monotonic() + budget
    dns_budget = min(budget, max(0.15, budget * 0.5)) if budget >= 0.4 else budget
    infos, dns_err, dns_timed_out = _resolve_addrinfo_with_timeout(connect_host, connect_port, dns_budget)
    if dns_timed_out:
        return False, f"{label} DNS resolution timed out after {budget:.1f}s"
    if isinstance(dns_err, socket.gaierror):
        return False, f"{label} DNS resolution failed ({redact_credential_strings(str(dns_err))})"
    if isinstance(dns_err, OSError):
        return False, f"{label} unreachable ({redact_credential_strings(str(dns_err))})"
    if dns_err is not None:
        return False, f"{label} unreachable ({redact_credential_strings(str(dns_err))})"

    if not infos:
        return False, f"Could not resolve {label}"

    candidates = _interleave_addrinfos(infos, max_candidates=4)
    allowed_attempts = max(1, min(2, int(max_attempts)))
    last_error: str | None = None
    any_timed_out = False
    attempts_made = 0

    for attempt_idx in range(allowed_attempts):
        remaining_total = deadline - time.monotonic()
        if remaining_total <= 0.05:
            any_timed_out = True
            break

        attempts_made += 1
        attempts_left = allowed_attempts - attempt_idx
        attempt_budget = remaining_total if attempts_left <= 1 else max(0.1, remaining_total / attempts_left)
        attempt_deadline = min(deadline, time.monotonic() + attempt_budget)
        pass_timed_out = False

        for idx, (af, socktype, proto, _, sa) in enumerate(candidates):
            remaining_pass = attempt_deadline - time.monotonic()
            if remaining_pass <= 0.02:
                pass_timed_out = True
                any_timed_out = True
                break
            addrs_left = len(candidates) - idx
            per_addr_timeout = (
                remaining_pass
                if addrs_left <= 1
                else min(remaining_pass, max(0.2, remaining_pass / addrs_left))
            )
            sock = None
            try:
                sock = socket.socket(af, socktype, proto)
                sock.settimeout(per_addr_timeout)
                sock.connect(sa)
                return True, None
            except (socket.timeout, TimeoutError):
                pass_timed_out = True
                any_timed_out = True
                last_error = f"{label} unreachable (connect timed out after {budget:.1f}s)"
            except OSError as e:
                last_error = f"{label} unreachable ({redact_credential_strings(str(e))})"
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:
                        pass

        # Only retry when this pass hit a transient timeout and meaningful budget remains
        if not pass_timed_out:
            break

    if any_timed_out:
        attempt_note = f" across {attempts_made} attempt{'s' if attempts_made != 1 else ''}" if attempts_made > 1 else ""
        return False, f"{label} unreachable (connect timed out after {budget:.1f}s{attempt_note})"
    return False, last_error or f"{label} unreachable"


# Authoritative mapping of regional collector key -> actual AWS regional endpoint host prefix
# (verified against botocore endpoint resolution for commercial AWS regions).
COLLECTOR_ENDPOINT_PREFIX: dict[str, str] = {
    "ec2_instances": "ec2",
    "elastic_ips": "ec2",
    "security_groups": "ec2",
    "vpcs": "ec2",
    "internet_gateways": "ec2",
    "nat_gateways": "ec2",
    "ebs_volumes": "ec2",
    "snapshots": "ec2",
    "lambda_functions": "lambda",
    "rds_instances": "rds",
    "dynamodb_tables": "dynamodb",
    "cloudwatch_alarms": "monitoring",
    "cloudwatch_log_groups": "logs",
    "cloudtrail_trails": "cloudtrail",
}

_CONNECTIVITY_ERROR_PATTERNS = (
    "endpoint connectivity could not be established",
    "could not connect to the endpoint url",
    "connect timeout on endpoint url",
    "read timeout on endpoint url",
    "endpointconnectionerror",
    "connecttimeouterror",
    "readtimeouterror",
    "connect timed out",
    "read timed out",
    "probe timed out",
    "dns resolution failed",
    "dns resolution timed out",
    "connection refused",
    "connection reset",
    "network is unreachable",
    "name or service not known",
    "nodename nor servname",
    "unreachable",
)


_AUTHORIZATION_DENIAL_PATTERNS = (
    "accessdenied",
    "access denied",
    "unauthorizedoperation",
    "unauthorizedexception",
    "not authorized",
    "explicit deny",
    "authfailure",
)


_PREFLIGHT_UNREACHABLE_PATTERNS = (
    "aws regional endpoint ",
    "https proxy ",
    "probe timed out",
    "probe failed",
    "dns resolution failed",
    "dns resolution timed out",
)

_TIME_BUDGET_PATTERNS = (
    "collector exceeded scan time budget",
    "scan deadline reached",
)

_THROTTLING_PATTERNS = (
    "throttl",
    "requestlimitexceeded",
    "toomanyrequests",
)


def _is_authorization_denial_message(message: str | None) -> bool:
    low = (message or "").lower()
    return any(pat in low for pat in _AUTHORIZATION_DENIAL_PATTERNS)


def _is_connectivity_error_message(message: str | None) -> bool:
    low = (message or "").lower()
    if _is_authorization_denial_message(low) or any(tok in low for tok in _THROTTLING_PATTERNS):
        return False
    return any(pat in low for pat in _CONNECTIVITY_ERROR_PATTERNS)


def classify_coverage_failure(reason: str | None, *, status: str | None = None) -> str:
    """Classify a coverage failure into one of six distinct, truthful categories.

    Returns one of:
    - TIME_BUDGET_EXCEEDED: collector did not complete before the scan time budget.
    - PERMISSION_DENIED: explicit AWS IAM/authorization denial.
    - THROTTLING: AWS API throttling / rate-limit response.
    - PREFLIGHT_UNREACHABLE: preflight regional TCP/DNS/proxy reachability failure.
    - ENDPOINT_CONNECT_TIMEOUT: botocore/HTTP endpoint connection or read timeout.
    - COLLECTION_ERROR: any other AWS service or SDK error.
    """
    low = (reason or "").lower()
    if (status or "").upper() == "TIMED_OUT" or any(pat in low for pat in _TIME_BUDGET_PATTERNS):
        return "TIME_BUDGET_EXCEEDED"
    if _is_authorization_denial_message(low):
        return "PERMISSION_DENIED"
    if any(tok in low for tok in _THROTTLING_PATTERNS):
        return "THROTTLING"
    if any(pat in low for pat in _PREFLIGHT_UNREACHABLE_PATTERNS):
        return "PREFLIGHT_UNREACHABLE"
    if _is_connectivity_error_message(low):
        return "ENDPOINT_CONNECT_TIMEOUT"
    return "COLLECTION_ERROR"


def summarize_coverage_failures(failures: list[dict]) -> dict:
    """Build a deterministic per-category and per-region failure breakdown."""
    categories = (
        "TIME_BUDGET_EXCEEDED",
        "ENDPOINT_CONNECT_TIMEOUT",
        "PREFLIGHT_UNREACHABLE",
        "PERMISSION_DENIED",
        "THROTTLING",
        "COLLECTION_ERROR",
    )
    counts = {cat: 0 for cat in categories}
    regions_by_cat: dict[str, set[str]] = {cat: set() for cat in categories}

    for item in failures or []:
        if not isinstance(item, dict):
            continue
        cat = item.get("category") or classify_coverage_failure(item.get("reason"))
        if cat not in counts:
            cat = "COLLECTION_ERROR"
        counts[cat] += 1
        reg = item.get("region")
        if isinstance(reg, str) and reg and reg != "global":
            regions_by_cat[cat].add(reg)

    return {
        "counts_by_category": counts,
        "regions_timed_out": sorted(regions_by_cat["TIME_BUDGET_EXCEEDED"]),
        "regions_endpoint_timeout": sorted(regions_by_cat["ENDPOINT_CONNECT_TIMEOUT"]),
        "regions_preflight_unreachable": sorted(regions_by_cat["PREFLIGHT_UNREACHABLE"]),
        "regions_permission_denied": sorted(regions_by_cat["PERMISSION_DENIED"]),
        "regions_throttled": sorted(regions_by_cat["THROTTLING"]),
        "regions_other_error": sorted(regions_by_cat["COLLECTION_ERROR"]),
    }


def _interleave_regional_tasks(region_keys: dict[str, list[str]]) -> list[tuple[str, str]]:
    """Interleave (collector_key, region) tasks round-robin across regions so one slow
    region never monopolizes all worker threads while other regions wait."""
    ordered_regions = [r for r, keys in region_keys.items() if keys]
    if not ordered_regions:
        return []
    interleaved: list[tuple[str, str]] = []
    max_len = max(len(region_keys[r]) for r in ordered_regions)
    for idx in range(max_len):
        for reg in ordered_regions:
            keys = region_keys[reg]
            if idx < len(keys):
                interleaved.append((keys[idx], reg))
    return interleaved


_VPC_DEPENDENCY_PERMISSIONS = (
    ("ec2_instances", "EC2", "EC2 Instances", "ec2:DescribeInstances"),
    ("rds_instances", "RDS", "RDS Databases", "rds:DescribeDBInstances"),
)

_SERVICE_OWN_PERMISSIONS: dict[str, set[str]] = {}
for _meta in SCANNER_METADATA.values():
    _svc = _meta.get("service")
    _perm = _meta.get("permission")
    if _svc and _perm:
        for _tok in str(_perm).split(","):
            _cleaned = _tok.strip()
            if _cleaned:
                _SERVICE_OWN_PERMISSIONS.setdefault(_svc, set()).add(_cleaned)


def _resolve_check_failure_permission(
    rule_id: str | None,
    resource_key: str,
    region: str | None,
    reason: str | None,
    scanner_statuses: list[dict] | None = None,
    coverage_failures: list[dict] | None = None,
) -> str | None:
    """Resolve the accurate required IAM permission for a per-resource CHECK_FAILED record.

    - For VPC-001 (default VPC cross-service check depending on EC2 & RDS discovery in the
      same region), never attribute failures to `ec2:DescribeVpcs` (which already succeeded).
      Only propagate an upstream dependency's IAM action (`ec2:DescribeInstances` and/or
      `rds:DescribeDBInstances`) when the underlying failure explicitly indicates an
      authorization or permission denial. Return `None` for connectivity, throttling,
      scanner time-budget, or other non-authorization failures.
    - For any other check, return `None` if the failure reason is a recognized connectivity
      error; otherwise return the collector's configured permission.
    """
    if rule_id == "VPC-001":
        statuses = scanner_statuses or []
        failures = coverage_failures or []
        perms: list[str] = []

        for dep_key, dep_svc, dep_label, dep_perm in _VPC_DEPENDENCY_PERMISSIONS:
            dep_statuses = [
                s
                for s in statuses
                if s.get("key") == dep_key
                and s.get("region") == region
                and s.get("status") != "COMPLETED"
            ]
            dep_failures = [
                f
                for f in failures
                if f.get("service") == dep_svc
                and f.get("label") == dep_label
                and f.get("region") == region
            ]
            if not dep_statuses and not dep_failures:
                continue

            # Only propagate the upstream dependency's IAM action when the underlying
            # failure explicitly indicates an authorization or permission denial.
            if dep_failures:
                dep_has_auth_denial = any(
                    f.get("required_permission") is not None
                    and _is_authorization_denial_message(f.get("reason"))
                    for f in dep_failures
                )
            else:
                dep_has_auth_denial = any(
                    s.get("required_permission", dep_perm) is not None
                    and _is_authorization_denial_message(s.get("reason"))
                    for s in dep_statuses
                )

            if dep_has_auth_denial and dep_perm not in perms:
                perms.append(dep_perm)

        return ", ".join(perms) if perms else None

    if not _is_authorization_denial_message(reason):
        return None
    if rule_id == "IAM-009" and "getloginprofile" in (reason or "").lower():
        return "iam:GetLoginProfile"
    if rule_id == "CT-001":
        return "cloudtrail:GetTrailStatus"
    return SCANNER_METADATA.get(resource_key, {}).get("permission") or None


def _is_own_service_permission_failure(svc_name: str, failure: dict) -> bool:
    """Return True when a coverage failure indicates a missing IAM permission for `svc_name` itself."""
    req_perm = failure.get("required_permission")
    if not req_perm:
        return False
    if not _is_authorization_denial_message(failure.get("reason")):
        return False

    own_perms = _SERVICE_OWN_PERMISSIONS.get(svc_name)
    if own_perms:
        tokens = [tok.strip() for tok in str(req_perm).split(",") if tok.strip()]
        if tokens and not any(tok in own_perms for tok in tokens):
            # Cross-service rule dependency failure (e.g., VPC-001 blocked by rds:DescribeDBInstances
            # or ec2:DescribeInstances): the missing permission belongs to the upstream service,
            # not to `svc_name` itself.
            return False
    return True


def _derive_service_permission_checks(
    coverage_failures: list[dict],
    core_permissions: dict | None = None,
    include_s3_checks: bool = True,
) -> dict:
    """Derive per-service permission diagnostic status from actual scan outcomes."""
    perms_spec = core_permissions if core_permissions is not None else CORE_PERMISSIONS
    permission_checks = {}
    for svc_name, spec in perms_spec.items():
        if svc_name == "S3" and not include_s3_checks:
            permission_checks[svc_name] = {
                "service": svc_name,
                "status": "SKIPPED_OPTIONAL",
                "required_permission": spec["action"],
                "capability": spec["capability"],
                "message": "Optional S3 checks skipped by default (--include-s3-checks to opt in).",
            }
            continue

        svc_failures = [f for f in coverage_failures if f.get("service") == svc_name]
        if not svc_failures:
            perm_status = "PASSED"
            msg = None
        else:
            own_perm_failures = [
                f for f in svc_failures if _is_own_service_permission_failure(svc_name, f)
            ]
            if own_perm_failures:
                perm_status = "MISSING"
                msg = own_perm_failures[0].get("reason")
            else:
                perm_status = "UNAVAILABLE"
                msg = svc_failures[0].get("reason")

        permission_checks[svc_name] = {
            "service": svc_name,
            "status": perm_status,
            "required_permission": spec["action"],
            "capability": spec["capability"],
            **({"message": msg} if msg else {}),
        }
    return permission_checks


def _probe_service_endpoint(endpoint_prefix: str, region: str, timeout: float = 1.2) -> tuple[bool, str | None]:
    """Proxy-aware, dual-stack IPv4/IPv6 TCP preflight probe for a specific AWS regional service endpoint.

    - Supports both IPv4 and IPv6 environments via `socket.AF_UNSPEC` with family interleaving
      and bounded retries on transient timeouts.
    - Honors `HTTPS_PROXY`/`https_proxy`/`ALL_PROXY`/`all_proxy` and `NO_PROXY`/`no_proxy`.
    - Never includes proxy credentials in error messages or logs.
    """
    host = f"{endpoint_prefix}.{region}.amazonaws.com"
    port = 443
    proxy_host, proxy_port, _proxy_scheme = _resolve_https_proxy(host, port)
    if proxy_host and proxy_port:
        safe_proxy_label = f"HTTPS proxy {proxy_host}:{proxy_port}"
        return _connect_tcp_dual_stack(proxy_host, proxy_port, timeout, safe_proxy_label)

    return _connect_tcp_dual_stack(host, port, timeout, f"AWS regional endpoint {host}")


def _probe_region_endpoint(region: str, timeout: float = 1.2) -> tuple[bool, str | None]:
    """Fast-path regional connectivity probe targeting the EC2 endpoint (`ec2.<region>.amazonaws.com`)."""
    return _probe_service_endpoint("ec2", region, timeout)


def _scanner_status_entry(key: str, region: str, status: str, count: int, reason: str | None = None) -> dict:
    meta = SCANNER_METADATA.get(
        key,
        {"service": key, "label": key, "permission": "ReadOnlyAccess", "capability": key},
    )
    entry = {
        "service": meta["service"],
        "label": meta["label"],
        "key": key,
        "region": region,
        "status": status,
        "count": count,
        "required_permission": meta["permission"],
        "affected_capability": meta["capability"],
    }
    if reason:
        entry["reason"] = reason
    return entry


def _collect_assessment_errors(result: list[dict]) -> list[tuple[str, str]]:
    return [
        (item.get("name") or item.get("id") or "resource", message)
        for item in result
        for message in (item.get("assessment_errors") or {}).values()
    ]


def _get_regional_scanners() -> dict:
    return {
        "ec2_instances": ec2.scan,
        "elastic_ips": elastic_ip.scan,
        "security_groups": security_group.scan,
        "vpcs": vpcs.scan,
        "internet_gateways": internet_gateways.scan,
        "nat_gateways": nat_gateways.scan,
        "lambda_functions": lambda_functions.scan,
        "rds_instances": rds.scan,
        "dynamodb_tables": dynamodb_tables.scan,
        "ebs_volumes": ebs.scan,
        "snapshots": snapshots.scan,
        "cloudwatch_alarms": cloudwatch.scan_alarms,
        "cloudwatch_log_groups": cloudwatch.scan_log_groups,
        "cloudtrail_trails": cloudtrail.scan,
    }


def _scan_region_batch_local(
    session,
    regions: list[str],
    is_real_boto_session: bool,
    deadline_s: float = 14.0,
    probe_timeout_s: float = 0.9,
    max_workers_cap: int = 64,
) -> tuple[dict, list, list]:
    """Scan a batch of AWS regions concurrently on the current worker."""
    regional_scanners = _get_regional_scanners()
    resources = {key: [] for key in regional_scanners}
    scanner_statuses = []
    coverage_failures = []
    started = time.monotonic()

    # Pre-warm the 7 regional service models once on main thread
    first_reg = regions[0] if regions else "us-east-1"
    for svc_name in ("ec2", "lambda", "rds", "dynamodb", "cloudwatch", "logs", "cloudtrail"):
        try:
            session.client(svc_name, region_name=first_reg)
        except Exception:
            pass

    max_workers = min(max_workers_cap, max(1, len(regions) * len(regional_scanners)))
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)
    future_to_task = {}
    any_timed_out = False
    completed_cleanly = False
    deadline_at = started + deadline_s

    try:
        def _record_connectivity_failure(key: str, reg: str, detail_msg: str) -> None:
            meta = SCANNER_METADATA[key]
            err_reason = (
                f"Region {reg}: endpoint connectivity could not be established "
                f"({detail_msg}; not a missing IAM permission)"
            )
            entry = _scanner_status_entry(key, reg, "FAILED", 0, err_reason)
            entry["required_permission"] = None
            scanner_statuses.append(entry)
            coverage_failures.append({
                "service": meta["service"],
                "label": meta["label"],
                "region": reg,
                "reason": err_reason,
                "required_permission": None,
                "category": classify_coverage_failure(err_reason, status="FAILED"),
            })

        # Collect scheduled (region -> deque of collector keys) and dispatch fairly using
        # least-active round-robin scheduling so no slow region can monopolize workers.
        scheduled_region_keys: dict[str, list[str]] = {}

        if is_real_boto_session and regions:
            probe_workers = max(1, min(len(regions), min(max_workers_cap, 12)))
            probe_waves = (len(regions) + probe_workers - 1) // probe_workers
            ec2_failed_regions: dict[str, str] = {}
            reachable_region_keys: dict[str, list[str]] = {}
            probe_executor = concurrent.futures.ThreadPoolExecutor(max_workers=probe_workers)
            probe_timed_out = False
            probe_completed_cleanly = False
            try:
                probe_futs = {
                    probe_executor.submit(_probe_region_endpoint, region, probe_timeout_s): region
                    for region in regions
                }
                completed_probes = set()
                # Scale wait budget fairly for multi-wave region lists across bounded probe workers
                # while remaining strictly bounded by the overall scan deadline.
                probe_wait_budget = min(
                    max(0.5, probe_timeout_s * probe_waves + 1.0),
                    max(0.5, deadline_at - time.monotonic()),
                )
                try:
                    for pfut in concurrent.futures.as_completed(probe_futs, timeout=probe_wait_budget):
                        completed_probes.add(pfut)
                        region = probe_futs[pfut]
                        try:
                            reachable, reason = pfut.result()
                        except Exception as exc:
                            reachable, reason = False, f"AWS region {region} probe failed ({redact_credential_strings(str(exc))})"
                        if reachable:
                            reachable_region_keys[region] = list(regional_scanners.keys())
                        else:
                            ec2_failed_regions[region] = (
                                reason or f"AWS regional endpoint ec2.{region}.amazonaws.com unreachable"
                            )
                except concurrent.futures.TimeoutError:
                    probe_timed_out = True

                for pfut, region in probe_futs.items():
                    if pfut in completed_probes:
                        continue
                    probe_timed_out = True
                    pfut.cancel()
                    ec2_failed_regions[region] = (
                        f"AWS regional endpoint ec2.{region}.amazonaws.com probe timed out after {probe_timeout_s:.1f}s"
                    )
                probe_completed_cleanly = not probe_timed_out
            finally:
                probe_executor.shutdown(
                    wait=probe_completed_cleanly,
                    cancel_futures=not probe_completed_cleanly,
                )

            for r in regions:
                if r in reachable_region_keys:
                    scheduled_region_keys[r] = list(reachable_region_keys[r])

            # Service-aware fallback (ONLY for regions whose initial EC2 endpoint probe failed):
            # Mark EC2-endpoint collectors (EC2, VPC, EBS) failed, and independently probe each
            # non-EC2 regional service endpoint (lambda, rds, dynamodb, monitoring, logs, cloudtrail).
            if ec2_failed_regions:
                fallback_groups: list[tuple[str, str, list[str]]] = []
                for region, ec2_detail in ec2_failed_regions.items():
                    by_prefix: dict[str, list[str]] = {}
                    for key in regional_scanners:
                        prefix = COLLECTOR_ENDPOINT_PREFIX.get(key, "ec2")
                        by_prefix.setdefault(prefix, []).append(key)

                    for key in by_prefix.pop("ec2", []):
                        _record_connectivity_failure(key, region, ec2_detail)

                    for prefix, keys_for_prefix in by_prefix.items():
                        fallback_groups.append((prefix, region, keys_for_prefix))

                if fallback_groups:
                    remaining_before_fallback = (started + deadline_s) - time.monotonic()
                    if remaining_before_fallback <= 0.2:
                        for prefix, region, keys_for_prefix in fallback_groups:
                            detail = f"AWS regional endpoint {prefix}.{region}.amazonaws.com skipped (scan deadline reached)"
                            for key in keys_for_prefix:
                                _record_connectivity_failure(key, region, detail)
                    else:
                        fallback_timeout_s = min(probe_timeout_s, 2.5, max(0.2, remaining_before_fallback * 0.5))
                        fallback_workers = max(1, min(len(fallback_groups), min(max_workers_cap, 12)))
                        fallback_waves = (len(fallback_groups) + fallback_workers - 1) // fallback_workers
                        fallback_wait_budget = min(
                            max(0.4, fallback_timeout_s * fallback_waves + 0.8),
                            max(0.2, remaining_before_fallback - 0.1),
                        )
                        fb_executor = concurrent.futures.ThreadPoolExecutor(max_workers=fallback_workers)
                        fb_timed_out = False
                        fb_completed_cleanly = False
                        fb_reachable_keys: dict[str, list[str]] = {}
                        try:
                            fb_futs = {
                                fb_executor.submit(_probe_service_endpoint, prefix, region, fallback_timeout_s): (
                                    prefix,
                                    region,
                                    keys_for_prefix,
                                )
                                for prefix, region, keys_for_prefix in fallback_groups
                            }
                            fb_completed = set()
                            try:
                                for fbfut in concurrent.futures.as_completed(fb_futs, timeout=fallback_wait_budget):
                                    fb_completed.add(fbfut)
                                    prefix, region, keys_for_prefix = fb_futs[fbfut]
                                    try:
                                        svc_ok, svc_reason = fbfut.result()
                                    except Exception as exc:
                                        svc_ok = False
                                        svc_reason = (
                                            f"AWS regional endpoint {prefix}.{region}.amazonaws.com probe failed "
                                            f"({redact_credential_strings(str(exc))})"
                                        )
                                    if svc_ok:
                                        fb_reachable_keys.setdefault(region, []).extend(keys_for_prefix)
                                    else:
                                        detail = (
                                            svc_reason
                                            or f"AWS regional endpoint {prefix}.{region}.amazonaws.com unreachable"
                                        )
                                        for key in keys_for_prefix:
                                            _record_connectivity_failure(key, region, detail)
                            except concurrent.futures.TimeoutError:
                                fb_timed_out = True

                            for fbfut, (prefix, region, keys_for_prefix) in fb_futs.items():
                                if fbfut in fb_completed:
                                    continue
                                fb_timed_out = True
                                fbfut.cancel()
                                detail = (
                                    f"AWS regional endpoint {prefix}.{region}.amazonaws.com "
                                    f"probe timed out after {fallback_timeout_s:.1f}s"
                                )
                                for key in keys_for_prefix:
                                    _record_connectivity_failure(key, region, detail)
                            fb_completed_cleanly = not fb_timed_out
                        finally:
                            fb_executor.shutdown(
                                wait=fb_completed_cleanly,
                                cancel_futures=not fb_completed_cleanly,
                            )

                        for r in regions:
                            if r in fb_reachable_keys:
                                scheduled_region_keys.setdefault(r, []).extend(fb_reachable_keys[r])
        else:
            for region in regions:
                scheduled_region_keys[region] = list(regional_scanners.keys())

        # Fair round-robin least-active dispatcher: keep at most `max_workers` tasks in flight
        # at once and always select the next task from the region with the fewest active workers
        # (breaking ties in round-robin region order).
        region_order = [r for r in regions if scheduled_region_keys.get(r)]
        pending_by_region = {r: list(scheduled_region_keys[r]) for r in region_order}
        active_per_region = {r: 0 for r in region_order}
        in_flight: dict[concurrent.futures.Future, tuple[str, str]] = {}
        rr_cursor = 0

        def _fill_workers() -> None:
            nonlocal rr_cursor
            while len(in_flight) < max_workers:
                if time.monotonic() >= deadline_at:
                    return
                candidates = [r for r in region_order if pending_by_region.get(r)]
                if not candidates:
                    return
                min_active = min(active_per_region[r] for r in candidates)
                # Pick first candidate with min_active starting at rr_cursor for fair round-robin
                chosen = None
                total_r = len(region_order)
                for offset in range(total_r):
                    reg = region_order[(rr_cursor + offset) % total_r]
                    if pending_by_region.get(reg) and active_per_region[reg] == min_active:
                        chosen = reg
                        rr_cursor = (region_order.index(reg) + 1) % total_r
                        break
                if chosen is None:
                    return
                key = pending_by_region[chosen].pop(0)
                fut = executor.submit(regional_scanners[key], session, chosen)
                in_flight[fut] = (key, chosen)
                future_to_task[fut] = (key, chosen)
                active_per_region[chosen] += 1

        def _handle_completed_future(future, key: str, region: str) -> None:
            meta = SCANNER_METADATA[key]
            try:
                result = future.result()
                resources[key].extend(result)
                assessment_errors = _collect_assessment_errors(result)
                if assessment_errors:
                    reason = "; ".join(f"{name}: {msg}" for name, msg in assessment_errors[:5])
                    req_perm = meta["permission"] if _is_authorization_denial_message(reason) else None
                    entry = _scanner_status_entry(key, region, "INCOMPLETE", len(result), reason)
                    entry["required_permission"] = req_perm
                    scanner_statuses.append(entry)
                    coverage_failures.append({
                        "service": meta["service"],
                        "label": meta["label"],
                        "region": region,
                        "reason": reason,
                        "required_permission": req_perm,
                        "category": classify_coverage_failure(reason, status="INCOMPLETE"),
                    })
                else:
                    scanner_statuses.append(_scanner_status_entry(key, region, "COMPLETED", len(result)))
            except ScannerError as e:
                resources[key].extend(e.resources)
                state = "INCOMPLETE" if e.resources else "FAILED"
                raw_msg = redact_credential_strings(str(e))
                is_conn_err = _is_connectivity_error_message(raw_msg)
                is_auth_denial = _is_authorization_denial_message(raw_msg)
                reason_msg = (
                    f"Region {region}: endpoint connectivity could not be established ({raw_msg}; not a missing IAM permission)"
                    if is_conn_err and "not a missing iam permission" not in raw_msg.lower()
                    else raw_msg
                )
                req_perm = meta["permission"] if is_auth_denial else None
                entry = _scanner_status_entry(key, region, state, len(e.resources), reason_msg)
                entry["required_permission"] = req_perm
                scanner_statuses.append(entry)
                coverage_failures.append({
                    "service": meta["service"],
                    "label": meta["label"],
                    "region": region,
                    "reason": reason_msg,
                    "required_permission": req_perm,
                    "category": classify_coverage_failure(reason_msg, status=state),
                })
            except Exception as e:
                raw_msg = redact_credential_strings(str(e))
                is_conn_err = _is_connectivity_error_message(raw_msg)
                is_auth_denial = _is_authorization_denial_message(raw_msg)
                reason_msg = (
                    f"Region {region}: endpoint connectivity could not be established ({raw_msg}; not a missing IAM permission)"
                    if is_conn_err and "not a missing iam permission" not in raw_msg.lower()
                    else raw_msg
                )
                req_perm = meta["permission"] if is_auth_denial else None
                entry = _scanner_status_entry(key, region, "FAILED", 0, reason_msg)
                entry["required_permission"] = req_perm
                scanner_statuses.append(entry)
                coverage_failures.append({
                    "service": meta["service"],
                    "label": meta["label"],
                    "region": region,
                    "reason": reason_msg,
                    "required_permission": req_perm,
                    "category": classify_coverage_failure(reason_msg, status="FAILED"),
                })

        _fill_workers()
        while in_flight:
            remaining = deadline_at - time.monotonic()
            if remaining <= 0:
                any_timed_out = True
                break
            done, _ = concurrent.futures.wait(
                in_flight.keys(),
                timeout=remaining,
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            if not done:
                any_timed_out = True
                break
            for fut in done:
                key, region = in_flight.pop(fut)
                active_per_region[region] = max(0, active_per_region[region] - 1)
                _handle_completed_future(fut, key, region)
            if time.monotonic() < deadline_at:
                _fill_workers()

        # Mark any remaining in-flight futures and unsubmitted queued tasks as TIMED_OUT
        def _record_timeout(key: str, region: str) -> None:
            meta = SCANNER_METADATA[key]
            reason = "Collector exceeded scan time budget"
            entry = _scanner_status_entry(key, region, "TIMED_OUT", 0, reason)
            entry["required_permission"] = None
            scanner_statuses.append(entry)
            coverage_failures.append({
                "service": meta["service"],
                "label": meta["label"],
                "region": region,
                "reason": reason,
                "required_permission": None,
                "category": "TIME_BUDGET_EXCEEDED",
            })

        for fut, (key, region) in list(in_flight.items()):
            any_timed_out = True
            fut.cancel()
            _record_timeout(key, region)

        for region in region_order:
            for key in pending_by_region.get(region, []):
                any_timed_out = True
                _record_timeout(key, region)
        completed_cleanly = not any_timed_out
    finally:
        executor.shutdown(wait=completed_cleanly, cancel_futures=not completed_cleanly)

    return resources, scanner_statuses, coverage_failures


def handle_region_batch(event):
    """Sub-worker Lambda handler for parallel multi-region map-reduce scanning.

    Receives already-assumed temporary STS credentials and a small batch of regions
    (typically 4 regions) so each Lambda vCPU handles only ~56 fast I/O calls.
    """
    creds = event["credentials"]
    regions = event.get("regions") or []
    deadline_s = float(event.get("deadline_s", 14.0))
    raw_session = build_isolated_session(
        access_key_id=creds["AccessKeyId"],
        secret_access_key=creds["SecretAccessKey"],
        session_token=creds["SessionToken"],
        region_name=regions[0] if regions else "us-east-1",
    )
    session = CachedSession(raw_session)
    resources, scanner_statuses, coverage_failures = _scan_region_batch_local(
        session, regions, is_real_boto_session=True, deadline_s=deadline_s
    )
    payload = {
        "resources": resources,
        "scanner_statuses": scanner_statuses,
        "coverage_failures": coverage_failures,
    }
    raw_bytes = json.dumps(payload, default=str, separators=(",", ":")).encode("utf-8")
    return {"batch_gz": base64.b64encode(gzip.compress(raw_bytes, compresslevel=4)).decode("ascii")}


def _partition_regions(regions: list[str], max_batches: int = 8) -> list[list[str]]:
    if not regions:
        return []
    n_batches = min(max_batches, len(regions))
    batches = [[] for _ in range(n_batches)]
    for idx, reg in enumerate(regions):
        batches[idx % n_batches].append(reg)
    return [b for b in batches if b]


def run_scan(
    role_arn: str,
    regions=None,
    external_id: str | None = None,
    progress_callback=None,
    fanout_function_arn: str | None = None,
) -> dict:
    scan_started = time.monotonic()
    collection_deadline = scan_started + 20.0  # Fast ceiling while allowing large accounts to complete

    def _emit_progress(stage: str, regions_total: int = 0, regions_done: int = 0, resources_found: int = 0):
        if progress_callback is None:
            return
        try:
            progress_callback({
                "stage": stage,
                "regions_total": regions_total,
                "regions_done": regions_done,
                "resources_found": resources_found,
                "elapsed_ms": int((time.monotonic() - scan_started) * 1000),
            })
        except Exception:
            pass

    validated_arn = validate_role_arn(role_arn)
    validated_ext_id = validate_external_id(external_id)
    raw_session = assume_role(validated_arn, external_id=validated_ext_id)
    is_real_boto_session = isinstance(raw_session, boto3.Session)
    session = CachedSession(raw_session)

    # Use identity verified by STS AssumeRole when available (saves an extra STS RTT)
    account_id = getattr(raw_session, "_aws_clarity_account_id", None)
    caller_arn = getattr(raw_session, "_aws_clarity_caller_arn", None)
    temp_creds = getattr(raw_session, "_aws_clarity_credentials", None)
    if not account_id:
        identity = session.client("sts", region_name="us-east-1").get_caller_identity()
        account_id = identity["Account"]
        caller_arn = identity.get("Arn", "")

    scan_all_regions = regions is None or regions == "all" or regions == ["all"]
    regional_scanners = _get_regional_scanners()

    resources = {key: [] for key in regional_scanners}
    resources["s3_buckets"] = []
    resources["iam_roles"] = []
    resources["iam_users"] = []

    scanner_statuses = []
    coverage_failures = []

    # Pre-warm global + EC2 models once on main thread
    for svc_name in ("ec2", "s3", "iam"):
        try:
            session.client(svc_name, region_name="us-east-1" if svc_name == "ec2" else None)
        except Exception:
            pass

    global_executor = concurrent.futures.ThreadPoolExecutor(max_workers=12)
    global_futures = {
        global_executor.submit(iam.scan_roles, session): ("iam_roles", "global"),
        global_executor.submit(iam.scan_users, session): ("iam_users", "global"),
    }

    if scan_all_regions:
        global_futures[global_executor.submit(s3.scan, session, None)] = ("s3_buckets", "global")
        target_regions, region_discovery = discover_enabled_regions(session)
    else:
        target_regions = list(dict.fromkeys(regions))
        region_discovery = {"mode": "user_selected", "status": "COMPLETE", "count": len(target_regions)}
        global_futures[global_executor.submit(s3.scan, session, target_regions)] = ("s3_buckets", "global")

    if region_discovery.get("status") == "INCOMPLETE":
        coverage_failures.append({
            "service": "EC2",
            "label": "Region Discovery",
            "region": "global",
            "reason": region_discovery.get("reason", "Could not list enabled regions"),
            "required_permission": "ec2:DescribeRegions",
        })

    _emit_progress("SCANNING", len(target_regions), 0, 0)
    regions_done = 0
    total_found = 0

    use_lambda_fanout = (
        bool(fanout_function_arn)
        and is_real_boto_session
        and isinstance(temp_creds, dict)
        and len(target_regions) > 4
    )

    try:
        if use_lambda_fanout:
            # Serverless Map-Reduce: fan out regions across up to 8 concurrent Lambda sub-workers
            # (4 regions each -> 8 dedicated vCPUs with zero GIL contention).
            batches = _partition_regions(target_regions, max_batches=8)
            lambda_client = _get_lambda_client()

            def _invoke_batch(batch_regions: list[str]):
                try:
                    resp = lambda_client.invoke(
                        FunctionName=fanout_function_arn,
                        InvocationType="RequestResponse",
                        Payload=json.dumps({
                            "_invocation_type": "region_batch",
                            "credentials": temp_creds,
                            "regions": batch_regions,
                            "deadline_s": 14.0,
                        }),
                    )
                    if resp.get("FunctionError"):
                        raise RuntimeError(f"Batch worker error: {resp.get('FunctionError')}")
                    body = json.loads(resp["Payload"].read().decode("utf-8"))
                    if isinstance(body, dict) and body.get("batch_gz"):
                        decoded = json.loads(gzip.decompress(base64.b64decode(body["batch_gz"])).decode("utf-8"))
                        return (
                            batch_regions,
                            decoded.get("resources", {}),
                            decoded.get("scanner_statuses", []),
                            decoded.get("coverage_failures", []),
                        )
                    raise RuntimeError("Malformed batch worker response")
                except Exception:
                    # Graceful local fallback if Lambda invoke throttles or fails
                    res, st, fail = _scan_region_batch_local(session, batch_regions, True, deadline_s=12.0)
                    return batch_regions, res, st, fail

            batch_futs = [global_executor.submit(_invoke_batch, b) for b in batches]
            for bfut in concurrent.futures.as_completed(batch_futs):
                batch_regions, b_res, b_statuses, b_failures = bfut.result()
                for key, items in b_res.items():
                    if key in resources and isinstance(items, list):
                        resources[key].extend(items)
                        total_found += len(items)
                scanner_statuses.extend(b_statuses)
                coverage_failures.extend(b_failures)
                regions_done += len(batch_regions)
                _emit_progress("SCANNING", len(target_regions), regions_done, total_found)
        else:
            # Small region list or local/unit-test execution
            b_res, b_statuses, b_failures = _scan_region_batch_local(
                session,
                target_regions,
                is_real_boto_session=is_real_boto_session,
                deadline_s=max(1.0, collection_deadline - time.monotonic()),
            )
            for key, items in b_res.items():
                if key in resources:
                    resources[key].extend(items)
                    total_found += len(items)
            scanner_statuses.extend(b_statuses)
            coverage_failures.extend(b_failures)
            regions_done = len(target_regions)
            _emit_progress("SCANNING", len(target_regions), regions_done, total_found)

        # Collect global IAM + S3 tasks (which have been running concurrently the entire time)
        completed_globals = set()
        remaining = max(1.0, collection_deadline - time.monotonic())
        try:
            for future in concurrent.futures.as_completed(global_futures.keys(), timeout=remaining):
                completed_globals.add(future)
                key, region = global_futures[future]
                meta = SCANNER_METADATA[key]
                try:
                    result = future.result()
                    resources[key].extend(result)
                    total_found += len(result)
                    assessment_errors = _collect_assessment_errors(result)
                    if assessment_errors:
                        reason = "; ".join(f"{name}: {msg}" for name, msg in assessment_errors[:5])
                        scanner_statuses.append(_scanner_status_entry(key, region, "INCOMPLETE", len(result), reason))
                        coverage_failures.append({
                            "service": meta["service"],
                            "label": meta["label"],
                            "region": region,
                            "reason": reason,
                            "required_permission": meta["permission"],
                        })
                    else:
                        scanner_statuses.append(_scanner_status_entry(key, region, "COMPLETED", len(result)))
                except ScannerError as e:
                    resources[key].extend(e.resources)
                    total_found += len(e.resources)
                    state = "INCOMPLETE" if e.resources else "FAILED"
                    scanner_statuses.append(_scanner_status_entry(key, region, state, len(e.resources), str(e)))
                    coverage_failures.append({
                        "service": meta["service"],
                        "label": meta["label"],
                        "region": region,
                        "reason": str(e),
                        "required_permission": meta["permission"],
                    })
                except Exception as e:
                    scanner_statuses.append(_scanner_status_entry(key, region, "FAILED", 0, str(e)))
                    coverage_failures.append({
                        "service": meta["service"],
                        "label": meta["label"],
                        "region": region,
                        "reason": str(e),
                        "required_permission": meta["permission"],
                    })
        except concurrent.futures.TimeoutError:
            pass

        for future, (key, region) in global_futures.items():
            if future in completed_globals:
                continue
            future.cancel()
            meta = SCANNER_METADATA[key]
            reason = "Collector exceeded scan time budget"
            scanner_statuses.append(_scanner_status_entry(key, region, "TIMED_OUT", 0, reason))
            coverage_failures.append({
                "service": meta["service"],
                "label": meta["label"],
                "region": region,
                "reason": reason,
                "required_permission": meta["permission"],
            })
    finally:
        global_executor.shutdown(wait=False, cancel_futures=True)

    _emit_progress("EVALUATING", len(target_regions), len(target_regions), total_found)

    # Deduplicate every resource group by canonical AWS identifier
    for key in list(resources.keys()):
        resources[key] = _deduplicate_resources(resources[key])

    cloudtrail.resolve_shadow_trail_statuses(
        session,
        resources.get("cloudtrail_trails", []),
        target_regions=target_regions,
        scan_all_regions=scan_all_regions,
    )

    # Run deterministic rule evaluation
    resources = evaluate(session, resources, account_id=account_id, scanner_statuses=scanner_statuses)

    all_resources = [
        r
        for group in resources.values()
        if isinstance(group, list)
        for r in group
    ]

    # Record per-resource check failures into coverage_failures (keeping coverage separate from security severity)
    for r in all_resources:
        resource_key = next((k for k, v in resources.items() if isinstance(v, list) and r in v), "")
        error_regions = r.pop("assessment_error_regions", None) or {}
        for chk in (r.get("assessment") or {}).get("checks", []):
            if chk.get("status") == "CHECK_FAILED":
                chk_reason = chk.get("reason", "Check could not complete")
                chk_region = error_regions.get(chk.get("rule_id")) or r.get("region", "global")
                coverage_failures.append({
                    "service": r.get("service", ""),
                    "label": f"{r.get('name')} ({chk.get('rule_id')})",
                    "region": chk_region,
                    "reason": chk_reason,
                    "required_permission": _resolve_check_failure_permission(
                        chk.get("rule_id"),
                        resource_key,
                        chk_region,
                        chk_reason,
                        scanner_statuses=scanner_statuses,
                        coverage_failures=coverage_failures,
                    ),
                })

    # Derive permission_checks summary from actual collector and check outcomes
    permission_checks = _derive_service_permission_checks(
        coverage_failures,
        core_permissions=CORE_PERMISSIONS,
        include_s3_checks=True,
    )

    account_advisories = build_cloudtrail_account_advisories(
        resources.get("cloudtrail_trails", []),
        scanner_statuses,
        target_regions,
        scan_all_regions=scan_all_regions,
        region_discovery=region_discovery,
    )

    is_incomplete = len(coverage_failures) > 0 or any(
        (r.get("assessment") or {}).get("status") == "INCOMPLETE"
        for r in all_resources
    )

    all_issues = [issue for r in all_resources for issue in r.get("issues", [])]
    summary = {
        "total_resources": len(all_resources),
        "critical_issues": sum(1 for r in all_resources if r.get("status") == "CRITICAL"),
        "warnings": sum(1 for r in all_resources if r.get("status") == "WARNING"),
        "unused": sum(1 for r in all_resources if r.get("status") == "UNUSED"),
        "info_observations": sum(1 for i in all_issues if i.get("severity") == "INFO"),
        "healthy": sum(1 for r in all_resources if r.get("status") == "HEALTHY"),
        "incomplete_resources": sum(1 for r in all_resources if r.get("status") == "INCOMPLETE"),
        "security_risks": sum(1 for i in all_issues if i.get("category") == "Security Risk"),
        "operational_concerns": sum(1 for i in all_issues if i.get("category") == "Operational Concern"),
        "potential_cost_waste": sum(
            1
            for i in all_issues
            if i.get("severity") != "INFO" and i.get("category") == "Potential Cost Waste"
        ),
        "cost_risk_findings": sum(
            1
            for i in all_issues
            if i.get("severity") != "INFO"
            and (
                i.get("category") in ("Potential Cost Waste", "Cost Risk", "Unused")
                or (not i.get("category") and i.get("severity") == "UNUSED")
            )
        ),
        "health_score_available": not is_incomplete,
    }

    # Build per-service coverage rollup (10 services)
    service_summary = []
    for svc_entry in SERVICE_COVERAGE_MATRIX:
        svc_name = svc_entry["service"]
        keys = [rt["key"] for rt in svc_entry["resource_types"]]
        svc_statuses = [s for s in scanner_statuses if s["key"] in keys]
        svc_resources = [r for k in keys for r in resources.get(k, [])]
        svc_resources_count = len(svc_resources)
        svc_has_incomplete_resource = any(
            r.get("status") == "INCOMPLETE"
            or (r.get("assessment") or {}).get("status") == "INCOMPLETE"
            for r in svc_resources
        )
        svc_failures = [f for f in coverage_failures if f.get("service") == svc_name]
        svc_state = (
            "INCOMPLETE"
            if (
                svc_failures
                or svc_has_incomplete_resource
                or any(s["status"] != "COMPLETED" for s in svc_statuses)
            )
            else "COMPLETE"
        )
        service_summary.append({
            "service": svc_name,
            "scope": svc_entry["scope"],
            "status": svc_state,
            "resource_count": svc_resources_count,
            "failure_count": len(svc_failures),
            "resource_types": svc_entry["resource_types"],
        })

    failed_region_set = {
        s["region"]
        for s in scanner_statuses
        if s.get("region") in target_regions and s.get("status") != "COMPLETED"
    }
    regions_succeeded = [r for r in target_regions if r not in failed_region_set]
    regions_failed = [r for r in target_regions if r in failed_region_set]

    coverage = {
        "status": "INCOMPLETE" if is_incomplete else "COMPLETE",
        "is_partial": is_incomplete,
        "region_discovery": region_discovery,
        "regions_scanned": target_regions,
        "regions_succeeded": regions_succeeded,
        "regions_failed": regions_failed,
        "services_supported": [s["service"] for s in SERVICE_COVERAGE_MATRIX],
        "services_scanned": sorted({s["service"] for s in scanner_statuses if s["status"] in ("COMPLETED", "INCOMPLETE")}),
        "services_complete": [s["service"] for s in service_summary if s["status"] == "COMPLETE"],
        "service_matrix": SERVICE_COVERAGE_MATRIX,
        "service_summary": service_summary,
        "resources_inspected": len(all_resources),
        "findings_detected": len(all_issues),
        "failures": coverage_failures,
        "unsupported_services": OUT_OF_SCOPE_DISCLOSURES,
        "scanner_statuses": scanner_statuses,
        "rules_catalog": get_rules_catalog(),
    }

    return {
        "status": "INCOMPLETE" if is_incomplete else "COMPLETE",
        "account_id": account_id,
        "caller_arn": caller_arn,
        "region": "all-enabled-regions" if scan_all_regions else (target_regions[0] if len(target_regions) == 1 else "multi-region"),
        "regions": target_regions,
        "scanned_at": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "scan_duration_ms": int((time.monotonic() - scan_started) * 1000),
        "partial": is_incomplete,
        "summary": summary,
        "account_advisories": account_advisories,
        "coverage": coverage,
        "permission_checks": permission_checks,
        "resources": resources,
    }


def _is_scans_enabled() -> bool:
    return os.environ.get("SCANS_ENABLED", "true").strip().lower() not in ("false", "0", "no", "off")


def _get_int_env(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default


def _check_and_record_cooldown(
    table,
    role_arn: str,
    prefix: str = "ratelimit",
    cooldown_s: int | None = None,
) -> tuple[bool, int]:
    """Atomically enforce per-role cooldown using only a SHA-256 hash of the Role ARN.
    Uses a conditional PutItem (1 WCU, 0 RCU on allowed requests) to prevent race conditions.
    Never stores the raw Role ARN or External ID in DynamoDB.
    """
    resolved_cooldown = (
        _get_int_env("SCAN_COOLDOWN_SECONDS", 15) if cooldown_s is None else cooldown_s
    )
    if resolved_cooldown <= 0 or table is None:
        return True, 0
    now = int(time.time())
    cutoff = now - resolved_cooldown
    role_digest = hashlib.sha256(role_arn.encode("utf-8")).hexdigest()[:24]
    key_id = f"{prefix}#{role_digest}"
    try:
        table.put_item(
            Item={
                "scan_id": key_id,
                "last_scan_at": now,
                "expires_at": now + max(resolved_cooldown * 2, 60),
            },
            ConditionExpression="attribute_not_exists(last_scan_at) OR last_scan_at <= :cutoff",
            ExpressionAttributeValues={":cutoff": cutoff},
        )
        return True, 0
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            retry_after = resolved_cooldown
            try:
                resp = table.get_item(Key={"scan_id": key_id})
                item = resp.get("Item") if isinstance(resp, dict) else None
                if isinstance(item, dict) and isinstance(item.get("last_scan_at"), (int, float, Decimal)):
                    elapsed = now - int(item["last_scan_at"])
                    retry_after = max(1, resolved_cooldown - max(0, elapsed))
            except Exception:
                pass
            return False, retry_after
        # Fail open on transient DynamoDB errors so legitimate scans are not broken
        return True, 0
    except Exception:
        return True, 0


def _acquire_concurrency_slot(table) -> bool:
    """Atomically acquire a concurrency slot using conditional DynamoDB UpdateItem.
    Prevents burst race conditions and consumes 1 WCU / 0 RCU on normal requests.
    """
    max_concurrent = _get_int_env("MAX_CONCURRENT_SCANS", 3)
    if max_concurrent <= 0 or table is None:
        return True
    now = int(time.time())
    stale_before = now - 180
    guard_key = {"scan_id": "guard#active_scans"}
    try:
        table.update_item(
            Key=guard_key,
            UpdateExpression="SET active_count = if_not_exists(active_count, :zero) + :one, updated_at = :now, expires_at = :exp",
            ConditionExpression="attribute_not_exists(active_count) OR active_count < :max",
            ExpressionAttributeValues={
                ":zero": 0,
                ":one": 1,
                ":max": max_concurrent,
                ":now": now,
                ":exp": now + 300,
            },
        )
        return True
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
            return True
        # Counter reached max_concurrent; atomically reset ONLY if stale (>180s without update)
        try:
            table.update_item(
                Key=guard_key,
                UpdateExpression="SET active_count = :one, updated_at = :now, expires_at = :exp",
                ConditionExpression="attribute_exists(updated_at) AND updated_at < :stale_before",
                ExpressionAttributeValues={
                    ":one": 1,
                    ":now": now,
                    ":exp": now + 300,
                    ":stale_before": stale_before,
                },
            )
            return True
        except ClientError as reset_err:
            if reset_err.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                return False
            return True
        except Exception:
            return True
    except Exception:
        return True


def _release_concurrency_slot(table):
    if _get_int_env("MAX_CONCURRENT_SCANS", 3) <= 0 or table is None:
        return
    now = int(time.time())
    guard_key = {"scan_id": "guard#active_scans"}
    try:
        table.update_item(
            Key=guard_key,
            UpdateExpression="SET active_count = active_count - :one, updated_at = :now, expires_at = :exp",
            ConditionExpression="attribute_exists(active_count) AND active_count > :zero",
            ExpressionAttributeValues={
                ":one": 1,
                ":zero": 0,
                ":now": now,
                ":exp": now + 300,
            },
        )
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return
    except Exception:
        pass


def _mark_failed(table, scan_id: str, error_code: str, message: str):
    table.update_item(
        Key={"scan_id": scan_id},
        UpdateExpression="SET #s = :s, #e = :e, #c = :c",
        ExpressionAttributeNames={"#s": "status", "#e": "error_message", "#c": "error_code"},
        ExpressionAttributeValues={":s": "FAILED", ":e": message, ":c": error_code},
    )


def handle_trigger(event, context):
    if not _is_scans_enabled():
        return _response(503, {
            "status": "error",
            "error_code": "SCANS_PAUSED",
            "message": "Live account scans are temporarily paused to protect free hosting limits. You can still explore the interactive Demo Mode.",
        })

    try:
        body = json.loads(event.get("body") or "{}")
        role_arn = validate_role_arn(body.get("role_arn", ""))
        external_id = validate_external_id(body.get("external_id"))
    except json.JSONDecodeError:
        return _response(400, {
            "status": "error",
            "error_code": "INVALID_REQUEST",
            "message": "Request body must be valid JSON.",
        })
    except InvalidRoleARNError as e:
        return _response(400, {
            "status": "error",
            "error_code": "INVALID_ROLE_ARN",
            "message": str(e),
        })

    # Synchronous connection verification & permission pre-check (parallelized)
    if body.get("action") == "precheck" or body.get("is_precheck") is True:
        precheck_table = None
        try:
            precheck_table = _get_table()
        except Exception:
            precheck_table = None
        precheck_cooldown = _get_int_env("PRECHECK_COOLDOWN_SECONDS", 3)
        precheck_allowed, precheck_retry = _check_and_record_cooldown(
            precheck_table, role_arn, prefix="precheck", cooldown_s=precheck_cooldown
        )
        if not precheck_allowed:
            return _response(429, {
                "status": "error",
                "error_code": "RATE_LIMITED",
                "retry_after_seconds": precheck_retry,
                "message": f"Please wait {precheck_retry} second{'s' if precheck_retry != 1 else ''} before verifying this role again.",
            })
        try:
            raw_session = assume_role(role_arn, external_id=external_id)
            session = CachedSession(raw_session)
            account_id = getattr(raw_session, "_aws_clarity_account_id", None)
            caller_arn = getattr(raw_session, "_aws_clarity_caller_arn", None)
            if not account_id:
                identity = session.client("sts", config=SCAN_BOTO_CONFIG).get_caller_identity()
                account_id = identity["Account"]
                caller_arn = identity.get("Arn", "")
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
                f_regions = ex.submit(discover_enabled_regions, session)
                f_perms = ex.submit(validate_permissions, session)
                enabled_regions, region_discovery = f_regions.result()
                permission_checks = f_perms.result()
            return _response(200, {
                "status": "success",
                "account_id": account_id,
                "caller_arn": caller_arn,
                "enabled_regions": enabled_regions,
                "region_discovery": region_discovery,
                "permission_checks": permission_checks,
            })
        except AssumeRoleError:
            return _response(400, {
                "status": "error",
                "error_code": "ASSUME_ROLE_FAILED",
                "message": "Could not assume the provided role. Verify the trust policy, App Account ID, and External ID.",
            })
        except Exception:
            return _response(500, {
                "status": "error",
                "error_code": "INTERNAL_ERROR",
                "message": "Account verification encountered an unexpected error. Please try again.",
            })

    # Default to scanning ALL enabled AWS regions unless specific regions are requested
    raw_regions = body.get("regions", "all")
    if raw_regions is None or raw_regions == "all" or raw_regions == ["all"]:
        regions_payload = "all"
    elif isinstance(raw_regions, list) and len(raw_regions) > 0 and all(isinstance(r, str) and r.strip() for r in raw_regions):
        regions_payload = [r.strip() for r in raw_regions]
    else:
        return _response(400, {
            "status": "error",
            "error_code": "NO_REGIONS_SELECTED",
            "message": "Specify 'all' to scan all enabled AWS regions, or provide a valid list of region IDs.",
        })

    guard_table = None
    try:
        guard_table = _get_table()
    except Exception:
        guard_table = None

    # Enforce per-role cooldown & concurrent-scan cap to protect free usage allowances
    allowed, retry_after = _check_and_record_cooldown(guard_table, role_arn)
    if not allowed:
        return _response(429, {
            "status": "error",
            "error_code": "RATE_LIMITED",
            "retry_after_seconds": retry_after,
            "message": f"Please wait {retry_after} second{'s' if retry_after != 1 else ''} before starting another scan for this role.",
        })

    if not _acquire_concurrency_slot(guard_table):
        return _response(429, {
            "status": "error",
            "error_code": "TOO_MANY_CONCURRENT_SCANS",
            "message": "Too many scans are currently running. Please wait a few seconds and try again.",
        })

    # Fast synchronous path (1 HTTP round-trip, zero inventory persistence, 8-worker map-reduce)
    if body.get("sync") is True:
        try:
            fanout_arn = getattr(context, "invoked_function_arn", None)
            result = run_scan(
                role_arn,
                regions_payload,
                external_id=external_id,
                fanout_function_arn=fanout_arn,
            )
            final_state = "INCOMPLETE" if result.get("partial") else "COMPLETE"
            return _response(200, {**result, "scan_state": final_state})
        except AssumeRoleError:
            return _response(400, {
                "status": "error",
                "error_code": "ASSUME_ROLE_FAILED",
                "message": "Could not assume the provided role. Verify the trust policy, App Account ID, and External ID.",
            })
        except PermissionDeniedError:
            return _response(403, {
                "status": "error",
                "error_code": "PERMISSION_DENIED",
                "message": "The role was assumed but lacks required read permissions.",
            })
        except Exception:
            return _response(500, {
                "status": "error",
                "error_code": "INTERNAL_ERROR",
                "message": "The scan encountered an unexpected error. Please try again.",
            })
        finally:
            _release_concurrency_slot(guard_table)

    table = guard_table if guard_table is not None else _get_table()
    scan_id = str(uuid.uuid4())
    scan_token, token_hash = generate_scan_token()

    # Store only scan metadata + token hash (never store role_arn or external_id in DynamoDB)
    table.put_item(Item={
        "scan_id": scan_id,
        "token_hash": token_hash,
        "status": "PENDING",
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "expires_at": int(time.time()) + 3600,
    })

    try:
        _get_lambda_client().invoke(
            FunctionName=context.invoked_function_arn,
            InvocationType="Event",
            Payload=json.dumps({
                "_invocation_type": "worker",
                "scan_id": scan_id,
                "role_arn": role_arn,
                "external_id": external_id,
                "regions": regions_payload,
                "function_arn": context.invoked_function_arn,
            }),
        )
    except Exception:
        _release_concurrency_slot(table)
        _mark_failed(table, scan_id, "INTERNAL_ERROR", "Failed to start background scan worker.")

    return _response(202, {
        "status": "PENDING",
        "scan_id": scan_id,
        "scan_token": scan_token,
    })


def handle_worker(event, context=None):
    scan_id = event["scan_id"]
    role_arn = event["role_arn"]
    external_id = event.get("external_id")
    regions = event.get("regions", "all")
    fanout_arn = event.get("function_arn") or getattr(context, "invoked_function_arn", None)
    table = _get_table()
    table.update_item(
        Key={"scan_id": scan_id},
        UpdateExpression="SET #s = :s, #p = :p",
        ExpressionAttributeNames={"#s": "status", "#p": "progress"},
        ExpressionAttributeValues={
            ":s": "RUNNING",
            ":p": {"stage": "DISCOVERING", "regions_total": 0, "regions_done": 0, "resources_found": 0, "elapsed_ms": 0},
        },
    )

    def _update_progress(progress: dict):
        try:
            table.update_item(
                Key={"scan_id": scan_id},
                UpdateExpression="SET #p = :p",
                ExpressionAttributeNames={"#p": "progress"},
                ExpressionAttributeValues={":p": progress},
            )
        except Exception:
            pass

    try:
        result = run_scan(
            role_arn,
            regions,
            external_id=external_id,
            progress_callback=_update_progress,
            fanout_function_arn=fanout_arn,
        )
        encoded = _encode_result(result)
        final_state = "INCOMPLETE" if result.get("partial") else "COMPLETE"
        table.update_item(
            Key={"scan_id": scan_id},
            UpdateExpression="SET #s = :s, #r = :r",
            ExpressionAttributeNames={"#s": "status", "#r": "result_gz"},
            ExpressionAttributeValues={":s": final_state, ":r": encoded},
        )
    except AssumeRoleError:
        _mark_failed(
            table,
            scan_id,
            "ASSUME_ROLE_FAILED",
            "Could not assume the provided role. Verify the trust policy, App Account ID, and External ID.",
        )
    except PermissionDeniedError:
        _mark_failed(
            table,
            scan_id,
            "PERMISSION_DENIED",
            "The role was assumed but lacks required read permissions.",
        )
    except Exception:
        _mark_failed(table, scan_id, "INTERNAL_ERROR", "The scan encountered an unexpected error. Please try again.")
    finally:
        _release_concurrency_slot(table)


def _normalize_progress(raw_progress):
    if not isinstance(raw_progress, dict):
        return None
    return {
        k: (int(v) if isinstance(v, Decimal) else v)
        for k, v in raw_progress.items()
    }


def handle_status(event):
    scan_id = (event.get("pathParameters") or {}).get("scan_id")
    if not scan_id or not isinstance(scan_id, str) or not SCAN_ID_UUID_RE.match(scan_id.strip()):
        return _response(400, {
            "status": "error",
            "error_code": "INVALID_SCAN_ID",
            "message": "Invalid or missing scan_id.",
        })
    scan_id = scan_id.strip()

    # Extract tenant isolation token (case-insensitive HTTP headers)
    headers = {str(k).lower(): v for k, v in (event.get("headers") or {}).items()}
    provided_token = headers.get("x-scan-token")

    table = _get_table()
    item = table.get_item(Key={"scan_id": scan_id}).get("Item")

    if not item:
        return _response(404, {"status": "error", "message": "Scan not found or expired"})

    # Always require per-scan tenant isolation via constant-time token hash comparison
    expected_hash = item.get("token_hash")
    if not expected_hash or not verify_scan_token(provided_token, expected_hash):
        return _response(403, {
            "status": "error",
            "error_code": "UNAUTHORIZED_SCAN_ACCESS",
            "message": "Invalid or missing scan access token.",
        })

    if item["status"] in ("COMPLETE", "INCOMPLETE"):
        decoded = _decode_result(item)
        return _response(200, {**decoded, "scan_state": item["status"]})
    if item["status"] == "FAILED":
        return _response(200, {
            "status": "FAILED",
            "error_code": item.get("error_code", "INTERNAL_ERROR"),
            "message": item.get("error_message", "Unknown error"),
        })

    return _response(200, {
        "status": item["status"],
        "progress": _normalize_progress(item.get("progress")),
    })


def handler(event, context):
    if event.get("_invocation_type") == "region_batch":
        return handle_region_batch(event)
    if event.get("_invocation_type") == "worker":
        return handle_worker(event, context)
    if event.get("httpMethod") == "GET" and event.get("resource") == "/scan/{scan_id}/status":
        return handle_status(event)
    return handle_trigger(event, context)


def _response(status_code: int, payload: dict) -> dict:
    return {
        "statusCode": status_code,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Headers": "Content-Type,X-Scan-Token",
            "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
            "Cache-Control": "no-store",
        },
        "body": json.dumps(payload, default=str),
    }
