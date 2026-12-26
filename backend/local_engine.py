"""Local-first AWS Clarity scanning engine.

Reuses the exact existing 10-service collectors (`scanner/*`) and deterministic
rule engine (`scanner/misconfig.py`) directly on the customer's workstation
using the standard AWS SDK credential provider chain (AWS CLI profiles,
IAM Identity Center / SSO, environment credentials, or a customer-owned role).

Privacy, safety & cost guarantees:
- Communicates ONLY with official AWS service endpoints via boto3/botocore.
- Enforces an explicit client-layer AWS API operation allowlist (`api_guard.py`).
- Refuses AWS account root credentials unless `--allow-root` is explicitly passed.
- Never sends credentials, metadata, or reports to AWS Clarity servers.
- Never prints or writes AWS access keys, secret keys, or session tokens.
- Skips S3 API checks by default (`SKIPPED_OPTIONAL`) because AWS S3 bills
  LIST/GET API requests outside the 12-month S3 Free Tier; requires explicit
  customer opt-in (`include_s3_checks=True` and `confirm_s3_request_costs=True`).
"""

import concurrent.futures
import datetime
import re
import socket
import time
import boto3
from botocore.config import Config
from botocore.exceptions import (
    ClientError,
    ConnectTimeoutError,
    ConnectionError as BotocoreConnectionError,
    EndpointConnectionError,
    InvalidProxiesConfigError,
    NoCredentialsError,
    ProfileNotFound,
    ProxyConnectionError,
    ReadTimeoutError,
    SSLError as BotocoreSSLError,
    TokenRetrievalError,
)

from api_guard import (
    ALLOWED_AWS_OPERATIONS,
    get_allowed_iam_actions,
    wrap_client_with_guard,
)
from exceptions import AssumeRoleError, InvalidRoleARNError, RootIdentityBlockedError, ScannerError
from lambda_handler import (
    CORE_PERMISSIONS,
    OUT_OF_SCOPE_DISCLOSURES,
    SCANNER_METADATA,
    _collect_assessment_errors,
    _deduplicate_resources,
    _derive_service_permission_checks,
    _get_regional_scanners,
    _is_authorization_denial_message,
    _is_connectivity_error_message,
    _resolve_check_failure_permission,
    _scan_region_batch_local,
    _scanner_status_entry,
    classify_coverage_failure,
    discover_enabled_regions,
    summarize_coverage_failures,
)
from scanner import iam, s3
from scanner.misconfig import SERVICE_COVERAGE_MATRIX, evaluate, get_rules_catalog
from utils import (
    CachedSession,
    SCAN_BOTO_CONFIG,
    redact_credential_strings,
    validate_commercial_aws_partition,
    validate_external_id,
    validate_role_arn,
)

# Workstation-friendly timeouts & pool size (avoids false timeouts on home/office broadband)
LOCAL_BOTO_CONFIG = Config(
    connect_timeout=4.0,
    read_timeout=12.0,
    max_pool_connections=32,
    retries={"max_attempts": 2, "mode": "standard"},
)

# Bounded regional/probe worker concurrency for local scans (reduces DNS/TLS burst pressure)
LOCAL_REGIONAL_MAX_WORKERS = 12
LOCAL_SCAN_DEADLINE_MIN_S = 90.0
LOCAL_SCAN_DEADLINE_MAX_S = 180.0


def compute_local_scan_deadline(region_count: int) -> float:
    """Compute deterministic region-scaled local scan deadline in seconds.

    Formula: max(90, min(180, 30 + 4.5 * N)), rounded consistently to 1 decimal place.
    """
    n = max(0, int(region_count))
    scaled = 30.0 + (4.5 * n)
    bounded = max(LOCAL_SCAN_DEADLINE_MIN_S, min(LOCAL_SCAN_DEADLINE_MAX_S, scaled))
    return round(bounded, 1)

REPORT_SCHEMA_VERSION = "aws-clarity-report/v1"
CLI_VERSION = "1.1.7"

# Derived directly from `api_guard.ALLOWED_AWS_OPERATIONS` so runtime guard & IAM policy never drift.
DEFAULT_ZERO_COST_IAM_ACTIONS = get_allowed_iam_actions(include_s3=False)
OPTIONAL_S3_IAM_ACTIONS = [
    entry.iam_action for entry in ALLOWED_AWS_OPERATIONS if entry.optional_s3
]

S3_OPTIONAL_COST_NOTICE = (
    "Optional S3 checks call 1 s3:ListAllMyBuckets (LIST) plus 5 GetBucket* (GET) "
    "requests per bucket. Outside an account's 12-month S3 Free Tier (2,000 LIST / "
    "20,000 GET requests/mo), AWS S3 standard list pricing is $0.005 per 1,000 LIST "
    "requests and $0.0004 per 1,000 GET requests (e.g., ~$0.00004 for 20 buckets). "
    "No s3:ListBucket or s3:GetObject calls are ever made."
)

_ROOT_ARN_RE = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:root$")
_ACCOUNT_IN_ARN_RE = re.compile(r"(arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:)(\d{12})(:)")
_IDENTITY_NAME_RE = re.compile(
    r"^arn:aws[a-z-]*:(?:iam|sts)::\d{12}:(?:user|role|assumed-role|federated-user)/(.+)$"
)


def mask_account_id(account_id: str | None) -> str:
    """Mask a 12-digit AWS account ID for safer terminal display (e.g. ********9012)."""
    raw = str(account_id or "").strip()
    if len(raw) == 12 and raw.isdigit():
        return f"********{raw[-4:]}"
    if len(raw) > 4:
        return f"{'*' * (len(raw) - 4)}{raw[-4:]}"
    return raw or "unknown"


def mask_caller_arn(caller_arn: str | None) -> str:
    """Mask the 12-digit AWS account ID inside a caller ARN."""
    raw = str(caller_arn or "").strip()
    if not raw:
        return "unknown"
    return _ACCOUNT_IN_ARN_RE.sub(lambda m: f"{m.group(1)}********{m.group(2)[-4:]}{m.group(3)}", raw)


def is_root_arn(caller_arn: str | None) -> bool:
    """Return True strictly when sts:GetCallerIdentity Arn is the AWS account root user."""
    return bool(_ROOT_ARN_RE.match(str(caller_arn or "").strip()))


def is_likely_admin_name_heuristic(caller_arn: str | None) -> bool:
    """NAME HEURISTIC ONLY: checks whether the user/role/assumed-role name contains 'admin'.

    Makes zero extra IAM or AWS API calls. Never determines effective permissions,
    and never assumes any non-matching role name (including 'ReadOnly') is actually read-only.
    """
    raw = str(caller_arn or "").strip()
    match = _IDENTITY_NAME_RE.match(raw)
    if not match:
        return False
    identity_tail = match.group(1)
    # Check user name, role path/name, or assumed-role name (exclude session name after second slash if assumed-role)
    parts = identity_tail.split("/")
    if ":assumed-role/" in raw and len(parts) >= 2:
        name_to_check = parts[0]
    else:
        name_to_check = identity_tail
    return "admin" in name_to_check.lower()


def format_root_refusal_message(caller_arn: str) -> str:
    return (
        f"Refused to run with AWS account root credentials ({mask_caller_arn(caller_arn)}).\n"
        "  Why: The AWS account root user has unrestricted control over your entire account and billing.\n"
        "  AWS best practice is to never use root credentials for routine tools or assessments.\n"
        "  Recommended: Sign in with a dedicated read-only IAM role or IAM Identity Center (SSO) profile.\n"
        "    Inspect exact read-only permissions : aws-clarity policy --zero-cost-only\n"
        "    Least-privilege CloudFormation role : infra/aws-clarity-readonly-role.yaml\n"
        "  If you understand the risk and explicitly choose to proceed anyway, pass --allow-root."
    )


def format_admin_heuristic_warning(caller_arn: str) -> str:
    return (
        f"WARNING (name heuristic only): Your caller ARN ({mask_caller_arn(caller_arn)}) includes 'admin' in its name.\n"
        "  Recommended: Use a dedicated read-only IAM role instead of a high-privilege identity.\n"
        "    Inspect exact read-only permissions : aws-clarity policy --zero-cost-only\n"
        "    Least-privilege CloudFormation role : infra/aws-clarity-readonly-role.yaml\n"
        "  Note: This check is a NAME HEURISTIC ONLY based solely on your caller ARN. AWS Clarity makes\n"
        "  zero extra IAM API calls to evaluate effective permissions, cannot prove this identity is an\n"
        "  administrator, and never assumes a role is read-only because its name contains 'ReadOnly'\n"
        "  (SCPs, permission boundaries, and session policies determine actual access)."
    )


def describe_credential_source(
    session,
    profile: str | None = None,
    role_arn: str | None = None,
) -> str:
    """Describe the active credential source metadata without ever reading secret values."""
    if role_arn:
        base_desc = f"profile '{profile}'" if profile else "default AWS credential chain"
        return f"assumed customer role via {base_desc} (local STS AssumeRole)"

    method = ""
    try:
        bc_sess = getattr(session, "_session", None)
        if bc_sess is not None and hasattr(bc_sess, "get_credentials"):
            creds = bc_sess.get_credentials()
            method = str(getattr(creds, "method", "") or "").strip()
    except Exception:
        method = ""

    if profile and method:
        return f"AWS CLI profile '{profile}' ({method})"
    if profile:
        return f"AWS CLI profile '{profile}'"
    if method:
        return f"default AWS credential chain ({method})"
    return "default AWS credential chain"


def enforce_identity_guards(identity: dict, allow_root: bool = False) -> dict:
    """Enforce root block (unless allow_root=True) and compute admin name-heuristic status."""
    caller_arn = str(identity.get("caller_arn") or "")
    if is_root_arn(caller_arn) and not allow_root:
        raise RootIdentityBlockedError(format_root_refusal_message(caller_arn))
    return {
        "is_root": is_root_arn(caller_arn),
        "admin_name_heuristic": is_likely_admin_name_heuristic(caller_arn),
    }


def build_policy_document(include_s3: bool = True) -> dict:
    """Return the exact least-privilege read-only IAM policy JSON derived from api_guard."""
    actions = get_allowed_iam_actions(include_s3=include_s3)
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AWSClarityLocalReadOnlyMetadata",
                "Effect": "Allow",
                "Action": actions,
                "Resource": "*",
            }
        ],
    }


def create_local_session(
    profile: str | None = None,
    role_arn: str | None = None,
    external_id: str | None = None,
    region_name: str = "us-east-1",
) -> boto3.Session:
    """Create a local boto3.Session using the customer's AWS SDK credential chain.

    Supports AWS CLI profiles, IAM Identity Center / SSO sessions, environment
    credentials, and optional customer-owned read-only role assumption.
    Never silently falls back to ambient credentials when an explicit profile or
    role ARN fails.
    """
    if external_id is not None and not (role_arn and str(role_arn).strip()):
        raise ValueError(
            "`--external-id` cannot be used without `--role-arn`.\n"
            "  Why: The CLI `--external-id` option only applies when AWS Clarity performs local STS AssumeRole via `--role-arn`.\n"
            "  Next: Either pass `--role-arn <RoleArn>` together with `--external-id`, or—if you are using an AWS CLI "
            "shared-config role profile (including MFA role profiles)—configure `external_id = <value>` in "
            "`~/.aws/config` and run with `--profile <name>` only."
        )

    validate_commercial_aws_partition(region_name=region_name)

    try:
        base_session = (
            boto3.Session(profile_name=profile, region_name=region_name)
            if profile
            else boto3.Session(region_name=region_name)
        )
    except ProfileNotFound as exc:
        raise RuntimeError(
            f"AWS CLI profile '{profile}' was not found in ~/.aws/config or ~/.aws/credentials.\n"
            "  Why: The profile name may be misspelled or not configured in your local AWS CLI config.\n"
            "  Refusing to fall back to default credentials so AWS Clarity never scans the wrong account.\n"
            "  Next: Run `aws configure list-profiles` to view configured profiles, then re-run with `--profile <name>`."
        ) from exc

    configured_region = getattr(base_session, "region_name", None)
    if isinstance(configured_region, str) and configured_region.strip():
        validate_commercial_aws_partition(region_name=configured_region)

    if not role_arn:
        return base_session

    validated_arn = validate_role_arn(role_arn)
    raw_sts = base_session.client("sts", region_name=region_name, config=LOCAL_BOTO_CONFIG)
    sts = wrap_client_with_guard(raw_sts, "sts", include_s3=False, allow_assume_role=True)
    assume_kwargs = {
        "RoleArn": validated_arn,
        "RoleSessionName": "AWSClarityLocalScan",
        "DurationSeconds": 3600,
    }
    if external_id is not None:
        assume_kwargs["ExternalId"] = validate_external_id(external_id, allow_default=False)

    try:
        resp = sts.assume_role(**assume_kwargs)
    except NoCredentialsError as exc:
        raise AssumeRoleError(
            f"Could not assume role '{mask_caller_arn(validated_arn)}' because no active AWS credentials were found.\n"
            "  Why: Your source AWS CLI profile or environment credentials are missing or not logged in.\n"
            "  Next: Authenticate your source profile first (for example, `aws sso login --profile <name>` or verify `aws sts get-caller-identity`) and retry."
        ) from exc
    except TokenRetrievalError as exc:
        raise AssumeRoleError(
            f"Could not assume role '{mask_caller_arn(validated_arn)}' because your AWS SSO / IAM Identity Center token expired.\n"
            "  Why: Short-lived SSO sessions expire periodically and must be refreshed before assuming a target role.\n"
            "  Next: Run `aws sso login --profile <name>`, confirm `aws sts get-caller-identity`, and retry."
        ) from exc
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "AccessDenied")
        raw_msg = str(exc.response.get("Error", {}).get("Message") or "")
        mentions_mfa = any(tok in raw_msg.lower() for tok in ("mfa", "multifactorauth"))
        is_expired = code in {"ExpiredToken", "ExpiredTokenException", "InvalidClientTokenId", "SignatureDoesNotMatch"}
        if is_expired:
            raise AssumeRoleError(
                f"Could not assume role '{mask_caller_arn(validated_arn)}' ({code}).\n"
                "  Why: Your active AWS CLI profile credentials are expired or invalid.\n"
                "  Next: Refresh your session (for example, `aws sso login --profile <name>`), verify with `aws sts get-caller-identity`, and retry."
            ) from exc

        mfa_note = (
            "The target role's trust policy appears to require MFA, and the custom `--role-arn` flow does not supply MFA SerialNumber/TokenCode. "
            if mentions_mfa
            else ""
        )
        raise AssumeRoleError(
            f"Could not assume role '{mask_caller_arn(validated_arn)}' ({code}).\n"
            f"  Why: {mfa_note}Common causes include: (1) missing `sts:AssumeRole` permission on your active identity, "
            "(2) an incorrect role trust policy (`TrustedPrincipalArn`), (3) a missing or mismatched `ExternalId`, "
            "(4) a target trust policy requiring MFA (`aws:MultiFactorAuthPresent = true`) — note that `--role-arn` does not pass MFA SerialNumber/TokenCode, "
            "or (5) expired/invalid AWS profile credentials.\n"
            "  Next: Verify the role ARN, trust policy (see infra/aws-clarity-readonly-role.yaml), and `--external-id` if required. "
            "If the target role requires MFA, configure an AWS CLI shared-config role profile in `~/.aws/config` with `source_profile`, `role_arn`, and `mfa_serial` "
            "(plus `external_id` if required) and run `aws-clarity` with `--profile <mfa-role-profile>` only — do NOT combine an MFA role profile with `--role-arn`."
        ) from exc

    creds = resp["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=region_name,
    )


def verify_identity(session) -> dict:
    """Verify active local AWS identity via sts:GetCallerIdentity (never returns credentials)."""
    session_region = getattr(session, "region_name", None)
    if isinstance(session_region, str) and session_region.strip():
        validate_commercial_aws_partition(region_name=session_region)
    try:
        raw_sts = session.client("sts", region_name="us-east-1", config=LOCAL_BOTO_CONFIG)
        sts = wrap_client_with_guard(raw_sts, "sts", include_s3=False)
        ident = sts.get_caller_identity()
        caller_arn = str(ident.get("Arn", ""))
        validate_commercial_aws_partition(caller_arn=caller_arn)
        return {
            "account_id": str(ident["Account"]),
            "caller_arn": caller_arn,
            "user_id": str(ident.get("UserId", "")),
        }
    except NoCredentialsError as exc:
        raise RuntimeError(
            "No active AWS credentials found.\n"
            "  Why: No AWS CLI profile, IAM Identity Center (SSO) session, or AWS environment credentials are active.\n"
            "  Next: Run `aws sso login --profile <name>` or configure a read-only AWS CLI profile, then retry."
        ) from exc
    except TokenRetrievalError as exc:
        raise RuntimeError(
            "Your AWS SSO / IAM Identity Center token has expired or could not be retrieved.\n"
            "  Why: Short-lived AWS SSO sessions expire periodically for security.\n"
            "  Next: Run `aws sso login --profile <name>`, verify with `aws sts get-caller-identity`, and retry."
        ) from exc
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "AuthError")
        raise RuntimeError(
            f"AWS identity check failed ({code}): {redact_credential_strings(str(exc))}\n"
            "  Why: Your session may have expired, credentials may be invalid, or AWS STS may be unreachable.\n"
            "  Next: Verify credentials with `aws sts get-caller-identity` (or refresh via `aws sso login --profile <name>`) and retry."
        ) from exc


def _minimize_report_resources_post_eval(resources: dict) -> None:
    """Prune bulky/sensitive policy & ingress structures after deterministic rule evaluation.

    Findings already retain the exact structured `evidence` fields needed by the user.
    """
    for role in resources.get("iam_roles", []) or []:
        raw = role.get("raw")
        if not isinstance(raw, dict):
            continue
        inline = raw.pop("inline_policies", None)
        if isinstance(inline, dict):
            raw["inline_policy_names"] = sorted(str(k) for k in inline.keys())
            raw["inline_policy_count"] = len(inline)
        trust = raw.pop("trust_policy", None)
        if isinstance(trust, dict):
            stmts = trust.get("Statement", [])
            if isinstance(stmts, dict):
                stmts = [stmts]
            raw["trust_statement_count"] = len(stmts) if isinstance(stmts, list) else 0

    for user in resources.get("iam_users", []) or []:
        raw = user.get("raw")
        if not isinstance(raw, dict):
            continue
        inline = raw.pop("inline_policies", None)
        if isinstance(inline, dict):
            raw["inline_policy_names"] = sorted(str(k) for k in inline.keys())
            raw["inline_policy_count"] = len(inline)


# Explicit audit matrix mapping all 10 supported AWS services to their exact IAM actions
# (28 service-level default actions + 1 STS identity action = 29 default, plus 6 optional S3 = 35 total).
DOCTOR_SERVICE_ACTION_MATRIX: dict[str, tuple[str, ...]] = {
    "EC2": (
        "ec2:DescribeRegions",
        "ec2:DescribeInstances",
        "ec2:DescribeAddresses",
        "ec2:DescribeSecurityGroups",
    ),
    "VPC": (
        "ec2:DescribeVpcs",
        "ec2:DescribeInternetGateways",
        "ec2:DescribeNatGateways",
    ),
    "S3": (
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketAcl",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketPublicAccessBlock",
    ),
    "IAM": (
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
    ),
    "Lambda": ("lambda:ListFunctions",),
    "RDS": ("rds:DescribeDBInstances",),
    "DynamoDB": (
        "dynamodb:ListTables",
        "dynamodb:DescribeTable",
    ),
    "EBS": (
        "ec2:DescribeVolumes",
        "ec2:DescribeSnapshots",
    ),
    "CloudWatch": (
        "cloudwatch:DescribeAlarms",
        "logs:DescribeLogGroups",
    ),
    "CloudTrail": (
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
    ),
}

_NON_EMPTY_STR = lambda v: isinstance(v, str) and bool(v.strip())  # noqa: E731

# Conservative allowlist of AWS ClientError codes that indicate authorization denial.
# Unknown service errors, throttling, timeouts, and transport failures are NEVER
# classified as MISSING IAM permissions — they become UNAVAILABLE instead.
_AUTHORIZATION_DENIAL_CODES = frozenset({
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "UnauthorizedException",
    "Client.UnauthorizedOperation",
})

_THROTTLING_ERROR_CODES = frozenset({
    "BandwidthLimitExceeded",
    "EC2ThrottledException",
    "LimitExceededException",
    "ProvisionedThroughputExceededException",
    "RequestLimitExceeded",
    "RequestThrottled",
    "RequestThrottledException",
    "SlowDown",
    "ThrottledException",
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
})

_TRANSIENT_SERVICE_ERROR_CODES = frozenset({
    "InternalError",
    "InternalFailure",
    "PriorRequestNotComplete",
    "RequestTimeout",
    "RequestTimeoutException",
    "ServiceUnavailable",
    "ServiceUnavailableException",
})


def _format_unavailable_transport_message(action: str, exc: Exception) -> str:
    """Build a redacted, actionable non-permission message for transport/probe failures."""
    safe_detail = redact_credential_strings(str(exc))
    if isinstance(exc, (ProxyConnectionError, InvalidProxiesConfigError)):
        return (
            f"Could not verify {action}: HTTPS proxy connection failed ({type(exc).__name__}: {safe_detail}). "
            "Check HTTPS_PROXY / NO_PROXY settings and proxy reachability (do not modify IAM policies for proxy errors)."
        )
    if isinstance(exc, BotocoreSSLError):
        return (
            f"Could not verify {action}: TLS/certificate verification failed ({type(exc).__name__}: {safe_detail}). "
            "If behind a TLS-inspecting corporate proxy, configure AWS_CA_BUNDLE (do not modify IAM policies for TLS errors)."
        )
    if isinstance(exc, (ConnectTimeoutError, ReadTimeoutError, socket.timeout, TimeoutError)):
        return (
            f"Could not verify {action}: network or response timed out ({type(exc).__name__}). "
            "Check network/VPN/proxy connectivity and re-run `aws-clarity doctor` (do not modify IAM policies for timeouts)."
        )
    if isinstance(exc, socket.gaierror):
        return (
            f"Could not verify {action}: DNS resolution failed ({safe_detail}). "
            "Check DNS, IPv4/IPv6 network routing, or HTTPS_PROXY / NO_PROXY and re-run `aws-clarity doctor`."
        )
    if isinstance(exc, (EndpointConnectionError, BotocoreConnectionError, OSError)):
        return (
            f"Could not verify {action}: AWS endpoint connection failed ({type(exc).__name__}: {safe_detail}). "
            "Check network, IPv4/IPv6, or HTTPS_PROXY / NO_PROXY connectivity and re-run `aws-clarity doctor`."
        )
    return (
        f"Could not verify {action}: probe failed ({type(exc).__name__}: {safe_detail}). "
        "This does not indicate a missing IAM permission; verify connectivity and re-run `aws-clarity doctor`."
    )


def _probe_single_action(
    action: str,
    probe_fn,
    *,
    service: str,
    resource_dependent: bool = False,
    benign_error_codes: frozenset[str] = frozenset(),
) -> tuple[dict, object]:
    """Execute one bounded, read-only IAM action probe and return `(action_result, response)`.

    Conservatively separates authorization denials (`MISSING`) from transient/transport/service
    failures (`UNAVAILABLE`) so connectivity or service issues are never misreported as missing
    IAM permissions.
    """
    try:
        resp = probe_fn()
        return (
            {
                "service": service,
                "action": action,
                "status": "PASSED",
                "resource_dependent": resource_dependent,
            },
            resp,
        )
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code") or "UnknownClientError")
        if code in benign_error_codes:
            return (
                {
                    "service": service,
                    "action": action,
                    "status": "PASSED",
                    "resource_dependent": resource_dependent,
                    "message": f"Permission verified ({code} confirms access without that optional resource config).",
                },
                None,
            )
        if code in _AUTHORIZATION_DENIAL_CODES:
            if resource_dependent:
                msg = (
                    f"Access denied to tested operation/resource for {action} ({code}). "
                    "Denial may stem from IAM identity policies, resource-based policies, SCPs, VPC endpoint policies, or explicit denies."
                )
            else:
                msg = (
                    f"Access denied for {action} ({code}). "
                    "Check IAM identity policies, SCPs, permission boundaries, or explicit denies."
                )
            return (
                {
                    "service": service,
                    "action": action,
                    "status": "MISSING",
                    "resource_dependent": resource_dependent,
                    "error_code": code,
                    "message": msg,
                },
                None,
            )
        if code in _THROTTLING_ERROR_CODES:
            unavail_msg = (
                f"Could not verify {action}: AWS throttled the request ({code}). "
                "Wait briefly and re-run `aws-clarity doctor` (do not modify IAM policies for throttling)."
            )
        elif code in _TRANSIENT_SERVICE_ERROR_CODES:
            unavail_msg = (
                f"Could not verify {action}: temporary AWS service or timeout error ({code}). "
                "Retry `aws-clarity doctor` shortly (do not modify IAM policies for transient service errors)."
            )
        else:
            unavail_msg = (
                f"Could not verify {action}: AWS returned non-authorization error ({code}). "
                "This is not confirmed as a missing IAM permission; check AWS service/region status and retry."
            )
        return (
            {
                "service": service,
                "action": action,
                "status": "UNAVAILABLE",
                "resource_dependent": resource_dependent,
                "error_code": code,
                "message": unavail_msg,
            },
            None,
        )
    except Exception as exc:
        return (
            {
                "service": service,
                "action": action,
                "status": "UNAVAILABLE",
                "resource_dependent": resource_dependent,
                "error_code": type(exc).__name__,
                "message": _format_unavailable_transport_message(action, exc),
            },
            None,
        )


def _not_tested_action(service: str, action: str, reason: str) -> dict:
    return {
        "service": service,
        "action": action,
        "status": "NOT_TESTED",
        "resource_dependent": True,
        "message": reason,
    }


def _skipped_optional_action(service: str, action: str) -> dict:
    return {
        "service": service,
        "action": action,
        "status": "SKIPPED_OPTIONAL",
        "resource_dependent": action != "s3:ListAllMyBuckets",
        "message": (
            "Skipped by default to avoid potential S3 API request charges. "
            "Pass --include-s3-checks (and confirm S3 request costs) to probe S3."
        ),
    }


def _summarize_service_doctor_result(service: str, action_results: list[dict]) -> dict:
    """Roll up per-action probe results honestly across PASSED/MISSING/UNAVAILABLE/NOT_TESTED/SKIPPED_OPTIONAL."""
    capability = (CORE_PERMISSIONS.get(service) or {}).get("capability", service)
    required_actions = [item["action"] for item in action_results]
    passed = [item for item in action_results if item["status"] == "PASSED"]
    missing = [item for item in action_results if item["status"] == "MISSING"]
    unavailable = [item for item in action_results if item["status"] == "UNAVAILABLE"]
    not_tested = [item for item in action_results if item["status"] == "NOT_TESTED"]
    skipped = [item for item in action_results if item["status"] == "SKIPPED_OPTIONAL"]

    if skipped and len(skipped) == len(action_results):
        status = "SKIPPED_OPTIONAL"
        message = (
            "Skipped by default to avoid potential S3 API request charges. "
            "Pass --include-s3-checks (and confirm S3 request costs) to probe S3."
        )
    elif missing:
        status = "MISSING"
        missing_names = ", ".join(item["action"] for item in missing)
        first_err = missing[0].get("error_code") or "AccessDenied"
        notes = []
        if unavailable:
            notes.append(f"{len(unavailable)} probe(s) unavailable")
        if not_tested:
            notes.append(f"{len(not_tested)} dependent action(s) not tested")
        extra = f" ({'; '.join(notes)})" if notes else ""
        message = f"Access denied for action(s): {missing_names} ({first_err}){extra}."
    elif unavailable:
        status = "UNAVAILABLE"
        unavail_names = ", ".join(item["action"] for item in unavailable)
        first_err = unavailable[0].get("error_code") or "Unavailable"
        extra = (
            f" ({len(not_tested)} dependent action(s) not tested)"
            if not_tested
            else ""
        )
        message = (
            f"Could not verify action(s): {unavail_names} ({first_err}){extra} — "
            "probe failed due to network, proxy, timeout, throttling, or AWS service error (not confirmed as missing IAM permission)."
        )
    elif not_tested:
        status = "NOT_TESTED"
        untested_names = ", ".join(item["action"] for item in not_tested)
        message = (
            f"{len(passed)}/{len(action_results)} required action(s) passed; "
            f"{len(not_tested)} not tested because no existing resource was available "
            f"({untested_names}) — verified during scan when matching resources exist."
        )
    else:
        status = "PASSED"
        message = ""

    entry = {
        "service": service,
        "status": status,
        "required_permission": ", ".join(required_actions),
        "capability": capability,
        "actions": action_results,
        "passed_count": len(passed),
        "missing_count": len(missing),
        "unavailable_count": len(unavailable),
        "not_tested_count": len(not_tested),
        "skipped_count": len(skipped),
        "total_actions": len(action_results),
    }
    if missing and missing[0].get("error_code"):
        entry["error_code"] = missing[0]["error_code"]
    elif unavailable and unavailable[0].get("error_code"):
        entry["error_code"] = unavailable[0]["error_code"]
    if message:
        entry["message"] = message
    return entry


def _probe_service_actions(
    service: str,
    cached: CachedSession,
    *,
    probe_region: str,
    region_discovery: dict,
    include_s3_checks: bool,
) -> list[dict]:
    """Execute bounded, truthful per-action probes for one service."""
    if service == "EC2":
        ec2_client = cached.client("ec2", region_name=probe_region, config=LOCAL_BOTO_CONFIG)
        if region_discovery.get("status") == "COMPLETE":
            describe_regions_res = {
                "service": "EC2",
                "action": "ec2:DescribeRegions",
                "status": "PASSED",
                "resource_dependent": False,
            }
        else:
            reg_err_code = str(region_discovery.get("error_code") or "UnknownError")
            is_reg_auth_denial = reg_err_code in _AUTHORIZATION_DENIAL_CODES
            describe_regions_res = {
                "service": "EC2",
                "action": "ec2:DescribeRegions",
                "status": "MISSING" if is_reg_auth_denial else "UNAVAILABLE",
                "resource_dependent": False,
                "error_code": reg_err_code,
                "message": region_discovery.get(
                    "reason",
                    (
                        f"Access denied for ec2:DescribeRegions ({reg_err_code})."
                        if is_reg_auth_denial
                        else f"Could not verify ec2:DescribeRegions ({reg_err_code})."
                    ),
                ),
            }
        res_instances, _ = _probe_single_action(
            "ec2:DescribeInstances",
            lambda: ec2_client.describe_instances(MaxResults=5),
            service="EC2",
        )
        res_addresses, _ = _probe_single_action(
            "ec2:DescribeAddresses",
            lambda: ec2_client.describe_addresses(),
            service="EC2",
        )
        res_sgs, _ = _probe_single_action(
            "ec2:DescribeSecurityGroups",
            lambda: ec2_client.describe_security_groups(MaxResults=5),
            service="EC2",
        )
        return [describe_regions_res, res_instances, res_addresses, res_sgs]

    if service == "VPC":
        ec2_client = cached.client("ec2", region_name=probe_region, config=LOCAL_BOTO_CONFIG)
        res_vpcs, _ = _probe_single_action(
            "ec2:DescribeVpcs",
            lambda: ec2_client.describe_vpcs(MaxResults=5),
            service="VPC",
        )
        res_igws, _ = _probe_single_action(
            "ec2:DescribeInternetGateways",
            lambda: ec2_client.describe_internet_gateways(MaxResults=5),
            service="VPC",
        )
        res_nats, _ = _probe_single_action(
            "ec2:DescribeNatGateways",
            lambda: ec2_client.describe_nat_gateways(MaxResults=5),
            service="VPC",
        )
        return [res_vpcs, res_igws, res_nats]

    if service == "EBS":
        ec2_client = cached.client("ec2", region_name=probe_region, config=LOCAL_BOTO_CONFIG)
        res_vols, _ = _probe_single_action(
            "ec2:DescribeVolumes",
            lambda: ec2_client.describe_volumes(MaxResults=5),
            service="EBS",
        )
        res_snaps, _ = _probe_single_action(
            "ec2:DescribeSnapshots",
            lambda: ec2_client.describe_snapshots(OwnerIds=["self"], MaxResults=5),
            service="EBS",
        )
        return [res_vols, res_snaps]

    if service == "Lambda":
        lam_client = cached.client("lambda", region_name=probe_region, config=LOCAL_BOTO_CONFIG)
        res_fn, _ = _probe_single_action(
            "lambda:ListFunctions",
            lambda: lam_client.list_functions(MaxItems=1),
            service="Lambda",
        )
        return [res_fn]

    if service == "RDS":
        rds_client = cached.client("rds", region_name=probe_region, config=LOCAL_BOTO_CONFIG)
        res_db, _ = _probe_single_action(
            "rds:DescribeDBInstances",
            lambda: rds_client.describe_db_instances(MaxRecords=20),
            service="RDS",
        )
        return [res_db]

    if service == "DynamoDB":
        ddb_client = cached.client("dynamodb", region_name=probe_region, config=LOCAL_BOTO_CONFIG)
        res_list, list_resp = _probe_single_action(
            "dynamodb:ListTables",
            lambda: ddb_client.list_tables(Limit=1),
            service="DynamoDB",
        )
        table_name = None
        if res_list["status"] == "PASSED" and isinstance(list_resp, dict):
            tables = list_resp.get("TableNames")
            if isinstance(tables, list) and tables and _NON_EMPTY_STR(tables[0]):
                table_name = tables[0].strip()

        if table_name:
            res_desc, _ = _probe_single_action(
                "dynamodb:DescribeTable",
                lambda: ddb_client.describe_table(TableName=table_name),
                service="DynamoDB",
                resource_dependent=True,
            )
        else:
            reason = (
                "Cannot test dynamodb:DescribeTable because dynamodb:ListTables failed."
                if res_list["status"] != "PASSED"
                else f"No DynamoDB tables found in {probe_region}; cannot test dynamodb:DescribeTable without inventing a table name."
            )
            res_desc = _not_tested_action("DynamoDB", "dynamodb:DescribeTable", reason)
        return [res_list, res_desc]

    if service == "CloudWatch":
        cw_client = cached.client("cloudwatch", region_name=probe_region, config=LOCAL_BOTO_CONFIG)
        logs_client = cached.client("logs", region_name=probe_region, config=LOCAL_BOTO_CONFIG)
        res_alarms, _ = _probe_single_action(
            "cloudwatch:DescribeAlarms",
            lambda: cw_client.describe_alarms(MaxRecords=1),
            service="CloudWatch",
        )
        res_logs, _ = _probe_single_action(
            "logs:DescribeLogGroups",
            lambda: logs_client.describe_log_groups(limit=1),
            service="CloudWatch",
        )
        return [res_alarms, res_logs]

    if service == "CloudTrail":
        ct_client = cached.client("cloudtrail", region_name=probe_region, config=LOCAL_BOTO_CONFIG)
        res_trails, trails_resp = _probe_single_action(
            "cloudtrail:DescribeTrails",
            lambda: ct_client.describe_trails(includeShadowTrails=False),
            service="CloudTrail",
        )
        trail_id = None
        trail_region = probe_region
        if res_trails["status"] == "PASSED" and isinstance(trails_resp, dict):
            trails = trails_resp.get("trailList")
            if isinstance(trails, list):
                for trail in trails:
                    if not isinstance(trail, dict):
                        continue
                    candidate = trail.get("TrailARN") or trail.get("Name")
                    if _NON_EMPTY_STR(candidate):
                        trail_id = candidate.strip()
                        home_reg = trail.get("HomeRegion")
                        if _NON_EMPTY_STR(home_reg):
                            trail_region = home_reg.strip()
                        break

        if trail_id:
            status_client = cached.client("cloudtrail", region_name=trail_region, config=LOCAL_BOTO_CONFIG)
            res_status, _ = _probe_single_action(
                "cloudtrail:GetTrailStatus",
                lambda: status_client.get_trail_status(Name=trail_id),
                service="CloudTrail",
                resource_dependent=True,
            )
        else:
            reason = (
                "Cannot test cloudtrail:GetTrailStatus because cloudtrail:DescribeTrails failed."
                if res_trails["status"] != "PASSED"
                else f"No CloudTrail trails found in {probe_region}; cannot test cloudtrail:GetTrailStatus without inventing a trail name."
            )
            res_status = _not_tested_action("CloudTrail", "cloudtrail:GetTrailStatus", reason)
        return [res_trails, res_status]

    if service == "IAM":
        iam_client = cached.client("iam", config=LOCAL_BOTO_CONFIG)
        res_roles, roles_resp = _probe_single_action(
            "iam:ListRoles",
            lambda: iam_client.list_roles(MaxItems=1),
            service="IAM",
        )
        role_name = None
        if res_roles["status"] == "PASSED" and isinstance(roles_resp, dict):
            roles = roles_resp.get("Roles")
            if isinstance(roles, list):
                for role in roles:
                    if isinstance(role, dict) and _NON_EMPTY_STR(role.get("RoleName")):
                        role_name = role["RoleName"].strip()
                        break

        if role_name:
            res_role_pols, role_pols_resp = _probe_single_action(
                "iam:ListRolePolicies",
                lambda: iam_client.list_role_policies(RoleName=role_name, MaxItems=1),
                service="IAM",
                resource_dependent=True,
            )
            inline_role_policy = None
            if res_role_pols["status"] == "PASSED" and isinstance(role_pols_resp, dict):
                pol_names = role_pols_resp.get("PolicyNames")
                if isinstance(pol_names, list) and pol_names and _NON_EMPTY_STR(pol_names[0]):
                    inline_role_policy = pol_names[0].strip()

            if inline_role_policy:
                res_get_role_pol, _ = _probe_single_action(
                    "iam:GetRolePolicy",
                    lambda: iam_client.get_role_policy(RoleName=role_name, PolicyName=inline_role_policy),
                    service="IAM",
                    resource_dependent=True,
                )
            else:
                reason = (
                    "Cannot test iam:GetRolePolicy because iam:ListRolePolicies failed."
                    if res_role_pols["status"] != "PASSED"
                    else "Sampled IAM role has no inline policies; cannot test iam:GetRolePolicy without inventing a policy name."
                )
                res_get_role_pol = _not_tested_action("IAM", "iam:GetRolePolicy", reason)

            res_att_role_pols, _ = _probe_single_action(
                "iam:ListAttachedRolePolicies",
                lambda: iam_client.list_attached_role_policies(RoleName=role_name, MaxItems=1),
                service="IAM",
                resource_dependent=True,
            )
        else:
            no_role_reason = (
                "Cannot test role-dependent IAM actions because iam:ListRoles failed."
                if res_roles["status"] != "PASSED"
                else "No IAM roles returned; cannot test role-dependent IAM actions without inventing a role name."
            )
            res_role_pols = _not_tested_action("IAM", "iam:ListRolePolicies", no_role_reason)
            res_get_role_pol = _not_tested_action("IAM", "iam:GetRolePolicy", no_role_reason)
            res_att_role_pols = _not_tested_action("IAM", "iam:ListAttachedRolePolicies", no_role_reason)

        res_users, users_resp = _probe_single_action(
            "iam:ListUsers",
            lambda: iam_client.list_users(MaxItems=1),
            service="IAM",
        )
        user_name = None
        if res_users["status"] == "PASSED" and isinstance(users_resp, dict):
            users = users_resp.get("Users")
            if isinstance(users, list):
                for user in users:
                    if isinstance(user, dict) and _NON_EMPTY_STR(user.get("UserName")):
                        user_name = user["UserName"].strip()
                        break

        if user_name:
            res_login_profile, _ = _probe_single_action(
                "iam:GetLoginProfile",
                lambda: iam_client.get_login_profile(UserName=user_name),
                service="IAM",
                resource_dependent=True,
                benign_error_codes=frozenset({"NoSuchEntity"}),
            )
            res_mfa, _ = _probe_single_action(
                "iam:ListMFADevices",
                lambda: iam_client.list_mfa_devices(UserName=user_name, MaxItems=1),
                service="IAM",
                resource_dependent=True,
            )
            res_keys, _ = _probe_single_action(
                "iam:ListAccessKeys",
                lambda: iam_client.list_access_keys(UserName=user_name, MaxItems=1),
                service="IAM",
                resource_dependent=True,
            )
            res_att_user_pols, _ = _probe_single_action(
                "iam:ListAttachedUserPolicies",
                lambda: iam_client.list_attached_user_policies(UserName=user_name, MaxItems=1),
                service="IAM",
                resource_dependent=True,
            )
            res_user_pols, user_pols_resp = _probe_single_action(
                "iam:ListUserPolicies",
                lambda: iam_client.list_user_policies(UserName=user_name, MaxItems=1),
                service="IAM",
                resource_dependent=True,
            )
            inline_user_policy = None
            if res_user_pols["status"] == "PASSED" and isinstance(user_pols_resp, dict):
                upol_names = user_pols_resp.get("PolicyNames")
                if isinstance(upol_names, list) and upol_names and _NON_EMPTY_STR(upol_names[0]):
                    inline_user_policy = upol_names[0].strip()

            if inline_user_policy:
                res_get_user_pol, _ = _probe_single_action(
                    "iam:GetUserPolicy",
                    lambda: iam_client.get_user_policy(UserName=user_name, PolicyName=inline_user_policy),
                    service="IAM",
                    resource_dependent=True,
                )
            else:
                reason = (
                    "Cannot test iam:GetUserPolicy because iam:ListUserPolicies failed."
                    if res_user_pols["status"] != "PASSED"
                    else "Sampled IAM user has no inline policies; cannot test iam:GetUserPolicy without inventing a policy name."
                )
                res_get_user_pol = _not_tested_action("IAM", "iam:GetUserPolicy", reason)
        else:
            no_user_reason = (
                "Cannot test user-dependent IAM actions because iam:ListUsers failed."
                if res_users["status"] != "PASSED"
                else "No IAM users found in account; cannot test user-dependent IAM actions without inventing a username."
            )
            res_login_profile = _not_tested_action("IAM", "iam:GetLoginProfile", no_user_reason)
            res_mfa = _not_tested_action("IAM", "iam:ListMFADevices", no_user_reason)
            res_keys = _not_tested_action("IAM", "iam:ListAccessKeys", no_user_reason)
            res_att_user_pols = _not_tested_action("IAM", "iam:ListAttachedUserPolicies", no_user_reason)
            res_user_pols = _not_tested_action("IAM", "iam:ListUserPolicies", no_user_reason)
            res_get_user_pol = _not_tested_action("IAM", "iam:GetUserPolicy", no_user_reason)

        return [
            res_roles,
            res_role_pols,
            res_get_role_pol,
            res_att_role_pols,
            res_users,
            res_login_profile,
            res_mfa,
            res_keys,
            res_att_user_pols,
            res_user_pols,
            res_get_user_pol,
        ]

    if service == "S3":
        if not include_s3_checks:
            return [_skipped_optional_action("S3", action) for action in DOCTOR_SERVICE_ACTION_MATRIX["S3"]]

        s3_client = cached.client("s3", config=LOCAL_BOTO_CONFIG)
        res_list, list_resp = _probe_single_action(
            "s3:ListAllMyBuckets",
            lambda: s3_client.list_buckets(),
            service="S3",
        )
        bucket_name = None
        if res_list["status"] == "PASSED" and isinstance(list_resp, dict):
            buckets = list_resp.get("Buckets")
            if isinstance(buckets, list):
                for bucket in buckets:
                    if isinstance(bucket, dict) and _NON_EMPTY_STR(bucket.get("Name")):
                        bucket_name = bucket["Name"].strip()
                        break

        if bucket_name:
            res_loc, _ = _probe_single_action(
                "s3:GetBucketLocation",
                lambda: s3_client.get_bucket_location(Bucket=bucket_name),
                service="S3",
                resource_dependent=True,
            )
            res_pol_status, _ = _probe_single_action(
                "s3:GetBucketPolicyStatus",
                lambda: s3_client.get_bucket_policy_status(Bucket=bucket_name),
                service="S3",
                resource_dependent=True,
                benign_error_codes=frozenset({"NoSuchBucketPolicy"}),
            )
            res_acl, _ = _probe_single_action(
                "s3:GetBucketAcl",
                lambda: s3_client.get_bucket_acl(Bucket=bucket_name),
                service="S3",
                resource_dependent=True,
            )
            res_enc, _ = _probe_single_action(
                "s3:GetEncryptionConfiguration",
                lambda: s3_client.get_bucket_encryption(Bucket=bucket_name),
                service="S3",
                resource_dependent=True,
                benign_error_codes=frozenset({"ServerSideEncryptionConfigurationNotFoundError"}),
            )
            res_pab, _ = _probe_single_action(
                "s3:GetBucketPublicAccessBlock",
                lambda: s3_client.get_public_access_block(Bucket=bucket_name),
                service="S3",
                resource_dependent=True,
                benign_error_codes=frozenset({"NoSuchPublicAccessBlockConfiguration"}),
            )
            return [res_list, res_loc, res_pol_status, res_acl, res_enc, res_pab]

        no_bucket_reason = (
            "Cannot test per-bucket S3 actions because s3:ListAllMyBuckets failed."
            if res_list["status"] != "PASSED"
            else "No S3 buckets found in account; cannot test per-bucket S3 metadata actions without inventing a bucket name."
        )
        return [
            res_list,
            _not_tested_action("S3", "s3:GetBucketLocation", no_bucket_reason),
            _not_tested_action("S3", "s3:GetBucketPolicyStatus", no_bucket_reason),
            _not_tested_action("S3", "s3:GetBucketAcl", no_bucket_reason),
            _not_tested_action("S3", "s3:GetEncryptionConfiguration", no_bucket_reason),
            _not_tested_action("S3", "s3:GetBucketPublicAccessBlock", no_bucket_reason),
        ]

    return []


def run_doctor(
    session,
    include_s3_checks: bool = False,
    confirm_s3_request_costs: bool = False,
    allow_root: bool = False,
) -> dict:
    """Verify active AWS identity, enabled regions, and read-only IAM actions truthfully.

    Probes every safe resource-independent action across the 29 default actions (plus 6
    optional S3 actions only when `include_s3_checks=True` and `confirm_s3_request_costs=True`).
    Reuses real resource identifiers discovered by preceding read-only calls to test
    resource-dependent actions without inventing identifiers; actions that cannot be tested
    because no suitable resource exists are reported honestly as `NOT_TESTED`.
    """
    if include_s3_checks and not confirm_s3_request_costs:
        raise ValueError(
            "Explicit consent is required before probing optional S3 permissions "
            "(pass confirm_s3_request_costs=True or confirm interactively in the CLI)."
        )

    cached = CachedSession(
        session,
        config=LOCAL_BOTO_CONFIG,
        enforce_api_allowlist=True,
        include_s3=include_s3_checks,
    )
    identity = verify_identity(cached)
    guard_info = enforce_identity_guards(identity, allow_root=allow_root)
    enabled_regions, region_discovery = discover_enabled_regions(cached)
    probe_region = "us-east-1" if "us-east-1" in enabled_regions else (enabled_regions[0] if enabled_regions else "us-east-1")

    sts_action = {
        "service": "STS",
        "action": "sts:GetCallerIdentity",
        "status": "PASSED",
        "resource_dependent": False,
    }

    service_action_results: dict[str, list[dict]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(DOCTOR_SERVICE_ACTION_MATRIX)) as ex:
        futs = {
            ex.submit(
                _probe_service_actions,
                svc_name,
                cached,
                probe_region=probe_region,
                region_discovery=region_discovery,
                include_s3_checks=include_s3_checks,
            ): svc_name
            for svc_name in DOCTOR_SERVICE_ACTION_MATRIX
        }
        for fut in concurrent.futures.as_completed(futs):
            svc_name = futs[fut]
            service_action_results[svc_name] = fut.result()

    ordered_checks = {
        svc_name: _summarize_service_doctor_result(svc_name, service_action_results[svc_name])
        for svc_name in DOCTOR_SERVICE_ACTION_MATRIX
    }

    action_by_name: dict[str, dict] = {"sts:GetCallerIdentity": sts_action}
    for svc_name in DOCTOR_SERVICE_ACTION_MATRIX:
        for item in service_action_results[svc_name]:
            action_by_name[item["action"]] = item

    # Order action_checks identically to `api_guard.ALLOWED_AWS_OPERATIONS` for 1:1 audit parity
    action_checks = [
        action_by_name[op.iam_action]
        for op in ALLOWED_AWS_OPERATIONS
        if op.iam_action in action_by_name
    ]

    missing_services = [name for name, item in ordered_checks.items() if item["status"] == "MISSING"]
    unavailable_services = [name for name, item in ordered_checks.items() if item["status"] == "UNAVAILABLE"]
    untested_services = [name for name, item in ordered_checks.items() if item["status"] == "NOT_TESTED"]
    missing_actions = [item["action"] for item in action_checks if item["status"] == "MISSING"]
    unavailable_actions = [item["action"] for item in action_checks if item["status"] == "UNAVAILABLE"]
    untested_actions = [item["action"] for item in action_checks if item["status"] == "NOT_TESTED"]
    skipped_actions = [item["action"] for item in action_checks if item["status"] == "SKIPPED_OPTIONAL"]
    passed_actions = [item["action"] for item in action_checks if item["status"] == "PASSED"]

    if missing_actions:
        overall_status = "INCOMPLETE"
    elif unavailable_actions or region_discovery.get("status") != "COMPLETE":
        overall_status = "UNAVAILABLE"
    elif untested_actions:
        overall_status = "OK_WITH_UNTESTED"
    else:
        overall_status = "OK"

    return {
        "status": overall_status,
        "account_id": identity["account_id"],
        "caller_arn": identity["caller_arn"],
        "admin_name_heuristic": guard_info["admin_name_heuristic"],
        "probe_region": probe_region,
        "enabled_regions": enabled_regions,
        "region_discovery": region_discovery,
        "include_s3_checks": include_s3_checks,
        "permission_checks": ordered_checks,
        "action_checks": action_checks,
        "missing_services": missing_services,
        "missing_actions": missing_actions,
        "unavailable_services": unavailable_services,
        "unavailable_actions": unavailable_actions,
        "untested_services": untested_services,
        "untested_actions": untested_actions,
        "skipped_actions": skipped_actions,
        "summary": {
            "total_actions": len(action_checks),
            "passed": len(passed_actions),
            "missing": len(missing_actions),
            "unavailable": len(unavailable_actions),
            "not_tested": len(untested_actions),
            "skipped_optional": len(skipped_actions),
        },
    }


def run_local_scan(
    session,
    regions=None,
    include_s3_checks: bool = False,
    confirm_s3_request_costs: bool = False,
    deadline_s: float | None = None,
    allow_root: bool = False,
    progress_callback=None,
) -> dict:
    """Execute a complete local-first multi-region read-only assessment.

    Reuses the exact same collectors (`scanner/*`) and deterministic rule engine
    (`scanner/misconfig.py`) without AWS Lambda, API Gateway, or DynamoDB.
    """
    if include_s3_checks and not confirm_s3_request_costs:
        raise ValueError(
            "Explicit consent is required before enabling optional S3 checks "
            "(pass confirm_s3_request_costs=True or confirm interactively in the CLI)."
        )

    def _emit(stage: str, message: str, **meta) -> None:
        if callable(progress_callback):
            try:
                progress_callback({"stage": stage, "message": message, **meta})
            except Exception:
                pass

    scan_started = time.monotonic()
    _emit("start", "Starting local read-only AWS configuration scan...")
    is_real_boto_session = isinstance(session, boto3.Session)
    cached = CachedSession(
        session,
        config=LOCAL_BOTO_CONFIG,
        enforce_api_allowlist=True,
        include_s3=include_s3_checks,
    )

    identity = verify_identity(cached)
    enforce_identity_guards(identity, allow_root=allow_root)
    account_id = identity["account_id"]
    caller_arn = identity["caller_arn"]
    _emit(
        "identity",
        f"Confirmed AWS identity for account {mask_account_id(account_id)} (read-only allowlist active).",
        account_masked=mask_account_id(account_id),
    )

    scan_all_regions = regions is None or regions == "all" or regions == ["all"]
    regional_scanners = _get_regional_scanners()

    resources = {key: [] for key in regional_scanners}
    resources["s3_buckets"] = []
    resources["iam_roles"] = []
    resources["iam_users"] = []

    scanner_statuses = []
    coverage_failures = []
    optional_checks = []

    for svc_name in ("ec2", "iam"):
        try:
            cached.client(svc_name, region_name="us-east-1" if svc_name == "ec2" else None)
        except Exception:
            pass

    if scan_all_regions:
        target_regions, region_discovery = discover_enabled_regions(cached)
    else:
        target_regions = list(dict.fromkeys(r.strip() for r in regions if isinstance(r, str) and r.strip()))
        if not target_regions:
            raise ValueError("At least one AWS region must be specified.")
        for target_reg in target_regions:
            validate_commercial_aws_partition(region_name=target_reg)
        region_discovery = {"mode": "user_selected", "status": "COMPLETE", "count": len(target_regions)}

    if region_discovery.get("status") == "INCOMPLETE":
        reg_reason = region_discovery.get("reason", "Could not list enabled regions")
        coverage_failures.append({
            "service": "EC2",
            "label": "Region Discovery",
            "region": "global",
            "reason": reg_reason,
            "required_permission": (
                "ec2:DescribeRegions" if _is_authorization_denial_message(reg_reason) else None
            ),
            "category": classify_coverage_failure(reg_reason, status="INCOMPLETE"),
        })

    effective_deadline_s = (
        compute_local_scan_deadline(len(target_regions))
        if deadline_s is None
        else float(deadline_s)
    )

    region_preview = ", ".join(target_regions[:6]) + (
        f", +{len(target_regions) - 6} more" if len(target_regions) > 6 else ""
    )
    _emit(
        "regions",
        f"Target regions ({len(target_regions)}, discovery {region_discovery.get('status', 'COMPLETE')}): {region_preview}",
        region_count=len(target_regions),
        discovery_status=region_discovery.get("status", "COMPLETE"),
    )
    _emit(
        "collect_start",
        (
            "Collecting read-only metadata across 10 AWS services (optional S3 enabled)..."
            if include_s3_checks
            else "Collecting read-only metadata across 9 AWS services (S3 skipped by default)..."
        ),
        include_s3=include_s3_checks,
    )

    global_executor = concurrent.futures.ThreadPoolExecutor(max_workers=4)
    global_futures = {
        global_executor.submit(iam.scan_roles, cached): ("iam_roles", "global"),
        global_executor.submit(iam.scan_users, cached): ("iam_users", "global"),
    }

    if include_s3_checks:
        s3_region_filter = None if scan_all_regions else target_regions
        global_futures[global_executor.submit(s3.scan, cached, s3_region_filter)] = ("s3_buckets", "global")
        optional_checks.append({
            "service": "S3",
            "status": "ENABLED",
            "rules": ["S3-002", "S3-003", "S3-004", "S3-005"],
            "reason": "Enabled with explicit customer consent (--include-s3-checks).",
        })
    else:
        scanner_statuses.append(
            _scanner_status_entry(
                "s3_buckets",
                "global",
                "SKIPPED_OPTIONAL",
                0,
                "Skipped by default to avoid potential S3 API request charges outside AWS Free Tier. Re-run with --include-s3-checks to opt in.",
            )
        )
        optional_checks.append({
            "service": "S3",
            "status": "SKIPPED_OPTIONAL",
            "rules": ["S3-002", "S3-003", "S3-004", "S3-005"],
            "reason": S3_OPTIONAL_COST_NOTICE,
            "opt_in_command": "aws-clarity scan --include-s3-checks --output aws-clarity-report.json",
        })

    global_timed_out = False
    try:
        reg_res, reg_statuses, reg_failures = _scan_region_batch_local(
            cached,
            target_regions,
            is_real_boto_session=is_real_boto_session,
            deadline_s=effective_deadline_s,
            probe_timeout_s=4.0,
            max_workers_cap=LOCAL_REGIONAL_MAX_WORKERS,
        )
        for key, items in reg_res.items():
            if key in resources:
                resources[key].extend(items)
        scanner_statuses.extend(reg_statuses)
        coverage_failures.extend(reg_failures)

        completed_globals = set()
        remaining = max(5.0, (scan_started + effective_deadline_s) - time.monotonic())
        try:
            for future in concurrent.futures.as_completed(global_futures.keys(), timeout=remaining):
                completed_globals.add(future)
                key, region = global_futures[future]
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
                except ScannerError as exc:
                    resources[key].extend(exc.resources)
                    state = "INCOMPLETE" if exc.resources else "FAILED"
                    raw_msg = redact_credential_strings(str(exc))
                    is_conn_err = _is_connectivity_error_message(raw_msg)
                    is_auth_denial = _is_authorization_denial_message(raw_msg)
                    reason = (
                        f"Region {region}: endpoint connectivity could not be established ({raw_msg}; not a missing IAM permission)"
                        if is_conn_err and "not a missing iam permission" not in raw_msg.lower()
                        else raw_msg
                    )
                    req_perm = meta["permission"] if is_auth_denial else None
                    entry = _scanner_status_entry(key, region, state, len(exc.resources), reason)
                    entry["required_permission"] = req_perm
                    scanner_statuses.append(entry)
                    coverage_failures.append({
                        "service": meta["service"],
                        "label": meta["label"],
                        "region": region,
                        "reason": reason,
                        "required_permission": req_perm,
                        "category": classify_coverage_failure(reason, status=state),
                    })
                except Exception as exc:
                    raw_msg = redact_credential_strings(str(exc))
                    is_conn_err = _is_connectivity_error_message(raw_msg)
                    is_auth_denial = _is_authorization_denial_message(raw_msg)
                    reason = (
                        f"Region {region}: endpoint connectivity could not be established ({raw_msg}; not a missing IAM permission)"
                        if is_conn_err and "not a missing iam permission" not in raw_msg.lower()
                        else raw_msg
                    )
                    req_perm = meta["permission"] if is_auth_denial else None
                    entry = _scanner_status_entry(key, region, "FAILED", 0, reason)
                    entry["required_permission"] = req_perm
                    scanner_statuses.append(entry)
                    coverage_failures.append({
                        "service": meta["service"],
                        "label": meta["label"],
                        "region": region,
                        "reason": reason,
                        "required_permission": req_perm,
                        "category": classify_coverage_failure(reason, status="FAILED"),
                    })
        except concurrent.futures.TimeoutError:
            global_timed_out = True

        for future, (key, region) in global_futures.items():
            if future in completed_globals:
                continue
            global_timed_out = True
            future.cancel()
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
    finally:
        global_executor.shutdown(wait=not global_timed_out, cancel_futures=global_timed_out)

    for key in list(resources.keys()):
        resources[key] = _deduplicate_resources(resources[key])

    for svc_entry in SERVICE_COVERAGE_MATRIX:
        svc_name = svc_entry["service"]
        keys = [rt["key"] for rt in svc_entry["resource_types"]]
        svc_statuses = [s for s in scanner_statuses if s["key"] in keys]
        svc_resources_count = sum(len(resources.get(k, [])) for k in keys)
        svc_failures = [f for f in coverage_failures if f.get("service") == svc_name]
        if svc_statuses and all(s["status"] == "SKIPPED_OPTIONAL" for s in svc_statuses):
            display_state = "SKIPPED_OPTIONAL"
        elif svc_statuses and all(s["status"] in ("FAILED", "TIMED_OUT") for s in svc_statuses):
            display_state = "FAILED"
        elif svc_failures or any(s["status"] not in ("COMPLETED", "SKIPPED_OPTIONAL") for s in svc_statuses):
            display_state = "INCOMPLETE"
        else:
            display_state = "COMPLETED"
        _emit(
            "collect_service",
            f"{svc_name}: {display_state}",
            service=svc_name,
            status=display_state,
            resource_count=svc_resources_count,
            failure_count=len(svc_failures),
        )

    total_collected = sum(len(v) for v in resources.values() if isinstance(v, list))
    _emit(
        "evaluate",
        f"Evaluating 43 deterministic rules across {total_collected} discovered resource(s)...",
        resource_count=total_collected,
    )

    # Run the single shared deterministic rule engine
    resources = evaluate(cached, resources, account_id=account_id, scanner_statuses=scanner_statuses)

    # Prune raw policy documents after evaluation so full reports remain minimal
    _minimize_report_resources_post_eval(resources)

    # Sort resources, scanner_statuses, and coverage_failures deterministically (F-16)
    for key in list(resources.keys()):
        if isinstance(resources[key], list):
            resources[key].sort(key=lambda item: (str(item.get("region") or ""), str(item.get("id") or "")))
    scanner_statuses.sort(
        key=lambda item: (
            str(item.get("service") or ""),
            str(item.get("key") or ""),
            str(item.get("region") or ""),
        )
    )

    all_resources = [
        r
        for group in resources.values()
        if isinstance(group, list)
        for r in group
    ]

    for r in all_resources:
        resource_key = next((k for k, v in resources.items() if isinstance(v, list) and r in v), "")
        for chk in (r.get("assessment") or {}).get("checks", []):
            if chk.get("status") == "CHECK_FAILED":
                chk_reason = chk.get("reason", "Check could not complete")
                chk_region = r.get("region", "global")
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
                    "category": classify_coverage_failure(chk_reason, status="INCOMPLETE"),
                })

    ct_statuses = [s for s in scanner_statuses if s["key"] == "cloudtrail_trails"]
    ct_all_ok = bool(ct_statuses) and all(s["status"] == "COMPLETED" for s in ct_statuses)
    account_advisories = []
    # Only emit account-wide CT-000 when all enabled regions were discovered & scanned cleanly.
    # On user-selected partial region subsets, a multi-region trail may live in another HomeRegion.
    if (
        scan_all_regions
        and region_discovery.get("status") == "COMPLETE"
        and ct_all_ok
        and len(resources.get("cloudtrail_trails", [])) == 0
    ):
        account_advisories.append({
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
                "RegionsChecked": str(len(target_regions)),
                "TrailsFound": "0",
                "Scope": "All enabled regions (DescribeTrails includeShadowTrails=False)",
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
        })

    coverage_failures.sort(
        key=lambda item: (
            str(item.get("service") or ""),
            str(item.get("label") or ""),
            str(item.get("region") or ""),
            str(item.get("reason") or ""),
        )
    )

    is_incomplete = len(coverage_failures) > 0 or any(
        (r.get("assessment") or {}).get("status") == "INCOMPLETE"
        for r in all_resources
    )

    all_issues = [issue for r in all_resources for issue in r.get("issues", [])]
    finding_counts = {
        "critical": sum(1 for i in all_issues if i.get("severity") == "CRITICAL")
        + sum(1 for a in account_advisories if a.get("severity") == "CRITICAL"),
        "warning": sum(1 for i in all_issues if i.get("severity") == "WARNING")
        + sum(1 for a in account_advisories if a.get("severity") == "WARNING"),
        "unused": sum(1 for i in all_issues if i.get("severity") == "UNUSED"),
        "info": sum(1 for i in all_issues if i.get("severity") == "INFO"),
    }
    summary = {
        "total_resources": len(all_resources),
        "critical_issues": sum(1 for r in all_resources if r.get("status") == "CRITICAL"),
        "warnings": sum(1 for r in all_resources if r.get("status") == "WARNING"),
        "unused": sum(1 for r in all_resources if r.get("status") == "UNUSED"),
        "info_observations": sum(1 for i in all_issues if i.get("severity") == "INFO"),
        "finding_counts": finding_counts,
        "healthy": sum(1 for r in all_resources if r.get("status") == "HEALTHY"),
        "incomplete_resources": sum(1 for r in all_resources if r.get("status") == "INCOMPLETE"),
        "security_risks": sum(1 for i in all_issues if i.get("category") == "Security Risk")
        + sum(1 for a in account_advisories if a.get("category") == "Security Risk"),
        "operational_concerns": sum(1 for i in all_issues if i.get("category") == "Operational Concern"),
        "potential_cost_waste": sum(1 for i in all_issues if i.get("category") == "Potential Cost Waste"),
        "cost_risk_findings": sum(
            1
            for i in all_issues
            if i.get("category") in ("Potential Cost Waste", "Cost Risk", "Unused") or i.get("severity") == "UNUSED"
        ),
        "health_score_available": not is_incomplete,
    }

    service_summary = []
    for svc_entry in SERVICE_COVERAGE_MATRIX:
        svc_name = svc_entry["service"]
        keys = [rt["key"] for rt in svc_entry["resource_types"]]
        svc_statuses = [s for s in scanner_statuses if s["key"] in keys]
        svc_resources_count = sum(len(resources.get(k, [])) for k in keys)
        svc_failures = [f for f in coverage_failures if f.get("service") == svc_name]

        if svc_statuses and all(s["status"] == "SKIPPED_OPTIONAL" for s in svc_statuses):
            svc_state = "SKIPPED_OPTIONAL"
        elif svc_failures or any(s["status"] not in ("COMPLETED", "SKIPPED_OPTIONAL") for s in svc_statuses):
            svc_state = "INCOMPLETE"
        else:
            svc_state = "COMPLETE"

        service_summary.append({
            "service": svc_name,
            "scope": svc_entry["scope"],
            "status": svc_state,
            "resource_count": svc_resources_count,
            "failure_count": len(svc_failures),
            "resource_types": svc_entry["resource_types"],
        })

    permission_checks = _derive_service_permission_checks(
        coverage_failures,
        core_permissions=CORE_PERMISSIONS,
        include_s3_checks=include_s3_checks,
    )

    failed_region_set = {
        s["region"]
        for s in scanner_statuses
        if s.get("region") in target_regions and s.get("status") not in ("COMPLETED", "SKIPPED_OPTIONAL")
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
        "services_skipped_optional": [s["service"] for s in service_summary if s["status"] == "SKIPPED_OPTIONAL"],
        "optional_checks": optional_checks,
        "service_matrix": SERVICE_COVERAGE_MATRIX,
        "service_summary": service_summary,
        "resources_inspected": len(all_resources),
        "findings_detected": len(all_issues),
        "failures": coverage_failures,
        "failure_summary": summarize_coverage_failures(coverage_failures),
        "unsupported_services": OUT_OF_SCOPE_DISCLOSURES,
        "scanner_statuses": scanner_statuses,
        "rules_catalog": get_rules_catalog(),
    }

    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "scanner_version": CLI_VERSION,
        "execution_mode": "local-cli",
        "status": "INCOMPLETE" if is_incomplete else "COMPLETE",
        "scan_state": "INCOMPLETE" if is_incomplete else "COMPLETE",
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
