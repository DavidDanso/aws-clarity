from botocore.exceptions import ClientError
from exceptions import ScannerError
from utils import redact_credential_strings

_SHADOW_STATUS_UNAVAILABLE_CODES = frozenset({
    "TrailNotFoundException",
    "InvalidHomeRegionException",
    "InvalidTrailNameException",
})


def scan(session, region="us-east-1"):
    resources = []
    try:
        ct = session.client("cloudtrail", region_name=region)
        # includeShadowTrails=True discovers multi-region trails replicated into this
        # region even when a trail's HomeRegion is unavailable or excluded via --regions.
        # Replicas are deduplicated by TrailARN downstream, always preferring HomeRegion.
        response = ct.describe_trails(includeShadowTrails=True)
    except ClientError as e:
        raise ScannerError(str(e), resources) from e

    for trail in response.get("trailList", []):
        home_region = trail.get("HomeRegion") or region
        is_shadow = home_region != region

        trail_name = trail.get("Name")
        trail_arn = trail.get("TrailARN") or trail_name
        assessment_errors = {}

        is_logging = None
        has_delivery_error = False
        if not is_shadow:
            # Query HomeRegion directly here; surviving shadow replicas (when HomeRegion
            # was excluded via --regions or unreachable) resolve GetTrailStatus post-dedup
            # against their already-scanned shadow region endpoint using the full TrailARN.
            try:
                status_resp = ct.get_trail_status(Name=trail_arn)
                is_logging = status_resp.get("IsLogging")
                has_delivery_error = bool(status_resp.get("LatestDeliveryError"))
            except ClientError as e:
                code = e.response.get("Error", {}).get("Code", "AWS error")
                assessment_errors["CT-001"] = f"Could not inspect trail logging status: {code}"

        # Data minimization: keep has_kms_key & has_delivery_error booleans instead of
        # full KMS key ARNs or free-text delivery error messages.
        raw = {
            "arn": trail_arn,
            "home_region": home_region,
            "s3_bucket_name": trail.get("S3BucketName"),
            "is_multi_region_trail": trail.get("IsMultiRegionTrail"),
            "log_file_validation_enabled": trail.get("LogFileValidationEnabled"),
            "include_global_service_events": trail.get("IncludeGlobalServiceEvents"),
            "has_kms_key": bool(trail.get("KmsKeyId")),
            "is_organization_trail": trail.get("IsOrganizationTrail", False),
            "is_logging": is_logging,
            "has_delivery_error": has_delivery_error,
            "discovered_via_shadow": is_shadow,
        }
        if is_shadow:
            raw["shadow_discovered_in_region"] = region

        item = {
            "id": trail_arn,
            "name": trail_name,
            "type": "cloudtrail_trail",
            "service": "CloudTrail",
            "status": "INCOMPLETE",
            "issues": [],
            "region": home_region,
            "raw": raw,
        }
        if assessment_errors:
            item["assessment_errors"] = assessment_errors
        resources.append(item)

    return resources


def resolve_shadow_trail_statuses(
    session,
    trails: list[dict],
    *,
    target_regions: list[str] | None = None,
    scan_all_regions: bool = True,
) -> None:
    """Resolve GetTrailStatus for deduplicated shadow trails using their full ARN against
    the already-selected shadow region endpoint (never contacting unscanned regions).

    Per AWS CloudTrail API Reference (GetTrailStatus), querying a shadow trail requires
    specifying its full TrailARN against the regional endpoint being inspected.
    """
    if session is None or not trails:
        return
    allowed_regions = set(target_regions or [])

    for trail in trails:
        raw = trail.get("raw") if isinstance(trail.get("raw"), dict) else {}
        if not raw.get("discovered_via_shadow") or raw.get("is_logging") is not None:
            continue

        shadow_region = raw.get("shadow_discovered_in_region")
        home_region = raw.get("home_region") or trail.get("region")
        trail_arn = raw.get("arn") or trail.get("id")
        home_outside_explicit_scope = (
            not scan_all_regions
            and bool(allowed_regions)
            and home_region not in allowed_regions
        )

        # Strictly stay within the selected region(s); never contact an unselected HomeRegion.
        if not shadow_region or (allowed_regions and shadow_region not in allowed_regions):
            if home_outside_explicit_scope:
                raw["shadow_status_unverified_reason"] = (
                    f"Trail logging status could not be verified within selected --regions scope; "
                    f"HomeRegion {home_region} was not selected."
                )
            continue

        if not (isinstance(trail_arn, str) and trail_arn.startswith("arn:")):
            if home_outside_explicit_scope:
                raw["shadow_status_unverified_reason"] = (
                    f"Trail logging status could not be verified from shadow replica in {shadow_region} "
                    f"(full Trail ARN unavailable); HomeRegion {home_region} was outside selected --regions scope."
                )
            else:
                trail.setdefault("assessment_errors", {})["CT-001"] = (
                    f"Could not inspect shadow trail logging status in {shadow_region}: full Trail ARN unavailable"
                )
                trail.setdefault("assessment_error_regions", {})["CT-001"] = shadow_region
            continue

        try:
            ct = session.client("cloudtrail", region_name=shadow_region)
            status_resp = ct.get_trail_status(Name=trail_arn)
            raw["is_logging"] = status_resp.get("IsLogging")
            raw["has_delivery_error"] = bool(status_resp.get("LatestDeliveryError"))
            raw["status_checked_in_region"] = shadow_region
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "AWS error")
            if code in _SHADOW_STATUS_UNAVAILABLE_CODES and home_outside_explicit_scope:
                raw["shadow_status_unverified_reason"] = (
                    f"Trail logging status could not be verified from shadow replica in {shadow_region} "
                    f"({code}); HomeRegion {home_region} was outside selected --regions scope."
                )
            else:
                trail.setdefault("assessment_errors", {})["CT-001"] = (
                    f"Could not inspect trail logging status in {shadow_region}: "
                    f"{code} ({redact_credential_strings(str(e))})"
                )
                trail.setdefault("assessment_error_regions", {})["CT-001"] = shadow_region
        except Exception as e:
            trail.setdefault("assessment_errors", {})["CT-001"] = (
                f"Could not inspect trail logging status in {shadow_region}: "
                f"{redact_credential_strings(str(e))}"
            )
            trail.setdefault("assessment_error_regions", {})["CT-001"] = shadow_region
