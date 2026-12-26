import { RESOURCE_SERVICE_MAP, SERVICE_COVERAGE_MATRIX, SUPPORTED_SERVICES } from "./constants.js";

const ALLOWED_SERVICE_STATUSES = new Set(["COMPLETE", "INCOMPLETE", "SKIPPED_OPTIONAL"]);
const CANONICAL_SERVICES = SERVICE_COVERAGE_MATRIX.map((entry) => entry.service);
const CANONICAL_SERVICE_SET = new Set(CANONICAL_SERVICES);
const OPTIONAL_SERVICE_SET = new Set(
  SERVICE_COVERAGE_MATRIX.filter((entry) => /\boptional\b/i.test(entry.scope || "")).map(
    (entry) => entry.service
  )
);

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

const TIME_BUDGET_PATTERN =
  /(collector exceeded scan time budget|scan deadline reached|time budget exceeded)/i;
const ENDPOINT_CONNECTIVITY_PATTERN =
  /(endpoint connectivity could not be established|could not connect to the endpoint url|connect timeout on endpoint url|read timeout on endpoint url|endpointconnectionerror|connecttimeouterror|readtimeouterror|regional endpoint .* unreachable|connect timed out|read timed out|probe timed out|dns resolution (failed|timed out)|https proxy .* unreachable|connection refused|connection reset|network is unreachable|name or service not known|nodename nor servname)/i;
const PERMISSION_DENIED_PATTERN =
  /(accessdenied|access denied|unauthorizedoperation|unauthorizedexception|not authorized|explicit deny|authfailure)/i;
const THROTTLING_PATTERN =
  /(throttl|requestlimitexceeded|toomanyrequests|serviceunavailable|internalerror|internalfailure|http 5\d\d|status code 5\d\d)/i;
const VPC_DEPENDENCY_FAILURE_PATTERN =
  /^Could not verify public workloads in default VPC because (?:EC2|RDS|EC2 or RDS|EC2 and RDS) discovery failed in /i;

function isVpcDependencyFailure(failure) {
  if (!isPlainObject(failure)) return false;
  const reason = typeof failure.reason === "string" ? failure.reason : "";
  const label = typeof failure.label === "string" ? failure.label : "";
  return VPC_DEPENDENCY_FAILURE_PATTERN.test(reason) || (failure.service === "VPC" && /\(VPC-001\)/.test(label));
}

function isVpcUpstreamCollectorFailure(failure) {
  if (!isPlainObject(failure)) return false;
  return (
    (failure.service === "EC2" && failure.label === "EC2 Instances") ||
    (failure.service === "RDS" && failure.label === "RDS Databases")
  );
}

/**
 * Classify a coverage failure reason so network/endpoint reachability failures are
 * never mispresented as missing IAM permissions.
 */
export function classifyCoverageFailure(failure) {
  const reason = typeof failure?.reason === "string" ? failure.reason : "";
  const explicitCategory = typeof failure?.category === "string" ? failure.category : "";
  if (explicitCategory === "TIME_BUDGET_EXCEEDED" || TIME_BUDGET_PATTERN.test(reason)) {
    return "TIME_BUDGET_EXCEEDED";
  }
  if (PERMISSION_DENIED_PATTERN.test(reason)) {
    return "PERMISSION_DENIED";
  }
  if (THROTTLING_PATTERN.test(reason)) {
    return "THROTTLING_OR_TRANSIENT";
  }
  if (ENDPOINT_CONNECTIVITY_PATTERN.test(reason)) {
    return "ENDPOINT_UNREACHABLE";
  }
  return "COLLECTION_ERROR";
}

/**
 * Group regional endpoint connectivity failures and scan time-budget expirations by region
 * (so 1 unreachable or timed-out region does not display as 14 separate IAM permission
 * failures) while keeping permission, throttling, and service-specific errors individually inspectable.
 */
export function groupCoverageFailures(failures = []) {
  const validFailures = (Array.isArray(failures) ? failures : []).filter(isPlainObject);
  const byRegion = new Map();
  const timeBudgetByRegion = new Map();
  const nonConnectivityFailures = [];

  // Pre-index same-region EC2/RDS upstream collector failures so legacy reports
  // (whose VPC-001 dependency failure omitted the upstream cause and recorded stale
  // `required_permission: "ec2:DescribeVpcs"`) are classified accurately without
  // fabricating EC2 VPC permission failures.
  const vpcUpstreamByRegion = new Map();
  for (const failure of validFailures) {
    if (!isVpcUpstreamCollectorFailure(failure)) continue;
    const reg = typeof failure.region === "string" ? failure.region.trim() : "";
    if (!reg || reg === "global") continue;
    if (!vpcUpstreamByRegion.has(reg)) vpcUpstreamByRegion.set(reg, []);
    vpcUpstreamByRegion.get(reg).push({
      failure,
      category: classifyCoverageFailure(failure),
    });
  }

  const addRegionalGroup = (targetMap, region, failure, category, { isDerivedCheck = false } = {}) => {
    if (!targetMap.has(region)) {
      const initialReason =
        failure.reason ||
        (category === "TIME_BUDGET_EXCEEDED"
          ? "Collector exceeded scan time budget"
          : `Region ${region}: endpoint connectivity could not be established.`);
      targetMap.set(region, {
        region,
        category,
        reason: initialReason,
        reasons: [initialReason],
        services: [],
        labels: [],
        collectorCount: 0,
        blockedCheckCount: 0,
      });
    }
    const grp = targetMap.get(region);
    if (isDerivedCheck) {
      grp.blockedCheckCount += 1;
    } else {
      grp.collectorCount += 1;
    }
    if (typeof failure.reason === "string" && failure.reason.trim() && !grp.reasons.includes(failure.reason.trim())) {
      grp.reasons.push(failure.reason.trim());
    }
    if (typeof failure.service === "string" && failure.service.trim() && !grp.services.includes(failure.service.trim())) {
      grp.services.push(failure.service.trim());
    }
    if (typeof failure.label === "string" && failure.label.trim() && !grp.labels.includes(failure.label.trim())) {
      grp.labels.push(failure.label.trim());
    }
  };

  for (const failure of validFailures) {
    let category = classifyCoverageFailure(failure);
    let normalizedFailure = failure;
    const region = typeof failure.region === "string" ? failure.region.trim() : "";
    const vpcDepFailure = isVpcDependencyFailure(failure);

    if (vpcDepFailure && region && region !== "global") {
      const upstream = vpcUpstreamByRegion.get(region) || [];
      if (category === "COLLECTION_ERROR" && upstream.length > 0) {
        const deniedUpstream = upstream.filter((u) => u.category === "PERMISSION_DENIED");
        const allConnectivity = upstream.every((u) => u.category === "ENDPOINT_UNREACHABLE");
        const allTimeBudget = upstream.every((u) => u.category === "TIME_BUDGET_EXCEEDED");
        if (deniedUpstream.length > 0) {
          category = "PERMISSION_DENIED";
          const actualPerms = [
            ...new Set(
              deniedUpstream
                .map((u) => u.failure.required_permission)
                .filter((p) => typeof p === "string" && p.trim())
            ),
          ];
          normalizedFailure = {
            ...failure,
            required_permission: actualPerms.length > 0 ? actualPerms.join(", ") : null,
          };
        } else if (allConnectivity) {
          category = "ENDPOINT_UNREACHABLE";
          normalizedFailure = {
            ...failure,
            required_permission: null,
          };
        } else if (allTimeBudget) {
          category = "TIME_BUDGET_EXCEEDED";
          normalizedFailure = {
            ...failure,
            required_permission: null,
          };
        }
      }

      // Never display stale `ec2:DescribeVpcs` on a VPC-001 cross-service dependency failure
      // (ec2:DescribeVpcs already succeeded in order to discover the default VPC).
      if (
        normalizedFailure.required_permission === "ec2:DescribeVpcs" &&
        category !== "ENDPOINT_UNREACHABLE"
      ) {
        normalizedFailure = {
          ...normalizedFailure,
          required_permission: null,
        };
      }
    }

    if (category === "ENDPOINT_UNREACHABLE" && region && region !== "global") {
      addRegionalGroup(byRegion, region, normalizedFailure, category, { isDerivedCheck: vpcDepFailure });
    } else if (category === "TIME_BUDGET_EXCEEDED") {
      addRegionalGroup(timeBudgetByRegion, region || "global", normalizedFailure, category, {
        isDerivedCheck: vpcDepFailure,
      });
    } else {
      nonConnectivityFailures.push({ ...normalizedFailure, category });
    }
  }

  return {
    regionalConnectivityFailures: Array.from(byRegion.values()),
    timeBudgetFailures: Array.from(timeBudgetByRegion.values()),
    nonConnectivityFailures,
  };
}

function isValidNonNegativeFiniteNumber(value) {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

function buildUnknownRow(meta, reason = "") {
  return {
    service: meta.service,
    scope: meta.scope,
    status: "UNKNOWN",
    resource_count: null,
    failure_count: null,
    resource_types: meta.resources.map((label) => ({ label })),
    ...(reason ? { metadata_issue: reason } : {}),
  };
}

/**
 * Validates `coverage.service_summary` and `coverage.services_skipped_optional`
 * against the authoritative supported-service catalogue in `constants.js`.
 *
 * Never lets missing, duplicated, malformed, unexpected, or conflicting rows
 * shrink the denominator or manufacture COMPLETE coverage.
 */
export function validateServiceCoverageMetadata(coverageInput) {
  const coverage = isPlainObject(coverageInput) ? coverageInput : {};
  const metadataIssues = [];

  const hasRawServiceSummaryArray = Array.isArray(coverage.service_summary);
  const rawServiceSummary = hasRawServiceSummaryArray ? coverage.service_summary : [];
  const coverageMetadataMissing = !hasRawServiceSummaryArray || rawServiceSummary.length === 0;

  if (coverage.service_summary !== undefined && !hasRawServiceSummaryArray) {
    metadataIssues.push("coverage.service_summary is malformed (expected an array of service records).");
  }

  // Validate optional-skip declarations
  const hasDeclaredSkippedArray = Array.isArray(coverage.services_skipped_optional);
  if (coverage.services_skipped_optional !== undefined && !hasDeclaredSkippedArray) {
    metadataIssues.push("coverage.services_skipped_optional is malformed (expected an array of service names).");
  }
  const declaredSkippedValid = new Set();
  const declaredSkippedInvalid = new Set();
  if (hasDeclaredSkippedArray) {
    for (const item of coverage.services_skipped_optional) {
      if (typeof item !== "string" || !item.trim()) {
        metadataIssues.push("coverage.services_skipped_optional contains a malformed non-string entry.");
        continue;
      }
      const svcName = item.trim();
      if (!CANONICAL_SERVICE_SET.has(svcName)) {
        declaredSkippedInvalid.add(svcName);
        metadataIssues.push(
          `coverage.services_skipped_optional lists unrecognized service '${svcName}'.`
        );
      } else if (!OPTIONAL_SERVICE_SET.has(svcName)) {
        declaredSkippedInvalid.add(svcName);
        metadataIssues.push(
          `coverage.services_skipped_optional lists non-optional service '${svcName}'.`
        );
      } else {
        declaredSkippedValid.add(svcName);
      }
    }
  }

  if (coverageMetadataMissing) {
    const serviceRows = SERVICE_COVERAGE_MATRIX.map((meta) => buildUnknownRow(meta));
    return {
      coverageMetadataMissing: true,
      coverageMetadataInconsistent: false,
      coverageMetadataInvalid: true,
      metadataIssues:
        metadataIssues.length > 0
          ? metadataIssues
          : ["Missing per-service coverage metadata (coverage.service_summary)."],
      serviceRows,
      missingServices: [...CANONICAL_SERVICES],
      duplicateServices: [],
      unexpectedServices: [],
      malformedEntriesCount: 0,
      invalidStatusServices: [],
      conflictingSkippedServices: [],
      validSkippedOptionalServices: [],
    };
  }

  // First pass: index raw entries, catching malformed, unexpected, and duplicate entries
  const entriesByService = new Map();
  const duplicateServices = new Set();
  const unexpectedServices = [];
  let malformedEntriesCount = 0;

  for (let idx = 0; idx < rawServiceSummary.length; idx++) {
    const entry = rawServiceSummary[idx];
    if (!isPlainObject(entry) || typeof entry.service !== "string" || !entry.service.trim()) {
      malformedEntriesCount++;
      metadataIssues.push(
        `Malformed service_summary entry at index ${idx} (missing valid service object).`
      );
      continue;
    }

    const svcName = entry.service.trim();
    if (!CANONICAL_SERVICE_SET.has(svcName)) {
      unexpectedServices.push(svcName);
      metadataIssues.push(
        `Unexpected service '${svcName}' in coverage.service_summary is outside AWS Clarity's ${SUPPORTED_SERVICES.length} supported services.`
      );
      continue;
    }

    if (entriesByService.has(svcName)) {
      duplicateServices.add(svcName);
      metadataIssues.push(`Duplicate coverage.service_summary entry for service '${svcName}'.`);
      continue;
    }

    entriesByService.set(svcName, entry);
  }

  // Second pass: build authoritative 10-service rows strictly from SERVICE_COVERAGE_MATRIX
  const serviceRows = [];
  const missingServices = [];
  const invalidStatusServices = [];
  const conflictingSkippedServices = [];
  const validSkippedOptionalServices = [];

  for (const meta of SERVICE_COVERAGE_MATRIX) {
    const svc = meta.service;
    const isOptional = OPTIONAL_SERVICE_SET.has(svc);

    if (declaredSkippedInvalid.has(svc)) {
      conflictingSkippedServices.push(svc);
      serviceRows.push(
        buildUnknownRow(meta, `Non-optional service '${svc}' was listed in services_skipped_optional.`)
      );
      continue;
    }

    if (duplicateServices.has(svc)) {
      serviceRows.push(
        buildUnknownRow(meta, `Duplicate coverage.service_summary entries for '${svc}'.`)
      );
      continue;
    }

    const entry = entriesByService.get(svc);
    if (!entry) {
      missingServices.push(svc);
      const reason = `Service '${svc}' is missing from coverage.service_summary.`;
      metadataIssues.push(reason);
      serviceRows.push(buildUnknownRow(meta, reason));
      continue;
    }

    const rawStatus = typeof entry.status === "string" ? entry.status.trim() : "";
    if (!ALLOWED_SERVICE_STATUSES.has(rawStatus)) {
      invalidStatusServices.push(svc);
      const reason = `Unsupported coverage status '${String(entry.status ?? "")}' for service '${svc}'.`;
      metadataIssues.push(reason);
      serviceRows.push(buildUnknownRow(meta, reason));
      continue;
    }

    if (rawStatus === "SKIPPED_OPTIONAL" && !isOptional) {
      invalidStatusServices.push(svc);
      const reason = `Service '${svc}' cannot have status SKIPPED_OPTIONAL because it is not an optional service.`;
      metadataIssues.push(reason);
      serviceRows.push(buildUnknownRow(meta, reason));
      continue;
    }

    // Check conflicts between coverage.services_skipped_optional and service_summary status
    if (hasDeclaredSkippedArray) {
      const declaredSkipped = declaredSkippedValid.has(svc);
      if (declaredSkipped && rawStatus !== "SKIPPED_OPTIONAL") {
        conflictingSkippedServices.push(svc);
        const reason = `Conflicting coverage metadata for '${svc}': listed in services_skipped_optional but service_summary reports '${rawStatus}'.`;
        metadataIssues.push(reason);
        serviceRows.push(buildUnknownRow(meta, reason));
        continue;
      }
      if (!declaredSkipped && rawStatus === "SKIPPED_OPTIONAL") {
        conflictingSkippedServices.push(svc);
        const reason = `Conflicting coverage metadata for '${svc}': service_summary reports SKIPPED_OPTIONAL but '${svc}' is absent from services_skipped_optional.`;
        metadataIssues.push(reason);
        serviceRows.push(buildUnknownRow(meta, reason));
        continue;
      }
    }

    // Strictly validate numeric resource_count and failure_count (never substitute 0 for missing/invalid counts)
    if (!isValidNonNegativeFiniteNumber(entry.resource_count)) {
      const reason = `Missing or invalid resource_count for service '${svc}' in coverage.service_summary (expected a finite non-negative number).`;
      metadataIssues.push(reason);
      serviceRows.push(buildUnknownRow(meta, reason));
      continue;
    }

    if (!isValidNonNegativeFiniteNumber(entry.failure_count)) {
      const reason = `Missing or invalid failure_count for service '${svc}' in coverage.service_summary (expected a finite non-negative number).`;
      metadataIssues.push(reason);
      serviceRows.push(buildUnknownRow(meta, reason));
      continue;
    }

    if (rawStatus === "COMPLETE" && entry.failure_count > 0) {
      const reason = `Contradictory coverage metadata for '${svc}': status is COMPLETE but failure_count is ${entry.failure_count}.`;
      metadataIssues.push(reason);
      serviceRows.push(buildUnknownRow(meta, reason));
      continue;
    }

    if (rawStatus === "SKIPPED_OPTIONAL") {
      if (entry.resource_count > 0 || entry.failure_count > 0) {
        const reason = `Contradictory coverage metadata for skipped optional service '${svc}': expected resource_count=0 and failure_count=0, got resource_count=${entry.resource_count}, failure_count=${entry.failure_count}.`;
        metadataIssues.push(reason);
        serviceRows.push(buildUnknownRow(meta, reason));
        continue;
      }
      validSkippedOptionalServices.push(svc);
    }

    const safeResourceCount = entry.resource_count;
    const safeFailureCount = entry.failure_count;

    const safeResourceTypes = Array.isArray(entry.resource_types)
      ? entry.resource_types
          .filter((rt) => isPlainObject(rt) && typeof rt.label === "string" && rt.label.trim())
          .map((rt) => ({ label: rt.label }))
      : [];

    serviceRows.push({
      service: svc,
      scope: typeof entry.scope === "string" && entry.scope.trim() ? entry.scope : meta.scope,
      status: rawStatus,
      resource_count: safeResourceCount,
      failure_count: safeFailureCount,
      resource_types:
        safeResourceTypes.length > 0
          ? safeResourceTypes
          : meta.resources.map((label) => ({ label })),
    });
  }

  const coverageMetadataInconsistent = metadataIssues.length > 0;

  return {
    coverageMetadataMissing: false,
    coverageMetadataInconsistent,
    coverageMetadataInvalid: coverageMetadataInconsistent,
    metadataIssues,
    serviceRows,
    missingServices,
    duplicateServices: Array.from(duplicateServices),
    unexpectedServices,
    malformedEntriesCount,
    invalidStatusServices,
    conflictingSkippedServices,
    validSkippedOptionalServices,
  };
}

/**
 * Single source of truth for coverage, service-completion, and rule-evaluation
 * summaries shared by DashboardScreen and CoverageModal so the overview and
 * coverage breakdown can never contradict each other.
 */
export function summarizeCoverage(scanResults = {}, evaluatedChecks = [], allResources = []) {
  const coverage = isPlainObject(scanResults?.coverage) ? scanResults.coverage : {};

  const failures = Array.isArray(coverage.failures)
    ? coverage.failures.filter((f) => isPlainObject(f))
    : [];
  const scannerStatuses = Array.isArray(coverage.scanner_statuses)
    ? coverage.scanner_statuses.filter((s) => isPlainObject(s))
    : [];
  const optionalChecks = Array.isArray(coverage.optional_checks)
    ? coverage.optional_checks.filter((item) => isPlainObject(item))
    : [];

  const validation = validateServiceCoverageMetadata(coverage);
  const {
    coverageMetadataMissing,
    coverageMetadataInconsistent,
    coverageMetadataInvalid,
    metadataIssues,
    serviceRows,
    missingServices,
    duplicateServices,
    unexpectedServices,
    malformedEntriesCount,
    invalidStatusServices,
    conflictingSkippedServices,
    validSkippedOptionalServices,
  } = validation;

  const skippedOptionalChecks = optionalChecks.filter(
    (item) =>
      item.status === "SKIPPED_OPTIONAL" &&
      validSkippedOptionalServices.includes(item.service)
  );

  const safeResources = Array.isArray(allResources) ? allResources : [];
  const incompleteServicesFromResources = new Set();
  const unverifiedChecksByService = new Map();
  const unverifiedChecks = [];

  for (const r of safeResources) {
    const rService = r?.service || RESOURCE_SERVICE_MAP[r?.type] || "";
    const checksList = Array.isArray(r?.assessment?.checks) ? r.assessment.checks : [];
    let hasUnverifiedCheck = false;
    for (const chk of checksList) {
      if (chk?.status === "UNVERIFIED") {
        hasUnverifiedCheck = true;
        if (rService) {
          unverifiedChecksByService.set(rService, (unverifiedChecksByService.get(rService) || 0) + 1);
        }
        unverifiedChecks.push({
          service: rService || "Unknown",
          ruleId: chk.rule_id || "",
          resourceId: r?.id || "",
          resourceName: r?.name || r?.id || "",
          region: r?.region || "global",
          reason:
            (typeof chk.reason === "string" && chk.reason.trim()) ||
            "Check could not be verified within the selected scan scope.",
        });
      }
    }
    if (r?.status === "INCOMPLETE" || r?.assessment?.status === "INCOMPLETE" || hasUnverifiedCheck) {
      if (rService) incompleteServicesFromResources.add(rService);
    }
  }

  // Ensure a service with an INCOMPLETE or UNVERIFIED resource assessment never displays as COMPLETE
  const effectiveServiceRows = serviceRows.map((row) => {
    const unvCount = unverifiedChecksByService.get(row.service) || 0;
    const hasIncompleteResource = incompleteServicesFromResources.has(row.service);
    if (row.status === "COMPLETE" && hasIncompleteResource) {
      return {
        ...row,
        status: "INCOMPLETE",
        ...(unvCount > 0 ? { unverified_check_count: unvCount } : {}),
      };
    }
    if (unvCount > 0) {
      return {
        ...row,
        unverified_check_count: unvCount,
      };
    }
    return row;
  });

  // Denominator is ALWAYS anchored to the canonical supported-service catalogue (10)
  const servicesSupportedTotal = SERVICE_COVERAGE_MATRIX.length;
  const servicesSkippedCount = validSkippedOptionalServices.length;
  const servicesTargetCount = Math.max(0, servicesSupportedTotal - servicesSkippedCount);
  const servicesCompleteCount = effectiveServiceRows.filter((s) => s.status === "COMPLETE").length;
  const servicesFailedCount = effectiveServiceRows.filter((s) => s.status === "INCOMPLETE").length;
  const servicesUnknownCount = effectiveServiceRows.filter((s) => s.status === "UNKNOWN").length;

  const regionsScanned = Array.isArray(coverage.regions_scanned)
    ? coverage.regions_scanned.filter((r) => typeof r === "string" && r.trim())
    : Array.isArray(scanResults?.regions)
    ? scanResults.regions.filter((r) => typeof r === "string" && r.trim())
    : [];
  const regionsFailed = Array.isArray(coverage.regions_failed)
    ? coverage.regions_failed.filter((r) => typeof r === "string" && r.trim())
    : Array.from(
        new Set(
          failures
            .map((f) => f.region)
            .filter((r) => typeof r === "string" && regionsScanned.includes(r))
        )
      );
  const regionsSucceeded = Array.isArray(coverage.regions_succeeded)
    ? coverage.regions_succeeded.filter((r) => typeof r === "string" && r.trim())
    : regionsScanned.filter((r) => !regionsFailed.includes(r));

  const incompleteResourceCount = safeResources.filter(
    (r) => r?.status === "INCOMPLETE" || r?.assessment?.status === "INCOMPLETE"
  ).length;

  const isIncomplete =
    coverageMetadataInvalid ||
    coverage.status === "INCOMPLETE" ||
    coverage.is_partial === true ||
    scanResults?.partial === true ||
    scanResults?.status === "INCOMPLETE" ||
    failures.length > 0 ||
    servicesFailedCount > 0 ||
    servicesUnknownCount > 0 ||
    incompleteResourceCount > 0 ||
    unverifiedChecks.length > 0;

  const coverageStatusLabel = coverageMetadataMissing
    ? "UNKNOWN"
    : isIncomplete
    ? "INCOMPLETE"
    : "COMPLETE";

  // Rule evaluation counts: rules belonging to UNKNOWN services or marked UNVERIFIED cannot count as evaluated
  const safeChecks = Array.isArray(evaluatedChecks) ? evaluatedChecks : [];
  const rulesAvailable = safeChecks.length;
  const unknownServiceSet = new Set(
    effectiveServiceRows.filter((s) => s.status === "UNKNOWN").map((s) => s.service)
  );
  const skippedServiceSet = new Set(validSkippedOptionalServices);
  const rulesCanVerifyEvaluated = !coverageMetadataMissing;

  let rulesEvaluated = 0;
  let rulesSkippedOptional = 0;
  let rulesFailed = 0;
  let rulesUnverified = 0;
  let rulesNotApplicable = 0;

  if (rulesCanVerifyEvaluated) {
    for (const check of safeChecks) {
      const evalStatus = check?.eval?.status;
      if (skippedServiceSet.has(check?.service) || evalStatus === "SKIPPED_OPTIONAL") {
        rulesSkippedOptional++;
      } else if (unknownServiceSet.has(check?.service) || evalStatus === "UNVERIFIED") {
        rulesUnverified++;
      } else if (evalStatus === "CHECK_FAILED") {
        rulesFailed++;
      } else {
        rulesEvaluated++;
        if (evalStatus === "NOT_APPLICABLE") {
          rulesNotApplicable++;
        }
      }
    }
  } else {
    rulesUnverified = rulesAvailable;
  }

  let serviceSummaryText;
  if (coverageMetadataMissing) {
    serviceSummaryText = "Service coverage unknown";
  } else {
    const qualifiers = [];
    if (servicesUnknownCount > 0) qualifiers.push(`${servicesUnknownCount} unknown`);
    if (servicesSkippedCount > 0) {
      qualifiers.push(`${validSkippedOptionalServices.join(", ")} skipped`);
    }
    if (coverageMetadataInconsistent && servicesUnknownCount === 0) {
      qualifiers.push("metadata inconsistent");
    }
    serviceSummaryText =
      qualifiers.length > 0
        ? `${servicesCompleteCount}/${servicesTargetCount} services complete (${qualifiers.join(", ")})`
        : `${servicesCompleteCount}/${servicesTargetCount} services complete`;
  }

  const {
    regionalConnectivityFailures,
    timeBudgetFailures,
    nonConnectivityFailures,
  } = groupCoverageFailures(failures);
  const permissionFailures = nonConnectivityFailures.filter((f) => f.category === "PERMISSION_DENIED");
  const throttlingFailures = nonConnectivityFailures.filter((f) => f.category === "THROTTLING_OR_TRANSIENT");
  const otherCollectionFailures = nonConnectivityFailures.filter(
    (f) => f.category !== "PERMISSION_DENIED" && f.category !== "THROTTLING_OR_TRANSIENT"
  );

  const formatListPreview = (items, limit = 4) => {
    const uniq = Array.from(new Set(items.filter(Boolean)));
    if (uniq.length <= limit) return uniq.join(", ");
    return `${uniq.slice(0, limit).join(", ")} +${uniq.length - limit} more`;
  };

  const joinClauses = (parts) => {
    if (parts.length === 0) return "";
    if (parts.length === 1) return parts[0];
    if (parts.length === 2) return `${parts[0]} and ${parts[1]}`;
    return `${parts.slice(0, -1).join(", ")}, and ${parts[parts.length - 1]}`;
  };

  const incompleteReasonParts = [];
  if (regionalConnectivityFailures.length > 0) {
    const regNames = regionalConnectivityFailures.map((g) => g.region);
    const n = regNames.length;
    incompleteReasonParts.push(
      `${n} region${n === 1 ? "" : "s"} couldn't be reached (${formatListPreview(regNames)})`
    );
  }
  if (timeBudgetFailures.length > 0) {
    const tbRegions = timeBudgetFailures.map((g) => g.region).filter((r) => r && r !== "global");
    const n = tbRegions.length || timeBudgetFailures.length;
    incompleteReasonParts.push(
      tbRegions.length > 0
        ? `${n} region${n === 1 ? "" : "s"} exceeded the scan time budget (${formatListPreview(tbRegions)})`
        : `${n} collector${n === 1 ? "" : "s"} exceeded the scan time budget`
    );
  }
  if (permissionFailures.length > 0) {
    const permSummaries = permissionFailures.map((f) =>
      f.required_permission ? `${f.service}: ${f.required_permission}` : f.service
    );
    const n = permissionFailures.length;
    incompleteReasonParts.push(
      `${n} missing IAM permission${n === 1 ? "" : "s"} (${formatListPreview(permSummaries, 3)})`
    );
  }
  if (throttlingFailures.length > 0) {
    const thrServices = throttlingFailures.map((f) => f.service);
    const n = throttlingFailures.length;
    incompleteReasonParts.push(
      `${n} AWS throttling/transient error${n === 1 ? "" : "s"} (${formatListPreview(thrServices, 3)})`
    );
  }
  if (otherCollectionFailures.length > 0) {
    const otherServices = otherCollectionFailures.map((f) => f.service);
    const n = otherCollectionFailures.length;
    incompleteReasonParts.push(
      `${n} collection error${n === 1 ? "" : "s"} (${formatListPreview(otherServices, 3)})`
    );
  }
  if (unverifiedChecks.length > 0) {
    const unvRules = unverifiedChecks.map((u) => `${u.service} ${u.ruleId}`.trim());
    const n = unverifiedChecks.length;
    incompleteReasonParts.push(
      `${n} check${n === 1 ? "" : "s"} could not be verified within the selected scan scope (${formatListPreview(unvRules, 3)})`
    );
  }
  if (incompleteReasonParts.length === 0 && incompleteResourceCount > 0) {
    incompleteReasonParts.push(
      `${incompleteResourceCount} incomplete resource check${incompleteResourceCount === 1 ? "" : "s"}`
    );
  }

  let incompleteSummaryText = "";
  if (coverageMetadataMissing) {
    incompleteSummaryText =
      "This report is missing per-service coverage metadata, so we withhold the numeric score rather than assuming complete coverage.";
  } else if (coverageMetadataInconsistent) {
    incompleteSummaryText = `This report's service coverage metadata is incomplete or inconsistent (${metadataIssues.length} issue${metadataIssues.length === 1 ? "" : "s"}), so we withhold the numeric score rather than assuming complete coverage.`;
  } else if (incompleteReasonParts.length > 0) {
    const joined = joinClauses(incompleteReasonParts);
    incompleteSummaryText = `${joined.charAt(0).toUpperCase()}${joined.slice(1)}, so we withhold the numeric score rather than guessing.`;
  } else if (isIncomplete) {
    incompleteSummaryText =
      "Some checks couldn't finish, so we withhold the numeric score rather than guessing.";
  }

  let rulesSummaryText;
  if (!rulesCanVerifyEvaluated) {
    rulesSummaryText = `${rulesAvailable} rules available (coverage unverified)`;
  } else {
    const qualifiers = [];
    if (rulesFailed > 0) {
      const ruleCauseParts = [];
      if (regionalConnectivityFailures.length > 0) {
        const regCount = regionalConnectivityFailures.length;
        ruleCauseParts.push(`${regCount} region${regCount === 1 ? "" : "s"} unreachable`);
      }
      if (timeBudgetFailures.length > 0) {
        const tbCount = timeBudgetFailures.length;
        ruleCauseParts.push(`${tbCount} region${tbCount === 1 ? "" : "s"} timed out`);
      }
      if (permissionFailures.length > 0) {
        const pCount = permissionFailures.length;
        ruleCauseParts.push(`${pCount} missing permission${pCount === 1 ? "" : "s"}`);
      }
      if (throttlingFailures.length > 0) {
        const tCount = throttlingFailures.length;
        ruleCauseParts.push(`${tCount} throttled`);
      }
      if (otherCollectionFailures.length > 0) {
        const oCount = otherCollectionFailures.length;
        ruleCauseParts.push(`${oCount} collection error${oCount === 1 ? "" : "s"}`);
      }
      if (ruleCauseParts.length > 0) {
        qualifiers.push(`${rulesFailed} not fully verified — ${ruleCauseParts.join(", ")}`);
      } else if (regionsFailed.length > 0) {
        const regCount = regionsFailed.length;
        qualifiers.push(
          `${rulesFailed} not fully verified — collection incomplete in ${regCount} region${regCount === 1 ? "" : "s"}`
        );
      } else {
        qualifiers.push(`${rulesFailed} not fully verified — collection incomplete`);
      }
    }
    if (rulesUnverified > 0) qualifiers.push(`${rulesUnverified} unverified`);
    if (rulesSkippedOptional > 0) qualifiers.push(`${rulesSkippedOptional} skipped`);
    if (coverageMetadataInconsistent && rulesUnverified === 0 && rulesFailed === 0) {
      qualifiers.push("metadata inconsistent");
    }
    rulesSummaryText =
      qualifiers.length > 0
        ? `${rulesEvaluated}/${rulesAvailable} rules evaluated (${qualifiers.join(", ")})`
        : `${rulesEvaluated}/${rulesAvailable} rules evaluated`;
  }

  return {
    coverage,
    failures,
    regionalConnectivityFailures,
    timeBudgetFailures,
    nonConnectivityFailures,
    permissionFailures,
    throttlingFailures,
    otherCollectionFailures,
    incompleteReasonParts,
    incompleteSummaryText,
    scannerStatuses,
    hasServiceSummary: !coverageMetadataMissing,
    coverageMetadataMissing,
    coverageMetadataInconsistent,
    coverageMetadataInvalid,
    metadataIssues,
    missingServices,
    duplicateServices,
    unexpectedServices,
    malformedEntriesCount,
    invalidStatusServices,
    conflictingSkippedServices,
    serviceRows: effectiveServiceRows,
    unverifiedChecks,
    servicesSupportedTotal,
    servicesTargetCount,
    servicesCompleteCount,
    servicesSkippedCount,
    servicesFailedCount,
    servicesUnknownCount,
    skippedOptionalServices: validSkippedOptionalServices,
    skippedOptionalChecks,
    regionsScanned,
    regionsSucceeded,
    regionsFailed,
    incompleteResourceCount,
    isIncomplete,
    coverageStatusLabel,
    rulesAvailable,
    rulesEvaluated,
    rulesNotApplicable,
    rulesSkippedOptional,
    rulesFailed,
    rulesNotFullyVerified: rulesFailed,
    rulesUnverified,
    rulesCanVerifyEvaluated,
    serviceSummaryText,
    rulesSummaryText,
  };
}
