import { SERVICE_COVERAGE_MATRIX, SUPPORTED_SERVICES } from "./constants.js";

/**
 * Single source of truth for coverage, service-completion, and rule-evaluation
 * summaries shared by DashboardScreen and CoverageModal so the overview and
 * coverage breakdown can never contradict each other.
 */
export function summarizeCoverage(scanResults = {}, evaluatedChecks = [], allResources = []) {
  const coverage =
    scanResults?.coverage && typeof scanResults.coverage === "object" && !Array.isArray(scanResults.coverage)
      ? scanResults.coverage
      : {};

  const failures = Array.isArray(coverage.failures) ? coverage.failures : [];
  const scannerStatuses = Array.isArray(coverage.scanner_statuses) ? coverage.scanner_statuses : [];
  const rawServiceSummary = Array.isArray(coverage.service_summary) ? coverage.service_summary : [];
  const hasServiceSummary = rawServiceSummary.length > 0;
  const coverageMetadataMissing = !hasServiceSummary;

  const skippedOptionalServices = Array.isArray(coverage.services_skipped_optional)
    ? coverage.services_skipped_optional
    : rawServiceSummary.filter((s) => s?.status === "SKIPPED_OPTIONAL").map((s) => s.service);

  const optionalChecks = Array.isArray(coverage.optional_checks) ? coverage.optional_checks : [];
  const skippedOptionalChecks = optionalChecks.filter((item) => item?.status === "SKIPPED_OPTIONAL");

  // Never manufacture COMPLETE rows when coverage.service_summary is missing.
  const serviceRows = hasServiceSummary
    ? rawServiceSummary
    : SERVICE_COVERAGE_MATRIX.map((m) => ({
        service: m.service,
        scope: m.scope,
        status: skippedOptionalServices.includes(m.service) ? "SKIPPED_OPTIONAL" : "UNKNOWN",
        resource_count: null,
        failure_count: 0,
        resource_types: m.resources.map((label) => ({ label })),
      }));

  const servicesSupportedTotal = serviceRows.length || SUPPORTED_SERVICES.length;
  const servicesSkippedCount = serviceRows.filter((s) => s?.status === "SKIPPED_OPTIONAL").length;
  const servicesCompleteCount = hasServiceSummary
    ? serviceRows.filter((s) => s?.status === "COMPLETE").length
    : 0;
  const servicesUnknownCount = serviceRows.filter((s) => s?.status === "UNKNOWN").length;
  const servicesFailedCount = serviceRows.filter(
    (s) => s?.status !== "COMPLETE" && s?.status !== "SKIPPED_OPTIONAL" && s?.status !== "UNKNOWN"
  ).length;
  const servicesTargetCount = Math.max(0, servicesSupportedTotal - servicesSkippedCount);

  const regionsScanned = Array.isArray(coverage.regions_scanned)
    ? coverage.regions_scanned
    : Array.isArray(scanResults?.regions)
    ? scanResults.regions
    : [];
  const regionsFailed = Array.isArray(coverage.regions_failed)
    ? coverage.regions_failed
    : Array.from(new Set(failures.map((f) => f?.region).filter((r) => regionsScanned.includes(r))));
  const regionsSucceeded = Array.isArray(coverage.regions_succeeded)
    ? coverage.regions_succeeded
    : regionsScanned.filter((r) => !regionsFailed.includes(r));

  const incompleteResourceCount = allResources.filter(
    (r) => r?.status === "INCOMPLETE" || r?.assessment?.status === "INCOMPLETE"
  ).length;

  const isIncomplete =
    coverageMetadataMissing ||
    coverage.status === "INCOMPLETE" ||
    coverage.is_partial === true ||
    scanResults?.partial === true ||
    scanResults?.status === "INCOMPLETE" ||
    failures.length > 0 ||
    servicesFailedCount > 0 ||
    incompleteResourceCount > 0;

  const coverageStatusLabel = coverageMetadataMissing
    ? "UNKNOWN"
    : isIncomplete
    ? "INCOMPLETE"
    : "COMPLETE";

  // Rule evaluation counts derived strictly from evaluatedChecks + coverage metadata
  const rulesAvailable = evaluatedChecks.length;
  const rulesSkippedOptional = evaluatedChecks.filter((c) => c?.eval?.status === "SKIPPED_OPTIONAL").length;
  const rulesFailed = evaluatedChecks.filter((c) => c?.eval?.status === "CHECK_FAILED").length;
  const rulesCanVerifyEvaluated = hasServiceSummary || scannerStatuses.length > 0;
  const rulesEvaluated = rulesCanVerifyEvaluated
    ? Math.max(0, rulesAvailable - rulesSkippedOptional - rulesFailed)
    : 0;

  let serviceSummaryText;
  if (coverageMetadataMissing) {
    serviceSummaryText = "Service coverage unknown";
  } else if (servicesSkippedCount > 0) {
    serviceSummaryText = `${servicesCompleteCount}/${servicesTargetCount} services complete (${skippedOptionalServices.join(", ")} skipped)`;
  } else {
    serviceSummaryText = `${servicesCompleteCount}/${servicesTargetCount} services complete`;
  }

  let rulesSummaryText;
  if (!rulesCanVerifyEvaluated) {
    rulesSummaryText = `${rulesAvailable} rules available (coverage unverified)`;
  } else if (rulesFailed > 0 || rulesSkippedOptional > 0) {
    const qualifiers = [];
    if (rulesFailed > 0) qualifiers.push(`${rulesFailed} failed`);
    if (rulesSkippedOptional > 0) qualifiers.push(`${rulesSkippedOptional} skipped`);
    rulesSummaryText = `${rulesEvaluated}/${rulesAvailable} rules evaluated (${qualifiers.join(", ")})`;
  } else {
    rulesSummaryText = `${rulesEvaluated}/${rulesAvailable} rules evaluated`;
  }

  return {
    coverage,
    failures,
    scannerStatuses,
    hasServiceSummary,
    coverageMetadataMissing,
    serviceRows,
    servicesSupportedTotal,
    servicesTargetCount,
    servicesCompleteCount,
    servicesSkippedCount,
    servicesFailedCount,
    servicesUnknownCount,
    skippedOptionalServices,
    skippedOptionalChecks,
    regionsScanned,
    regionsSucceeded,
    regionsFailed,
    incompleteResourceCount,
    isIncomplete,
    coverageStatusLabel,
    rulesAvailable,
    rulesEvaluated,
    rulesSkippedOptional,
    rulesFailed,
    rulesCanVerifyEvaluated,
    serviceSummaryText,
    rulesSummaryText,
  };
}
