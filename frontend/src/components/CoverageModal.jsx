import { useRef } from "react";
import { summarizeCoverage } from "../utils/coverageSummary";
import { useDialogFocus } from "../utils/useDialogFocus";

export default function CoverageModal({
  isOpen,
  onClose,
  coverage = {},
  coverageSummary = null,
  allResourcesCount = 0,
}) {
  const dialogRef = useRef(null);
  useDialogFocus(isOpen, onClose, dialogRef);

  if (!isOpen) return null;

  const summary = coverageSummary || summarizeCoverage({ coverage }, [], []);
  const isIncomplete = summary.isIncomplete;
  const coverageMetadataMissing = summary.coverageMetadataMissing;
  const coverageMetadataInconsistent = summary.coverageMetadataInconsistent;
  const metadataIssues = summary.metadataIssues || [];
  const failures = summary.failures;
  const regionalConnectivityFailures = summary.regionalConnectivityFailures || [];
  const timeBudgetFailures = summary.timeBudgetFailures || [];
  const nonConnectivityFailures = summary.nonConnectivityFailures || [];
  const unverifiedChecks = summary.unverifiedChecks || [];
  const serviceRows = summary.serviceRows;
  const skippedOptionalChecks = summary.skippedOptionalChecks;
  const regionsScanned = summary.regionsScanned;
  const regionsFailed = summary.regionsFailed;
  const regionsSucceeded = summary.regionsSucceeded;
  const servicesCompleteCount = summary.servicesCompleteCount;
  const servicesTargetCount = summary.servicesTargetCount;
  const servicesHaveGaps =
    coverageMetadataMissing ||
    coverageMetadataInconsistent ||
    summary.servicesFailedCount > 0 ||
    summary.servicesUnknownCount > 0;

  return (
    <div
      className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-end sm:items-center justify-center p-2.5 sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="coverage-modal-title"
      onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}
    >
      <div
        ref={dialogRef}
        tabIndex={-1}
        className="bg-slate-900 border border-slate-700/60 rounded-2xl shadow-2xl max-w-3xl w-full max-h-[92dvh] sm:max-h-[88dvh] overflow-hidden flex flex-col focus:outline-none"
      >
        <div className="flex items-start sm:items-center justify-between gap-3 p-4 sm:p-5 border-b border-slate-800 shrink-0">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h3 id="coverage-modal-title" className="text-sm sm:text-base font-bold text-white">
                Inventory Coverage &amp; Scan Transparency
              </h3>
              <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded border shrink-0 ${
                isIncomplete
                  ? "bg-orange-500/15 text-orange-300 border-orange-500/30"
                  : "bg-emerald-500/15 text-emerald-400 border-emerald-500/30"
              }`}>
                {summary.coverageStatusLabel}
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Inventory coverage is tracked strictly separately from security findings.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close coverage modal"
            className="w-9 h-9 sm:w-8 sm:h-8 shrink-0 flex items-center justify-center rounded-lg hover:bg-slate-800 text-slate-400 hover:text-white transition-colors cursor-pointer"
          >
            ✕
          </button>
        </div>

        <div
          tabIndex={0}
          role="region"
          aria-label="Coverage report details"
          className="p-4 sm:p-5 overflow-y-auto flex-1 space-y-5 text-xs"
        >
          {/* Top Stats */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
            <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-center">
              <p className="text-[10px] uppercase font-semibold text-slate-400">Regions Completed</p>
              <p className="text-sm font-bold text-slate-100 mt-0.5">
                {regionsScanned.length > 0 ? `${regionsSucceeded.length} / ${regionsScanned.length}` : "Unknown"}
              </p>
            </div>
            <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-center">
              <p className="text-[10px] uppercase font-semibold text-slate-400">Services Complete</p>
              <p className={`text-sm font-bold mt-0.5 ${servicesHaveGaps ? "text-orange-300" : "text-teal-400"}`}>
                {coverageMetadataMissing ? "Unknown" : `${servicesCompleteCount} / ${servicesTargetCount}`}
              </p>
            </div>
            <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-center">
              <p className="text-[10px] uppercase font-semibold text-slate-400">Resources Discovered</p>
              <p className="text-sm font-bold text-slate-100 mt-0.5">
                {coverage?.resources_inspected ?? allResourcesCount}
              </p>
            </div>
            <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-center">
              <p className="text-[10px] uppercase font-semibold text-slate-400">
                {regionalConnectivityFailures.length > 0 &&
                timeBudgetFailures.length === 0 &&
                nonConnectivityFailures.length === 0
                  ? "Unreachable Regions"
                  : "Collection Issues"}
              </p>
              <p className={`text-sm font-bold mt-0.5 ${failures.length > 0 ? "text-orange-400" : "text-emerald-400"}`}>
                {regionalConnectivityFailures.length + timeBudgetFailures.length + nonConnectivityFailures.length}
              </p>
            </div>
          </div>

          {/* Regional Connectivity Failures (grouped by region; never presented as missing IAM permissions) */}
          {regionalConnectivityFailures.length > 0 && (
            <div>
              <h4 className="text-[11px] font-semibold uppercase tracking-wider text-orange-400 mb-2">
                Regional Connectivity Issues ({regionalConnectivityFailures.length})
              </h4>
              <div
                tabIndex={0}
                role="region"
                aria-label="Regional endpoint connectivity issues"
                className="max-h-52 overflow-y-auto rounded-lg bg-orange-950/20 border border-orange-500/30 divide-y divide-orange-500/20"
              >
                {regionalConnectivityFailures.map((grp) => (
                  <div key={grp.region} className="p-3 space-y-1.5 text-[11px]">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <span className="font-semibold text-orange-200 break-words">
                        Region {grp.region}: endpoint connectivity could not be established
                      </span>
                      <span className="font-mono text-[10px] text-orange-300 bg-orange-950/60 px-1.5 py-0.5 rounded shrink-0">
                        Network / Timeout · Not an IAM Error
                      </span>
                    </div>
                    {(grp.reasons && grp.reasons.length > 0 ? grp.reasons : [grp.reason]).map((rText, rIdx) => (
                      <p key={rIdx} className="text-orange-200/85 break-words">{rText}</p>
                    ))}
                    <p className="text-[10px] text-slate-300 leading-relaxed">
                      Affected regional services ({grp.services.length}): {grp.services.join(", ")} (
                      {grp.collectorCount > 0
                        ? `${grp.collectorCount} regional collector${grp.collectorCount === 1 ? "" : "s"} could not run`
                        : ""}
                      {grp.collectorCount > 0 && grp.blockedCheckCount > 0 ? " and " : ""}
                      {grp.blockedCheckCount > 0
                        ? `${grp.blockedCheckCount} dependent check${grp.blockedCheckCount === 1 ? "" : "s"} could not be verified`
                        : ""}{" "}
                      in <span className="font-mono">{grp.region}</span>). This does not indicate missing IAM permissions.
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Scan Time-Budget Expirations (distinct from unreachable endpoints and IAM permissions) */}
          {timeBudgetFailures.length > 0 && (
            <div>
              <h4 className="text-[11px] font-semibold uppercase tracking-wider text-amber-300 mb-2">
                Scan Time-Budget Expirations ({timeBudgetFailures.length})
              </h4>
              <div
                tabIndex={0}
                role="region"
                aria-label="Scan time-budget expiration issues"
                className="max-h-52 overflow-y-auto rounded-lg bg-amber-950/20 border border-amber-500/30 divide-y divide-amber-500/20"
              >
                {timeBudgetFailures.map((grp) => (
                  <div key={grp.region} className="p-3 space-y-1.5 text-[11px]">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <span className="font-semibold text-amber-200 break-words">
                        Region {grp.region}: collector(s) exceeded scan time budget
                      </span>
                      <span className="font-mono text-[10px] text-amber-300 bg-amber-950/60 px-1.5 py-0.5 rounded shrink-0">
                        Scan Time Budget · Not an IAM Error
                      </span>
                    </div>
                    <p className="text-[10px] text-slate-300 leading-relaxed">
                      Affected services ({grp.services.length}): {grp.services.join(", ")} (
                      {grp.collectorCount} collector{grp.collectorCount === 1 ? "" : "s"} did not finish before the scan deadline in{" "}
                      <span className="font-mono">{grp.region}</span>). Re-run targeting fewer regions with{" "}
                      <code className="text-amber-200">--regions</code> if needed; this is not a missing IAM permission.
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Service & Permission Collection Failures (only non-connectivity, non-time-budget failures) */}
          {nonConnectivityFailures.length > 0 && (
            <div>
              <h4 className="text-[11px] font-semibold uppercase tracking-wider text-orange-400 mb-2">
                Missing Permissions, Throttling &amp; Service Failures ({nonConnectivityFailures.length})
              </h4>
              <div
                tabIndex={0}
                role="region"
                aria-label="Service and permission collection failures"
                className="max-h-52 overflow-y-auto rounded-lg bg-orange-950/20 border border-orange-500/30 divide-y divide-orange-500/20"
              >
                {nonConnectivityFailures.map((f, idx) => (
                  <div key={idx} className="p-2.5 space-y-1 text-[11px]">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <span className="font-semibold text-orange-200 break-words">
                        {f.service} · {f.label}
                      </span>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <span className="font-mono text-[10px] text-slate-200 bg-slate-900/70 px-1.5 py-0.5 rounded">
                          {f.category === "PERMISSION_DENIED"
                            ? "Missing IAM Permission"
                            : f.category === "THROTTLING_OR_TRANSIENT"
                            ? "AWS Throttling / Transient"
                            : "Collection Error"}
                        </span>
                        <span className="font-mono text-[10px] text-orange-300 bg-orange-950/60 px-1.5 py-0.5 rounded">
                          {f.region}
                        </span>
                      </div>
                    </div>
                    <p className="text-orange-200/80 break-words">{f.reason}</p>
                    {f.required_permission && f.category === "PERMISSION_DENIED" && (
                      <p className="text-[10px] font-mono text-slate-400 break-all">
                        Required IAM action(s): {f.required_permission}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Unverified Checks Outside Selected Scan Scope (distinct from permission/API failures) */}
          {unverifiedChecks.length > 0 && (
            <div>
              <h4 className="text-[11px] font-semibold uppercase tracking-wider text-amber-300 mb-2">
                Unverified Checks — Outside Selected Scan Scope ({unverifiedChecks.length})
              </h4>
              <div
                tabIndex={0}
                role="region"
                aria-label="Unverified checks outside selected scan scope"
                className="max-h-52 overflow-y-auto rounded-lg bg-amber-950/20 border border-amber-500/30 divide-y divide-amber-500/20"
              >
                {unverifiedChecks.map((u, idx) => (
                  <div key={`${u.ruleId}-${u.resourceId}-${idx}`} className="p-2.5 space-y-1 text-[11px]">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <span className="font-semibold text-amber-200 break-words">
                        {u.service} · {u.ruleId} ({u.resourceName})
                      </span>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <span className="font-mono text-[10px] text-amber-300 bg-amber-950/60 px-1.5 py-0.5 rounded">
                          UNVERIFIED · Not a Permission/API Error
                        </span>
                        <span className="font-mono text-[10px] text-slate-300 bg-slate-900/70 px-1.5 py-0.5 rounded">
                          {u.region}
                        </span>
                      </div>
                    </div>
                    <p className="text-amber-200/85 break-words">{u.reason}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Intentionally Skipped Optional Checks (distinct from failures and healthy) */}
          {skippedOptionalChecks.length > 0 && (
            <div>
              <h4 className="text-[11px] font-semibold uppercase tracking-wider text-sky-300 mb-2">
                Skipped Optional Checks — Not Marked Healthy ({skippedOptionalChecks.length})
              </h4>
              <div className="rounded-lg bg-sky-950/20 border border-sky-500/30 divide-y divide-sky-500/20">
                {skippedOptionalChecks.map((opt, idx) => (
                  <div key={idx} className="p-2.5 space-y-1 text-[11px]">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <span className="font-semibold text-sky-200">{opt.service}</span>
                      <span className="font-mono text-[10px] text-sky-300 bg-sky-950/60 px-1.5 py-0.5 rounded">
                        SKIPPED_OPTIONAL
                      </span>
                    </div>
                    <p className="text-sky-200/80 leading-relaxed">{opt.reason}</p>
                    {opt.opt_in_command && (
                      <p className="text-[10px] font-mono text-slate-400 break-all">
                        Opt in: {opt.opt_in_command}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Explicit Notice When Coverage Metadata Is Missing or Inconsistent */}
          {(coverageMetadataMissing || coverageMetadataInconsistent) && (
            <div className="rounded-lg bg-orange-950/25 border border-orange-500/35 p-3 space-y-1.5 text-[11px] text-orange-200">
              <p className="font-semibold text-orange-300">
                {coverageMetadataMissing
                  ? "Coverage metadata missing — services cannot be assumed complete"
                  : "Service coverage metadata incomplete or inconsistent — health score withheld"}
              </p>
              <p className="text-orange-200/85 leading-relaxed">
                {coverageMetadataMissing ? (
                  <>
                    This report does not include per-service coverage metadata (<code>coverage.service_summary</code>).
                    Services below are marked <code>UNKNOWN</code> and the numeric health score is withheld. Re-run{" "}
                    <code>aws-clarity scan</code> with the current CLI to generate full coverage telemetry.
                  </>
                ) : (
                  <>
                    The imported report&apos;s <code>coverage.service_summary</code> does not cleanly match AWS Clarity&apos;s{" "}
                    {summary.servicesSupportedTotal} supported services. Affected services are marked{" "}
                    <code>UNKNOWN</code> and overall coverage cannot be treated as complete:
                  </>
                )}
              </p>
              {coverageMetadataInconsistent && metadataIssues.length > 0 && (
                <ul className="list-disc pl-4 space-y-0.5 text-orange-200/90">
                  {metadataIssues.map((issue, idx) => (
                    <li key={idx}>{issue}</li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {/* 10-Service Resource Coverage Matrix */}
          <div>
            <h4 className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-2">
              10-Service Resource Coverage Matrix
            </h4>
            <div className="rounded-lg bg-slate-950 border border-slate-800 divide-y divide-slate-800/60 overflow-hidden">
              {serviceRows.map((svc) => {
                const ok = svc.status === "COMPLETE";
                const skipped = svc.status === "SKIPPED_OPTIONAL";
                const unknown = svc.status === "UNKNOWN";
                return (
                  <div key={svc.service} className="p-2.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-[11px]">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className={ok ? "text-emerald-400 font-bold" : skipped ? "text-sky-300 font-bold" : "text-orange-400 font-bold"}>
                          {ok ? "✓" : skipped ? "○" : unknown ? "?" : "⚠"}
                        </span>
                        <span className="font-semibold text-slate-200">{svc.service}</span>
                        <span className="text-[10px] text-slate-400">({svc.scope})</span>
                      </div>
                      <p className="text-[10px] text-slate-400 mt-0.5 pl-5">
                        Resource types: {(svc.resource_types || []).map((rt) => rt.label).join(", ")}
                      </p>
                      {svc.metadata_issue && (
                        <p className="text-[10px] text-orange-300/90 mt-0.5 pl-5">
                          {svc.metadata_issue}
                        </p>
                      )}
                      {svc.unverified_check_count > 0 && (
                        <p className="text-[10px] text-amber-300/90 mt-0.5 pl-5">
                          {svc.unverified_check_count} check{svc.unverified_check_count === 1 ? "" : "s"} unverified within selected scan scope
                        </p>
                      )}
                    </div>
                    <div className="flex items-center gap-2 pl-5 sm:pl-0 shrink-0">
                      <span className="text-slate-400 font-mono">
                        {skipped ? "skipped" : unknown ? "unknown" : `${svc.resource_count} found`}
                      </span>
                      <span className={`text-[10px] px-1.5 py-0.5 rounded font-mono ${
                        ok
                          ? "text-emerald-400 bg-emerald-500/10"
                          : skipped
                          ? "text-sky-300 bg-sky-500/15"
                          : "text-orange-300 bg-orange-500/15"
                      }`}>
                        {skipped ? "SKIPPED (OPTIONAL)" : svc.status}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Regions Scanned — clearly split between Succeeded vs Inaccessible/Failed */}
          {regionsScanned.length > 0 && (
            <div className="space-y-2">
              <h4 className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Enabled AWS Regions ({regionsSucceeded.length} completed · {regionsFailed.length} incomplete/inaccessible)
              </h4>
              <div className="flex flex-wrap gap-1.5">
                {regionsScanned.map((reg) => {
                  const isFailed = regionsFailed.includes(reg);
                  return (
                    <span
                      key={reg}
                      className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                        isFailed
                          ? "bg-orange-950/40 border-orange-500/40 text-orange-300"
                          : "bg-slate-950 border-slate-800 text-slate-300"
                      }`}
                    >
                      {isFailed ? `⚠ ${reg}` : `✓ ${reg}`}
                    </span>
                  );
                })}
              </div>
            </div>
          )}

          {/* Out of Scope */}
          {Array.isArray(coverage?.unsupported_services) && coverage.unsupported_services.length > 0 && (
            <div>
              <h4 className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-2">
                Intentionally Out of Scope (v1)
              </h4>
              <div className="rounded-lg bg-slate-950 border border-slate-800 divide-y divide-slate-800/60 overflow-hidden">
                {coverage.unsupported_services.map((item, idx) => (
                  <div key={idx} className="p-2.5 flex flex-col sm:flex-row sm:items-baseline sm:justify-between gap-1">
                    <span className="font-semibold text-slate-300 shrink-0">{item.service}</span>
                    <span className="text-slate-400 text-[11px] sm:text-right">{item.reason}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="p-4 border-t border-slate-800 bg-slate-900/50 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5 shrink-0">
          <span className="text-[11px] text-slate-400">
            Strictly read-only · Full API pagination · Optional S3 checks off by default (see Cost Transparency)
          </span>
          <button
            type="button"
            onClick={onClose}
            className="w-full sm:w-auto bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold px-4 py-2 sm:py-1.5 rounded-lg transition-colors cursor-pointer"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
