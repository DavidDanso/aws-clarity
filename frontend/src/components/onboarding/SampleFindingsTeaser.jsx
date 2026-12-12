import { buildDemoScanData } from "../../data/demoScanData";

const SEVERITY_STYLES = {
  CRITICAL: {
    bg: "var(--ob-sev-critical-bg)",
    ink: "var(--ob-sev-critical-ink)",
    rule: "var(--ob-sev-critical-rule)",
  },
  WARNING: {
    bg: "var(--ob-sev-warning-bg)",
    ink: "var(--ob-sev-warning-ink)",
    rule: "var(--ob-sev-warning-rule)",
  },
  UNUSED: {
    bg: "var(--ob-sev-unused-bg)",
    ink: "var(--ob-sev-unused-ink)",
    rule: "var(--ob-sev-unused-rule)",
  },
};

export default function SampleFindingsTeaser({ onExploreDemo = null }) {
  const demo = buildDemoScanData();
  const sampleResources = [
    demo.resources?.security_groups?.[0],
    demo.resources?.ebs_volumes?.[0],
  ].filter(Boolean);

  if (sampleResources.length === 0) return null;

  return (
    <section
      aria-labelledby="sample-findings-heading"
      className="py-10 sm:py-12 ob-rule-top space-y-6"
    >
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-end">
        <div className="lg:col-span-8 space-y-1.5">
          <p className="ob-kicker">What you get · Sample data</p>
          <h2 id="sample-findings-heading" className="ob-h2">
            Every finding includes evidence and a manual fix
          </h2>
          <p className="text-sm sm:text-base text-[var(--ob-ink-muted)] max-w-[60ch] leading-relaxed">
            Each flagged resource shows what the scanner read, why it matters, and how to verify a
            fix yourself. Below are two entries from the built-in sample dataset.
          </p>
        </div>

        {onExploreDemo && (
          <div className="lg:col-span-4 lg:text-right">
            <button
              type="button"
              onClick={onExploreDemo}
              className="ob-link-action text-sm sm:text-base"
            >
              Inspect all {demo.summary.total_resources} sample resources in the demo →
            </button>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        {sampleResources.map((resource) => {
          const issue = resource.issues?.[0];
          if (!issue) return null;
          const sev = SEVERITY_STYLES[issue.severity] || SEVERITY_STYLES.WARNING;
          const evidenceEntries = Object.entries(issue.evidence || {});

          return (
            <article
              key={`${resource.id}-${issue.rule_id}`}
              className="ob-sheet p-5 flex flex-col justify-between gap-4"
            >
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 ob-rule-bottom">
                  <div className="flex items-center gap-2">
                    <span
                      className="ob-mono text-xs font-medium px-2 py-0.5 rounded-[2px] border"
                      style={{
                        backgroundColor: sev.bg,
                        color: sev.ink,
                        borderColor: sev.rule,
                      }}
                    >
                      {issue.severity}
                    </span>
                    <span className="ob-mono text-xs font-medium text-[var(--ob-ink)]">
                      {issue.rule_id}
                    </span>
                    <span className="text-xs text-[var(--ob-ink-subtle)]">
                      {issue.category}
                    </span>
                  </div>
                  <span className="ob-mono text-[11px] uppercase tracking-wider px-1.5 py-0.5 rounded-[2px] bg-[var(--ob-paper-alt)] border border-[var(--ob-rule)] text-[var(--ob-ink-subtle)]">
                    Sample data
                  </span>
                </div>

                <div className="space-y-1.5">
                  <h3 className="text-base sm:text-lg font-semibold text-[var(--ob-ink)] leading-snug">
                    {issue.title}
                  </h3>
                  <p className="text-sm text-[var(--ob-ink-muted)] leading-relaxed">
                    {issue.what_found} {issue.why}
                  </p>
                </div>
              </div>

              <div className="space-y-2 pt-3 ob-rule-top">
                <p className="ob-mono text-[11px] uppercase tracking-wider text-[var(--ob-ink-subtle)]">
                  Evidence · {resource.service} · {resource.region} · {resource.name}
                </p>
                <dl className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-xs">
                  {evidenceEntries.map(([key, val]) => (
                    <div key={key} className="min-w-0">
                      <dt className="ob-mono text-[var(--ob-ink-subtle)]">{key}</dt>
                      <dd className="ob-mono font-medium text-[var(--ob-ink)] break-words">{val}</dd>
                    </div>
                  ))}
                </dl>
              </div>
            </article>
          );
        })}
      </div>
    </section>
  );
}
