import { useState } from "react";

const FLOW_STAGES = [
  {
    id: "aws",
    index: "01",
    label: "Your AWS account",
    badge: "Read-only APIs",
    summary: "Allowlisted configuration metadata only. Zero resources modified.",
    detail:
      "The scanner calls only allowlisted Describe, List, and Get control-plane operations in commercial AWS regions. It never requests S3 object reads, database rows, or write permissions.",
  },
  {
    id: "scanner",
    index: "02",
    label: "Local scanner (your computer)",
    badge: "Talks only to AWS",
    summary: "Runs locally using your existing AWS CLI profile or SSO session.",
    detail:
      "Outbound traffic goes solely to official AWS endpoints (*.amazonaws.com) for the regions you scan. Zero telemetry, zero analytics, and no AWS Clarity backend.",
  },
  {
    id: "file",
    index: "03",
    label: "Report file on your computer",
    badge: "Mode 0600 JSON",
    summary: "Saved locally as aws-clarity-report.json with zero secrets.",
    detail:
      "Written atomically on your disk with owner-only permissions (0600 on POSIX). Secret keys, session tokens, and IAM passwords are never written.",
  },
  {
    id: "browser",
    index: "04",
    label: "This browser tab",
    badge: "In memory only",
    summary: "Imports the local file offline under connect-src 'none'.",
    detail:
      "Validated and rendered locally in browser memory. Nothing is uploaded, nothing is saved to localStorage or sessionStorage, and closing the tab clears the report.",
  },
];

export default function DataFlowDiagram({ containerRef = null }) {
  const [selectedStage, setSelectedStage] = useState(null);
  const activeDetail = FLOW_STAGES.find((stage) => stage.id === selectedStage) || null;

  const toggleStage = (id) => {
    setSelectedStage((prev) => (prev === id ? null : id));
  };

  return (
    <figure
      ref={containerRef}
      id="how-it-works"
      aria-labelledby="data-flow-heading"
      aria-describedby="data-flow-alt"
      className="ob-sheet p-4 sm:p-5 space-y-3"
    >
      <div className="flex items-center justify-between gap-2 pb-2.5 ob-rule-bottom">
        <span id="data-flow-heading" className="ob-kicker">
          FIG. 01 · DATA FLOW
        </span>
        <span className="ob-mono text-xs text-[var(--ob-ink-subtle)]">Static diagram</span>
      </div>

      {/* Node 1: AWS Account (outside local trust boundary) */}
      <button
        type="button"
        aria-expanded={selectedStage === "aws"}
        onClick={() => toggleStage("aws")}
        className="w-full text-left p-3 rounded-[4px] border border-[var(--ob-rule-ui)] bg-[var(--ob-paper)] hover:bg-[var(--ob-paper-alt)] transition-colors cursor-pointer"
      >
        <div className="flex items-center justify-between gap-2">
          <span className="text-sm font-semibold text-[var(--ob-ink)]">
            <span className="ob-mono text-xs text-[var(--ob-ink-subtle)] mr-1.5">01</span>
            {FLOW_STAGES[0].label}
          </span>
          <span className="ob-mono text-[11px] font-medium px-1.5 py-0.5 rounded-[2px] bg-[var(--ob-paper-alt)] border border-[var(--ob-rule)] text-[var(--ob-ink)]">
            {FLOW_STAGES[0].badge}
          </span>
        </div>
        <p className="mt-1 text-xs text-[var(--ob-ink-muted)] leading-snug">
          {FLOW_STAGES[0].summary}
        </p>
      </button>

      {/* Bidirectional AWS <-> Local Scanner Arrow */}
      <div className="flex items-center gap-2.5 px-2 py-0.5 text-xs text-[var(--ob-ink)]">
        <svg
          aria-hidden="true"
          width="24"
          height="26"
          viewBox="0 0 24 26"
          fill="none"
          className="shrink-0 text-[var(--ob-secondary)]"
        >
          <path
            d="M7 22V4M7 4L3.5 7.5M7 4L10.5 7.5"
            stroke="currentColor"
            strokeWidth="1.75"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <path
            d="M17 4V22M17 22L13.5 18.5M17 22L20.5 18.5"
            stroke="currentColor"
            strokeWidth="1.75"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
        <span className="ob-mono text-[11px] leading-snug text-[var(--ob-ink-muted)]">
          <strong className="text-[var(--ob-ink)]">Read-only requests out</strong> ·{" "}
          <strong className="text-[var(--ob-ink)]">Metadata back</strong> (direct to AWS)
        </span>
      </div>

      {/* Trust Boundary Box around Local Workstation & Browser */}
      <div
        className="rounded-[4px] border-2 border-dashed border-[var(--ob-secondary)] bg-[var(--ob-paper-alt)] p-3 space-y-2.5"
        aria-label="Local computer trust boundary"
      >
        <div className="flex flex-wrap items-center justify-between gap-1.5 pb-1.5 border-b border-[var(--ob-rule)]">
          <span className="ob-mono text-[11px] font-medium uppercase tracking-wider text-[var(--ob-secondary)]">
            Your computer · Trust boundary
          </span>
          <span className="ob-mono text-[11px] font-medium px-1.5 py-0.5 rounded-[2px] bg-[var(--ob-accent-soft)] text-[var(--ob-ink)]">
            Never sent to website
          </span>
        </div>

        {/* Node 2: Local Scanner */}
        <button
          type="button"
          aria-expanded={selectedStage === "scanner"}
          onClick={() => toggleStage("scanner")}
          className="w-full text-left p-2.5 rounded-[4px] border border-[var(--ob-rule-ui)] bg-[var(--ob-paper-raised)] hover:bg-[var(--ob-paper)] transition-colors cursor-pointer"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-sm font-semibold text-[var(--ob-ink)]">
              <span className="ob-mono text-xs text-[var(--ob-ink-subtle)] mr-1.5">02</span>
              {FLOW_STAGES[1].label}
            </span>
            <span className="ob-mono text-[11px] text-[var(--ob-ink-subtle)] shrink-0">
              {FLOW_STAGES[1].badge}
            </span>
          </div>
          <p className="mt-0.5 text-xs text-[var(--ob-ink-muted)] leading-snug">
            {FLOW_STAGES[1].summary}
          </p>
        </button>

        {/* Arrow 2 -> 3 */}
        <div className="flex items-center gap-2 px-1.5">
          <svg
            aria-hidden="true"
            width="16"
            height="18"
            viewBox="0 0 16 18"
            fill="none"
            className="shrink-0 text-[var(--ob-secondary)]"
          >
            <path
              d="M8 1V16M8 16L4 12M8 16L12 12"
              stroke="currentColor"
              strokeWidth="1.75"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
          <span className="ob-mono text-[11px] text-[var(--ob-ink-muted)]">
            Writes local report file
          </span>
        </div>

        {/* Node 3: Report file */}
        <button
          type="button"
          aria-expanded={selectedStage === "file"}
          onClick={() => toggleStage("file")}
          className="w-full text-left p-2.5 rounded-[4px] border border-[var(--ob-rule-ui)] bg-[var(--ob-paper-raised)] hover:bg-[var(--ob-paper)] transition-colors cursor-pointer"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-sm font-semibold text-[var(--ob-ink)]">
              <span className="ob-mono text-xs text-[var(--ob-ink-subtle)] mr-1.5">03</span>
              {FLOW_STAGES[2].label}
            </span>
            <span className="ob-mono text-[11px] text-[var(--ob-ink-subtle)] shrink-0">
              {FLOW_STAGES[2].badge}
            </span>
          </div>
          <p className="mt-0.5 text-xs text-[var(--ob-ink-muted)] leading-snug">
            {FLOW_STAGES[2].summary}
          </p>
        </button>

        {/* Arrow 3 -> 4 */}
        <div className="flex items-center gap-2 px-1.5">
          <svg
            aria-hidden="true"
            width="16"
            height="18"
            viewBox="0 0 16 18"
            fill="none"
            className="shrink-0 text-[var(--ob-secondary)]"
          >
            <path
              d="M8 1V16M8 16L4 12M8 16L12 12"
              stroke="currentColor"
              strokeWidth="1.75"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
          <span className="ob-mono text-[11px] text-[var(--ob-ink-muted)]">
            Opens in local browser memory (works offline)
          </span>
        </div>

        {/* Node 4: Browser tab */}
        <button
          type="button"
          aria-expanded={selectedStage === "browser"}
          onClick={() => toggleStage("browser")}
          className="w-full text-left p-2.5 rounded-[4px] border border-[var(--ob-rule-ui)] bg-[var(--ob-paper-raised)] hover:bg-[var(--ob-paper)] transition-colors cursor-pointer"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-sm font-semibold text-[var(--ob-ink)]">
              <span className="ob-mono text-xs text-[var(--ob-ink-subtle)] mr-1.5">04</span>
              {FLOW_STAGES[3].label}
            </span>
            <span className="ob-mono text-[11px] text-[var(--ob-ink-subtle)] shrink-0">
              {FLOW_STAGES[3].badge}
            </span>
          </div>
          <p className="mt-0.5 text-xs text-[var(--ob-ink-muted)] leading-snug">
            {FLOW_STAGES[3].summary}
          </p>
        </button>
      </div>

      {/* Optional expanded engineering detail when a node is activated */}
      {activeDetail && (
        <div
          role="note"
          className="p-3 rounded-[4px] bg-[var(--ob-paper)] border-l-[3px] border-[var(--ob-secondary)] text-xs text-[var(--ob-ink)] leading-relaxed"
        >
          <span className="ob-mono font-medium uppercase text-[var(--ob-secondary)] mr-1.5">
            Stage {activeDetail.index}:
          </span>
          {activeDetail.detail}
        </div>
      )}

      <figcaption
        id="data-flow-alt"
        className="pt-2 ob-rule-top text-xs text-[var(--ob-ink-muted)] leading-relaxed"
      >
        <strong className="text-[var(--ob-ink)]">
          AWS Clarity&apos;s website and project servers never receive your report or AWS
          credentials.
        </strong>{" "}
        Select any box above for technical notes.
      </figcaption>
    </figure>
  );
}
