import { useEffect, useRef, useState } from "react";
import { maskAccountId } from "../utils/formatters";
import {
  DEFAULT_ZERO_COST_IAM_ACTIONS,
  IAM_POLICY_DEFAULT_JSON,
  IAM_POLICY_JSON,
  OPTIONAL_S3_IAM_ACTIONS,
  PERMISSION_PREVIEW_GROUPS,
  SERVICE_COVERAGE_MATRIX,
  SUPPORTED_SERVICES,
} from "../utils/constants";
import { SECURITY_CHECKS } from "../utils/securityChecksCatalog";
import {
  MAX_REPORT_BYTES,
  parseLocalAssessmentReport,
  sanitizeImportedFileName,
} from "../utils/reportImporter";
import { downloadLocalFile } from "../utils/reportSanitizer";
import TrustModal from "../components/TrustModal";
import FeedbackMenu from "../components/FeedbackMenu";
import DataFlowDiagram from "../components/onboarding/DataFlowDiagram";
import SampleFindingsTeaser from "../components/onboarding/SampleFindingsTeaser";
import GlossaryTerm from "../components/onboarding/GlossaryTerm";
import "../styles/onboarding-v2.css";

const RELEASE_VERSION = "1.1.8";
const RELEASE_WHEEL_FILE = `aws_clarity-${RELEASE_VERSION}-py3-none-any.whl`;
const RELEASE_TAG_URL = `https://github.com/DavidDanso/aws-clarity/releases/tag/v${RELEASE_VERSION}`;
const RELEASE_WHEEL_DOWNLOAD_URL = `https://github.com/DavidDanso/aws-clarity/releases/download/v${RELEASE_VERSION}/${RELEASE_WHEEL_FILE}`;
const RELEASE_CHECKSUMS_DOWNLOAD_URL = `https://github.com/DavidDanso/aws-clarity/releases/download/v${RELEASE_VERSION}/SHA256SUMS.txt`;
const CANONICAL_WEBSITE_URL = "https://dmydkbmdw1lzr.cloudfront.net";

const DEFAULT_SERVICES = SUPPORTED_SERVICES.filter((svc) => svc !== "S3");
const TOTAL_RESOURCE_TYPES = SERVICE_COVERAGE_MATRIX.reduce(
  (sum, row) => sum + row.resources.length,
  0
);
const TOTAL_RULES_COUNT = SECURITY_CHECKS.length;

const DEFAULT_SERVICE_GROUPS = [
  { name: "EC2", summary: "Instances, Elastic IPs, and security groups" },
  { name: "VPC", summary: "VPCs, Internet Gateways, and NAT Gateways" },
  { name: "EBS", summary: "Volumes and self-owned snapshots" },
  { name: "IAM", summary: "Users, roles, policy metadata, MFA, and key age" },
  { name: "Lambda", summary: "Function runtime and configuration metadata" },
  { name: "RDS", summary: "Database instance configuration" },
  { name: "DynamoDB", summary: "Table configuration metadata" },
  { name: "CloudWatch", summary: "Metric alarms and log-group retention" },
  { name: "CloudTrail", summary: "Trail configuration and logging status" },
];

const NOT_ASSESSED_ITEMS = [
  "AWS services beyond the 10 supported v1 services (including EKS, ECS, KMS, Route 53, and Secrets Manager)",
  "AWS Cost Explorer and Billing APIs (excluded to avoid per-request billing fees)",
  "Paid AWS security services such as GuardDuty, AWS Config, or Security Hub",
  "Customer data contents (S3 objects, RDS or DynamoDB rows, Lambda source code, environment variables, or log events)",
  "Non-commercial AWS partitions (AWS GovCloud, AWS China, and isolated partitions)",
];

const OS_INSTALL_CONFIG = {
  unix: {
    id: "unix",
    label: "macOS / Linux",
    shellLabel: "Terminal (macOS / Linux)",
    installCmd: `cd ~/Downloads\npython3 -m venv ~/.aws-clarity\n~/.aws-clarity/bin/pip install ./${RELEASE_WHEEL_FILE}`,
    verifyCmd: "~/.aws-clarity/bin/aws-clarity version",
    cliPrefix: "~/.aws-clarity/bin/aws-clarity",
    prereqNote: "python3 --version && aws --version",
  },
  windows: {
    id: "windows",
    label: "Windows (PowerShell)",
    shellLabel: "PowerShell (Windows)",
    installCmd: `Set-Location "$HOME\\Downloads"\npy -m venv "$HOME\\.aws-clarity"\n& "$HOME\\.aws-clarity\\Scripts\\pip.exe" install .\\${RELEASE_WHEEL_FILE}`,
    verifyCmd: `& "$HOME\\.aws-clarity\\Scripts\\aws-clarity.exe" version`,
    cliPrefix: `& "$HOME\\.aws-clarity\\Scripts\\aws-clarity.exe"`,
    prereqNote: "py --version; aws --version",
  },
};

function detectClientOS() {
  if (typeof navigator === "undefined") {
    return { os: "unix", detected: false };
  }
  const platform =
    navigator.userAgentData?.platform ||
    navigator.platform ||
    navigator.userAgent ||
    "";
  if (/win/i.test(platform)) {
    return { os: "windows", detected: true };
  }
  if (/mac|linux|x11|cros/i.test(platform)) {
    return { os: "unix", detected: true };
  }
  return { os: "unix", detected: false };
}

const VERIFY_CHECKSUM_COMMANDS = [
  {
    id: "checksum-macos",
    os: "macOS",
    group: "unix",
    cmd: "shasum -a 256 -c SHA256SUMS.txt --ignore-missing",
    note: "Run in your Downloads folder alongside the wheel and SHA256SUMS.txt. Look for ': OK'.",
  },
  {
    id: "checksum-linux",
    os: "Linux",
    group: "unix",
    cmd: "sha256sum -c SHA256SUMS.txt --ignore-missing",
    note: "Run in your Downloads folder alongside the wheel and SHA256SUMS.txt. Look for ': OK'.",
  },
  {
    id: "checksum-windows",
    os: "Windows (PowerShell)",
    group: "windows",
    cmd: `(Get-FileHash .\\${RELEASE_WHEEL_FILE} -Algorithm SHA256).Hash.ToLower()`,
    note: `Compare the 64-character hex digest against the ${RELEASE_WHEEL_FILE} entry in SHA256SUMS.txt.`,
  },
];

const STEPS = [
  {
    id: 1,
    num: "01",
    label: "Install the scanner",
    shortDesc: "Download the CLI and confirm it runs locally.",
    panelTitle: "Install the local scanner",
  },
  {
    id: 2,
    num: "02",
    label: "Connect your AWS login",
    shortDesc: "Use an existing AWS profile or read-only role.",
    panelTitle: "Connect your AWS login",
  },
  {
    id: 3,
    num: "03",
    label: "Scan and review",
    shortDesc: "Generate the JSON report and open it locally.",
    panelTitle: "Scan and review your report",
  },
];

const TRUST_COLUMNS = [
  {
    index: "01",
    title: "What it reads",
    body: `Calls ${DEFAULT_ZERO_COST_IAM_ACTIONS.length} allowlisted read-only control-plane APIs by default (plus ${OPTIONAL_S3_IAM_ACTIONS.length} optional S3 metadata actions when opted in). Collects supported configuration metadata, sanitized resource Name tags for display, and masked IAM Access Key IDs solely to check key age.`,
  },
  {
    index: "02",
    title: "What it never touches",
    body: "Never creates, updates, stops, or deletes AWS resources. Never reads S3 object contents, RDS or DynamoDB rows, Lambda source code or environment variables, non-Name tags, CloudWatch log events, AWS secret access keys, session tokens, or IAM passwords.",
  },
  {
    index: "03",
    title: "Where your report goes",
    body: "The scanner talks only to official AWS endpoints from your computer and writes aws-clarity-report.json locally (mode 0600). This browser tab validates and displays the file in memory under Content-Security-Policy connect-src 'none' with zero uploads and no automatic storage persistence.",
  },
];

const FAQ_ITEMS = [
  {
    question: "Can I use AWS Clarity with a production AWS account?",
    answer:
      "AWS Clarity runs locally under the AWS credentials you choose, calls only allowlisted read-only AWS APIs, and does not intentionally modify AWS resources or upload reports to a backend. However, read-only configuration metadata can still be sensitive, supported rules do not cover every AWS service or risk, and the health score is not a security certification. Use a dedicated read-only IAM role or IAM Identity Center permission set, and review the open-source code and IAM policy before running against production.",
  },
  {
    question: "Can the scanner modify my AWS resources?",
    answer:
      `No. The CLI enforces an explicit allowlist of strictly read-only control-plane API operations (${DEFAULT_ZERO_COST_IAM_ACTIONS.length} by default, plus ${OPTIONAL_S3_IAM_ACTIONS.length} optional S3 metadata actions) and never performs automatic remediation. You still remain responsible for the permissions attached to your AWS identity.`,
  },
  {
    question: "Will the scan cost money?",
    answer:
      `The default scan assesses ${DEFAULT_SERVICES.length} AWS services using ${DEFAULT_ZERO_COST_IAM_ACTIONS.length} read-only control-plane APIs that are not expected to add request charges for typical accounts. Optional S3 checks are off by default because AWS S3 bills LIST ($0.005/1,000) and GET ($0.0004/1,000) requests outside an account's 12-month S3 Free Tier; actual AWS costs depend on your account usage, AWS pricing, and applicable free allowances (see docs/COST_TRANSPARENCY.md). If you opt in with --include-s3-checks, the CLI displays pricing and asks for explicit confirmation first.`,
  },
  {
    question: "Does the website receive my report?",
    answer:
      "No. Reports are parsed locally in browser memory, never uploaded to any server, and never automatically saved to localStorage or sessionStorage. Production builds enforce Content-Security-Policy connect-src 'none'. Closing or refreshing the tab clears the active report state.",
  },
  {
    question: "What AWS permissions are required?",
    answer:
      `The default scan requires ${DEFAULT_ZERO_COST_IAM_ACTIONS.length} read-only Describe/List/Get actions across ${DEFAULT_SERVICES.join(", ")} (plus ${OPTIONAL_S3_IAM_ACTIONS.length} optional S3 bucket metadata actions when opted in). It never requests s3:ListBucket, s3:GetObject, or write permissions. Run aws-clarity policy --zero-cost-only or view docs/IAM_PERMISSIONS.md for the exact JSON.`,
  },
  {
    question: "What information does the report contain?",
    answer:
      "The local JSON file contains allowlisted configuration metadata (such as security group ingress rules, IAM MFA status, masked IAM Access Key IDs and key age, encryption flags, log retention, trail status, resource IDs/ARNs, sanitized resource Name tags for display, and account identifiers) plus deterministic findings and coverage status. Non-Name resource tag values are discarded—avoid placing sensitive data in resource Name tags if you do not want it in local reports. AWS Clarity never collects S3 file contents, database rows, Lambda source code or environment variable values, log events, full Access Key IDs, AWS secret access keys, session tokens, or IAM passwords.",
  },
];

function CopyButton({ isCopied, onClick, label = "command" }) {
  return (
    <button
      type="button"
      data-copied={isCopied ? "true" : "false"}
      onClick={onClick}
      aria-label={isCopied ? `Copied ${label}` : `Copy ${label}`}
      className="ob-copy-btn"
    >
      <span aria-hidden="true" className="ob-copy-icon">
        {isCopied ? (
          <svg
            width="13"
            height="13"
            viewBox="0 0 16 16"
            fill="none"
            stroke="currentColor"
            strokeWidth="2.2"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <polyline points="3 8.5 6.5 12 13 4.5" />
          </svg>
        ) : (
          <svg
            width="13"
            height="13"
            viewBox="0 0 16 16"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.6"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <rect x="5" y="5" width="9" height="9" rx="1.5" />
            <path d="M11 5V3.5A1.5 1.5 0 0 0 9.5 2h-6A1.5 1.5 0 0 0 2 3.5v6A1.5 1.5 0 0 0 3.5 11H5" />
          </svg>
        )}
      </span>
      <span>{isCopied ? "Copied" : "Copy"}</span>
    </button>
  );
}

function InlineDisclosure({
  title,
  subtitle = "",
  isOpen,
  onToggle,
  children,
}) {
  return (
    <div data-open={isOpen ? "true" : "false"} className="ob-disclosure-row">
      <button
        type="button"
        aria-expanded={isOpen}
        onClick={onToggle}
        className="ob-disclosure-trigger text-sm sm:text-[15px] font-semibold"
      >
        <svg
          aria-hidden="true"
          xmlns="http://www.w3.org/2000/svg"
          width="16"
          height="16"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="2.2"
          className={`ob-disclosure-chevron mt-1 shrink-0 text-[var(--ob-secondary)] ${
            isOpen ? "rotate-90" : ""
          }`}
        >
          <polyline points="9 18 15 12 9 6" />
        </svg>
        <span className="min-w-0 flex-1">
          <span className="block">{title}</span>
          {subtitle && (
            <span className="block text-sm font-normal text-[var(--ob-ink-muted)] mt-0.5 leading-snug">
              {subtitle}
            </span>
          )}
        </span>
      </button>
      {isOpen && (
        <div className="pb-4 pl-7 pr-1 text-sm sm:text-[15px] text-[var(--ob-ink-muted)] space-y-3 leading-relaxed">
          {children}
        </div>
      )}
    </div>
  );
}

function CommandBlock({ label = "", command, copyKey, copiedKey, onCopy, copyAriaLabel }) {
  const isCopied = copiedKey === copyKey;
  return (
    <div className="ob-receipt">
      <div className="ob-receipt-header">
        <span className="ob-receipt-label">{label || "Command"}</span>
        <CopyButton
          isCopied={isCopied}
          onClick={() => onCopy(copyKey, command, copyAriaLabel || label || "Command")}
          label={copyAriaLabel || label || "Command"}
        />
      </div>
      <pre tabIndex={0} className="ob-receipt-pre">
        {command}
      </pre>
    </div>
  );
}

function StepSummaryBand({ whatYouDo, why, whatYouSee }) {
  return (
    <dl className="grid grid-cols-1 sm:grid-cols-3 gap-3 p-3.5 rounded-[4px] bg-[var(--ob-paper-alt)] border border-[var(--ob-rule)] text-xs sm:text-sm">
      <div>
        <dt className="ob-mono text-[11px] uppercase tracking-wider text-[var(--ob-ink-subtle)]">
          What you do
        </dt>
        <dd className="mt-1 text-[var(--ob-ink)] leading-snug">{whatYouDo}</dd>
      </div>
      <div>
        <dt className="ob-mono text-[11px] uppercase tracking-wider text-[var(--ob-ink-subtle)]">
          Why
        </dt>
        <dd className="mt-1 text-[var(--ob-ink)] leading-snug">{why}</dd>
      </div>
      <div>
        <dt className="ob-mono text-[11px] uppercase tracking-wider text-[var(--ob-ink-subtle)]">
          What you should see
        </dt>
        <dd className="mt-1 text-[var(--ob-ink)] leading-snug">{whatYouSee}</dd>
      </div>
    </dl>
  );
}

export default function SetupScreen({
  initialStep = 1,
  focusImportOnMount = false,
  onImportReport,
  onExploreDemo,
  onResumeReport = null,
  resumableAccountId = "",
  importError = "",
  setImportError,
  dataControls = null,
}) {
  const fileInputRef = useRef(null);
  const chooseFileBtnRef = useRef(null);
  const importDropzoneRef = useRef(null);
  const mainRef = useRef(null);
  const howItWorksRef = useRef(null);
  const workspaceRef = useRef(null);
  const securityRef = useRef(null);
  const scopeRef = useRef(null);
  const highlightRef = useRef(null);

  // Fresh visits begin on Step 1; navigating from Demo "Import My Report" opens Step 3 directly
  const resolvedInitialStep = [1, 2, 3].includes(initialStep) ? initialStep : 1;
  const [activeStep, setActiveStep] = useState(resolvedInitialStep);

  useEffect(() => {
    if (!focusImportOnMount || resolvedInitialStep !== 3) return;
    const frameId = requestAnimationFrame(() => {
      const targetEl = importDropzoneRef.current || workspaceRef.current;
      if (targetEl) {
        const prefersReduced =
          typeof window !== "undefined" &&
          window.matchMedia &&
          window.matchMedia("(prefers-reduced-motion: reduce)").matches;
        targetEl.scrollIntoView({ behavior: prefersReduced ? "auto" : "smooth", block: "center" });
      }
      chooseFileBtnRef.current?.focus({ preventScroll: true });
    });
    return () => cancelAnimationFrame(frameId);
  }, [focusImportOnMount, resolvedInitialStep]);

  // One-shot scroll-in reveal for highlighter underline (strictly static under reduced motion)
  const [highlightVisible, setHighlightVisible] = useState(false);
  useEffect(() => {
    const el = highlightRef.current;
    if (!el || typeof IntersectionObserver === "undefined") {
      setHighlightVisible(true);
      return;
    }
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          setHighlightVisible(true);
          observer.disconnect();
        }
      },
      { threshold: 0.4 }
    );
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // Navigation & Trust modal
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [trustModalOpen, setTrustModalOpen] = useState(false);

  // Guided onboarding state (automatic OS detection with simple fallback selector)
  const initialOS = detectClientOS();
  const [selectedOS, setSelectedOS] = useState(initialOS.os);
  const [osDetected] = useState(initialOS.detected);
  const [openPanels, setOpenPanels] = useState({});
  const [includeS3, setIncludeS3] = useState(false);
  const [policyVariant, setPolicyVariant] = useState("default");
  const [showPolicyJson, setShowPolicyJson] = useState(false);

  // Step 3 drag-and-drop & loading state
  const [isDragging, setIsDragging] = useState(false);
  const [isParsingFile, setIsParsingFile] = useState(false);

  // Clipboard & screen reader live region
  const [copiedKey, setCopiedKey] = useState(null);
  const [statusAnnouncement, setStatusAnnouncement] = useState("");

  const activeOS = OS_INSTALL_CONFIG[selectedOS] || OS_INSTALL_CONFIG.unix;
  const s3Flag = includeS3 ? " --include-s3-checks" : "";
  const doctorCommand = `${activeOS.cliPrefix} doctor`;
  const scanCommand = `${activeOS.cliPrefix} scan${s3Flag} --output aws-clarity-report.json`;
  const provenanceCommand = `gh attestation verify ${RELEASE_WHEEL_FILE} --repo DavidDanso/aws-clarity`;

  const activePolicyJson =
    policyVariant === "with-s3" ? IAM_POLICY_JSON : IAM_POLICY_DEFAULT_JSON;
  const activePolicyFilename =
    policyVariant === "with-s3"
      ? "aws-clarity-readonly-policy-with-s3.json"
      : "aws-clarity-readonly-policy-default.json";

  const togglePanel = (key) => {
    setOpenPanels((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const scrollToElement = (el, block = "start") => {
    if (!el) return;
    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    el.scrollIntoView({ behavior: prefersReduced ? "auto" : "smooth", block });
  };

  const selectStep = (stepNumber, { scroll = false, focusImport = false } = {}) => {
    setActiveStep(stepNumber);
    const meta = STEPS[stepNumber - 1];
    setStatusAnnouncement(`Step ${meta.num} of 03: ${meta.panelTitle}.`);
    if (scroll || focusImport) {
      requestAnimationFrame(() => {
        if (focusImport) {
          scrollToElement(importDropzoneRef.current || workspaceRef.current, "center");
          chooseFileBtnRef.current?.focus({ preventScroll: true });
        } else if (scroll) {
          scrollToElement(workspaceRef.current, "start");
        }
      });
    }
  };

  const handleCopy = async (key, text, label = "Command") => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setStatusAnnouncement(`${label} copied to clipboard.`);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      // Clipboard unavailable in restricted browser context
    }
  };

  const handleOSChange = (osId) => {
    setSelectedOS(osId);
    const nextOS = OS_INSTALL_CONFIG[osId] || OS_INSTALL_CONFIG.unix;
    setStatusAnnouncement(`Showing installation and CLI commands for ${nextOS.label}.`);
  };

  const processSelectedFile = async (file) => {
    if (!file) return;
    if (setImportError) setImportError("");
    setActiveStep(3);
    setIsParsingFile(true);
    try {
      if (typeof file.size === "number" && file.size > MAX_REPORT_BYTES) {
        throw new Error(
          "Report file exceeds the 25 MB local browser safety limit. " +
            "Why: Large files can freeze browser memory. " +
            "Next: Re-run `aws-clarity scan` with specific regions (e.g. `--regions us-east-1,eu-west-1`) and `--compact`."
        );
      }
      const text = await file.text();
      const parsed = parseLocalAssessmentReport(text, file.size);
      setStatusAnnouncement("Report validated locally. Opening dashboard.");
      onImportReport(parsed, sanitizeImportedFileName(file.name));
    } catch (err) {
      if (setImportError) {
        setImportError(err.message || "Could not import the selected report file.");
      }
      setStatusAnnouncement("Report import failed. Review the validation error message.");
    } finally {
      setIsParsingFile(false);
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
    }
  };

  const handleFileInputChange = (e) => {
    const file = e.target.files?.[0];
    processSelectedFile(file);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer?.files?.[0];
    processSelectedFile(file);
  };

  return (
    <div data-onboarding="v2" className="pb-24">
      <button
        type="button"
        onClick={() => mainRef.current?.focus()}
        className="skip-link"
      >
        Skip to main content
      </button>

      {/* Polite screen-reader announcer */}
      <div className="sr-only" aria-live="polite" aria-atomic="true">
        {statusAnnouncement}
      </div>

      {/* Hidden local JSON report input (untouched importer pipeline) */}
      <input
        ref={fileInputRef}
        id="report-file-input"
        type="file"
        accept=".json,application/json"
        onChange={handleFileInputChange}
        className="hidden"
      />

      {/* A. Field-Manual Top Bar with Custom AWS Clarity Mark */}
      <header className="ob-rule-bottom">
        <div className="clarity-shell py-3.5">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-2.5 min-w-0">
              <svg
                aria-hidden="true"
                width="28"
                height="28"
                viewBox="0 0 28 28"
                fill="none"
                className="shrink-0"
              >
                <rect
                  x="1"
                  y="1"
                  width="26"
                  height="26"
                  rx="3"
                  fill="var(--ob-paper-raised)"
                  stroke="var(--ob-ink)"
                  strokeWidth="1.5"
                />
                <path
                  d="M7 10V7H10M18 7H21V10M21 18V21H18M10 21H7V18"
                  stroke="var(--ob-secondary)"
                  strokeWidth="1.6"
                  strokeLinecap="square"
                />
                <path
                  d="M14 9.5L18.5 14L14 18.5L9.5 14Z"
                  fill="var(--ob-accent-soft)"
                  stroke="var(--ob-ink)"
                  strokeWidth="1.4"
                />
                <circle cx="14" cy="14" r="1.6" fill="var(--ob-secondary)" />
              </svg>
              <div className="flex flex-wrap items-center gap-x-2.5 min-w-0">
                <span className="ob-display text-lg font-semibold tracking-tight truncate">
                  AWS Clarity
                </span>
                <span
                  aria-hidden="true"
                  className="hidden sm:inline-block h-3.5 w-px bg-[var(--ob-rule)]"
                />
                <span className="hidden sm:inline ob-mono text-[11px] uppercase tracking-wider text-[var(--ob-ink-subtle)]">
                  CLI v{RELEASE_VERSION} · Read-Only
                </span>
              </div>
            </div>

            <nav aria-label="Primary" className="flex items-center">
              <ul className="hidden md:flex items-center gap-6 text-sm font-medium text-[var(--ob-ink-muted)]">
                <li>
                  <button
                    type="button"
                    onClick={() => scrollToElement(howItWorksRef.current)}
                    className="hover:text-[var(--ob-ink)] transition-colors cursor-pointer bg-transparent border-0 p-0"
                  >
                    How it works
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => scrollToElement(securityRef.current)}
                    className="hover:text-[var(--ob-ink)] transition-colors cursor-pointer bg-transparent border-0 p-0"
                  >
                    Trust
                  </button>
                </li>
                <li>
                  <button
                    type="button"
                    onClick={() => scrollToElement(scopeRef.current)}
                    className="hover:text-[var(--ob-ink)] transition-colors cursor-pointer bg-transparent border-0 p-0"
                  >
                    Scope
                  </button>
                </li>
                <li>
                  <a
                    href="https://github.com/DavidDanso/aws-clarity/blob/main/docs/GETTING_STARTED.md"
                    target="_blank"
                    rel="noopener noreferrer"
                    className="hover:text-[var(--ob-ink)] transition-colors"
                  >
                    Docs
                  </a>
                </li>
                <li>
                  <a
                    href="https://github.com/DavidDanso/aws-clarity"
                    target="_blank"
                    rel="noopener noreferrer"
                    className="hover:text-[var(--ob-ink)] transition-colors"
                  >
                    GitHub
                  </a>
                </li>
              </ul>

              <button
                type="button"
                aria-expanded={mobileNavOpen}
                aria-controls="mobile-primary-nav"
                onClick={() => setMobileNavOpen((prev) => !prev)}
                className="md:hidden inline-flex items-center px-3 py-2 rounded-[4px] border border-[var(--ob-rule-ui)] bg-[var(--ob-paper-raised)] text-sm font-semibold text-[var(--ob-ink)] cursor-pointer"
              >
                {mobileNavOpen ? "Close" : "Menu"}
              </button>
            </nav>
          </div>

          {mobileNavOpen && (
            <ul
              id="mobile-primary-nav"
              className="md:hidden mt-3 pt-3 ob-rule-top flex flex-col gap-1 text-base text-[var(--ob-ink)]"
            >
              <li>
                <button
                  type="button"
                  onClick={() => {
                    setMobileNavOpen(false);
                    scrollToElement(howItWorksRef.current);
                  }}
                  className="w-full text-left py-2.5 bg-transparent border-0 cursor-pointer font-medium"
                >
                  How it works
                </button>
              </li>
              <li>
                <button
                  type="button"
                  onClick={() => {
                    setMobileNavOpen(false);
                    scrollToElement(securityRef.current);
                  }}
                  className="w-full text-left py-2.5 bg-transparent border-0 cursor-pointer font-medium"
                >
                  Trust
                </button>
              </li>
              <li>
                <button
                  type="button"
                  onClick={() => {
                    setMobileNavOpen(false);
                    scrollToElement(scopeRef.current);
                  }}
                  className="w-full text-left py-2.5 bg-transparent border-0 cursor-pointer font-medium"
                >
                  Scope
                </button>
              </li>
              <li>
                <a
                  href="https://github.com/DavidDanso/aws-clarity/blob/main/docs/GETTING_STARTED.md"
                  target="_blank"
                  rel="noopener noreferrer"
                  onClick={() => setMobileNavOpen(false)}
                  className="block py-2.5 font-medium"
                >
                  Docs
                </a>
              </li>
              <li>
                <a
                  href="https://github.com/DavidDanso/aws-clarity"
                  target="_blank"
                  rel="noopener noreferrer"
                  onClick={() => setMobileNavOpen(false)}
                  className="block py-2.5 font-medium"
                >
                  GitHub
                </a>
              </li>
            </ul>
          )}
        </div>
      </header>

      <main
        ref={mainRef}
        id="main-content"
        tabIndex={-1}
        className="clarity-shell focus:outline-none"
      >
        {/* B. Asymmetric 12-Col Hero with Integrated Static Data-Flow Diagram */}
        <section
          aria-labelledby="hero-heading"
          className="pt-6 pb-8 sm:pt-8 sm:pb-10 lg:pt-10 lg:pb-12 grid grid-cols-1 lg:grid-cols-12 gap-7 lg:gap-9 items-start"
        >
          {/* Left Reading Column (7 cols): What, Why-Safe, Next Action */}
          <div className="lg:col-span-7 space-y-4">
            <p className="ob-kicker">Local AWS Assessment · Read-Only</p>

            <h1 id="hero-heading" className="ob-hero-h1">
              Scan your AWS account locally. Find security issues and resources that may be costing
              you unnecessarily.
            </h1>

            <p className="text-base sm:text-[17px] text-[var(--ob-ink-muted)] leading-relaxed max-w-[58ch]">
              <mark className="ob-mark font-medium">Your report stays on your computer.</mark> The
              local scanner communicates directly with AWS using{" "}
              <mark className="ob-mark font-medium">read-only requests</mark>. AWS Clarity&apos;s
              website never receives your AWS credentials or assessment report.
            </p>

            {/* Primary CTA + Secondary CTA + Text Link */}
            <div className="space-y-3 pt-1">
              <div className="flex flex-col sm:flex-row sm:items-center gap-3">
                <button
                  type="button"
                  onClick={() => selectStep(1, { scroll: true })}
                  className="ob-btn-primary w-full sm:w-auto"
                >
                  Start an assessment
                </button>
                {onExploreDemo && (
                  <button
                    type="button"
                    onClick={onExploreDemo}
                    className="ob-btn-secondary w-full sm:w-auto"
                  >
                    Explore the demo, no AWS needed
                  </button>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-sm">
                <button
                  type="button"
                  onClick={() => selectStep(3, { scroll: true, focusImport: true })}
                  className="ob-link-action"
                >
                  I already have a report →
                </button>
                <span className="ob-mono text-xs text-[var(--ob-ink-subtle)]">
                  3 steps · Runs on your computer
                </span>
              </div>
            </div>

            {/* Three Short Trust Points (Fits Above the Fold on 390x844) */}
            <ul
              aria-label="Core trust guarantees"
              className="pt-4 ob-rule-top grid grid-cols-1 sm:grid-cols-3 gap-3 sm:gap-5 text-xs sm:text-sm"
            >
              <li className="space-y-0.5">
                <strong className="block font-semibold text-[var(--ob-ink)]">
                  Strictly read-only
                </strong>
                <span className="text-[var(--ob-ink-muted)] leading-snug block">
                  Lists and describes config. Cannot create, change, stop, or delete anything.
                </span>
              </li>
              <li className="space-y-0.5">
                <strong className="block font-semibold text-[var(--ob-ink)]">
                  Report never uploaded
                </strong>
                <span className="text-[var(--ob-ink-muted)] leading-snug block">
                  Saved on your disk and read in local browser memory only.
                </span>
              </li>
              <li className="space-y-0.5">
                <strong className="block font-semibold text-[var(--ob-ink)]">
                  Talks only to AWS
                </strong>
                <span className="text-[var(--ob-ink-muted)] leading-snug block">
                  Scanner connects directly to AWS from your computer. Zero telemetry.
                </span>
              </li>
            </ul>

            {/* Resume Banner (Unchanged Behavior) */}
            {onResumeReport && (
              <div className="p-3.5 rounded-[4px] border border-[var(--ob-secondary)] bg-[var(--ob-secondary-tint)] flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-sm">
                <span className="text-[var(--ob-ink)]">
                  Report for{" "}
                  <strong className="ob-mono">
                    Account {maskAccountId(resumableAccountId)}
                  </strong>{" "}
                  is open in browser memory.
                </span>
                <button
                  type="button"
                  onClick={onResumeReport}
                  className="ob-link-action text-sm self-start sm:self-auto"
                >
                  Return to Dashboard →
                </button>
              </div>
            )}
          </div>

          {/* Right Column (5 cols): Static Hand-Built Data-Flow Diagram */}
          <div className="lg:col-span-5">
            <DataFlowDiagram containerRef={howItWorksRef} />
          </div>
        </section>

        {/* C. "What You Get" Sample Findings Teaser (Below Hero, Never Inside It) */}
        <SampleFindingsTeaser onExploreDemo={onExploreDemo} />

        {/* D. Unified 3-Step Guided Field Manual (Asymmetric 4 / 8 with Sticky Rail) */}
        <section
          ref={workspaceRef}
          id="onboarding-workspace"
          aria-labelledby="workspace-heading"
          className="py-8 sm:py-11 ob-rule-top space-y-6"
        >
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-end">
            <div className="lg:col-span-8 space-y-2">
              <p className="ob-kicker">Field procedure · Three steps</p>
              <h2 id="workspace-heading" className="ob-h2">
                Run a local{" "}
                <span
                  ref={highlightRef}
                  data-visible={highlightVisible ? "true" : "false"}
                  className="ob-hl-underline"
                >
                  read-only assessment
                </span>
              </h2>
              <p className="text-sm sm:text-base text-[var(--ob-ink-muted)] max-w-[60ch] leading-relaxed">
                Follow the three steps below in order. This website cannot detect when a terminal
                command finishes, so move to the next step whenever you are ready.
              </p>
            </div>
            <div className="lg:col-span-4 lg:text-right">
              <span className="ob-mono text-xs font-medium px-2.5 py-1 rounded-[2px] bg-[var(--ob-paper-alt)] border border-[var(--ob-rule)] text-[var(--ob-ink)]">
                Position: Step {STEPS[activeStep - 1]?.num} of 03
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 lg:gap-8 items-start">
            {/* Sticky Left Step Rail (4 cols on desktop, 3-up tab strip on <lg) */}
            <aside
              aria-label="Assessment steps"
              className="lg:col-span-4 lg:sticky lg:top-6 ob-sheet overflow-hidden"
            >
              <div className="hidden lg:flex items-center justify-between px-4 py-2.5 bg-[var(--ob-paper-alt)] ob-rule-bottom">
                <span className="ob-kicker">Step index</span>
                <span className="ob-mono text-xs text-[var(--ob-ink)]">
                  Step {activeStep} of 3
                </span>
              </div>

              <div className="grid grid-cols-3 lg:flex lg:flex-col divide-x lg:divide-x-0 lg:divide-y divide-[var(--ob-rule)]">
                {STEPS.map((step) => {
                  const isActive = activeStep === step.id;
                  return (
                    <button
                      key={step.id}
                      id={`step-${step.id}-trigger`}
                      type="button"
                      aria-current={isActive ? "step" : undefined}
                      aria-expanded={isActive}
                      aria-controls={`step-${step.id}-panel`}
                      onClick={() => selectStep(step.id)}
                      className="ob-step-rail-btn px-3 py-3.5 sm:px-4 sm:py-4 lg:px-5 lg:py-4"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="ob-mono text-xs font-medium text-[var(--ob-secondary)]">
                          Step {step.num}
                        </span>
                        {isActive && (
                          <span className="hidden lg:inline ob-mono text-[11px] px-1.5 py-0.5 rounded-[2px] bg-[var(--ob-accent-soft)] text-[var(--ob-ink)]">
                            Viewing
                          </span>
                        )}
                      </div>
                      <span className="block mt-1 text-xs sm:text-sm lg:text-base font-semibold text-[var(--ob-ink)] leading-snug">
                        {step.label}
                      </span>
                      <span className="hidden sm:block mt-1 text-xs text-[var(--ob-ink-muted)] leading-snug">
                        {step.shortDesc}
                      </span>
                    </button>
                  );
                })}
              </div>
            </aside>

            {/* Right Active Step Sheet (8 cols) */}
            <div className="lg:col-span-8 ob-sheet p-5 sm:p-7 lg:p-8 min-w-0">
              {/* ==================== STEP 1: INSTALL ==================== */}
              <div
                id="step-1-panel"
                hidden={activeStep !== 1}
                className="ob-step-panel space-y-6"
              >
                <div className="space-y-2">
                  <p className="ob-kicker">Step 01 of 03</p>
                  <h3 className="ob-h3">Install the local scanner</h3>
                  <p className="text-sm sm:text-base text-[var(--ob-ink-muted)] leading-relaxed">
                    Download the release package and install it in an isolated folder on your
                    computer.
                  </p>
                </div>

                <StepSummaryBand
                  whatYouDo="Download the wheel file and run three terminal commands."
                  why="The scanner runs locally so your AWS credentials never touch this website."
                  whatYouSee={`aws-clarity ${RELEASE_VERSION} printed in your terminal.`}
                />

                {/* Prerequisites Strip */}
                <p className="text-sm text-[var(--ob-ink-muted)] leading-relaxed py-3 ob-rule-y">
                  <strong className="text-[var(--ob-ink)]">Prerequisites:</strong> Python 3.10+,
                  AWS CLI v2, and an existing authorized AWS profile or{" "}
                  <GlossaryTerm term="SSO">AWS SSO</GlossaryTerm> session.{" "}
                  <span className="ob-mono text-xs text-[var(--ob-ink-subtle)]">
                    Published release: AWS Clarity CLI v{RELEASE_VERSION}.
                  </span>
                </p>

                {/* 1.1 Download */}
                <div className="space-y-3">
                  <p className="text-base font-semibold text-[var(--ob-ink)]">
                    1. Download the v{RELEASE_VERSION} scanner package
                  </p>
                  <p className="text-sm text-[var(--ob-ink-muted)] leading-relaxed">
                    Save <code className="ob-code-inline">{RELEASE_WHEEL_FILE}</code> to your
                    Downloads folder.
                  </p>
                  <div className="flex flex-wrap items-center gap-4 pt-0.5">
                    <a
                      href={RELEASE_WHEEL_DOWNLOAD_URL}
                      rel="noopener noreferrer"
                      className="ob-btn-primary text-sm"
                    >
                      Download AWS Clarity v{RELEASE_VERSION} (.whl)
                    </a>
                    <a
                      href={RELEASE_TAG_URL}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="ob-link-action text-sm"
                    >
                      View release v{RELEASE_VERSION} on GitHub
                    </a>
                  </div>
                </div>

                {/* 1.2 Install in Terminal */}
                <div className="space-y-3">
                  <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                    <p className="text-base font-semibold text-[var(--ob-ink)]">
                      2. Install it in your terminal
                    </p>
                    <div
                      role="group"
                      aria-label="Operating system instructions"
                      className="inline-flex items-center gap-1 self-start sm:self-auto rounded-[4px] border border-[var(--ob-rule-ui)] bg-[var(--ob-paper-alt)] p-0.5 text-xs"
                    >
                      <button
                        id="os-switch-unix"
                        type="button"
                        aria-pressed={selectedOS === "unix"}
                        onClick={() => handleOSChange("unix")}
                        className={`px-2.5 py-1.5 rounded-[3px] font-medium transition-colors cursor-pointer border-0 ${
                          selectedOS === "unix"
                            ? "bg-[var(--ob-secondary)] text-[var(--ob-on-secondary)]"
                            : "bg-transparent text-[var(--ob-ink)] hover:bg-[var(--ob-paper-hover)]"
                        }`}
                      >
                        macOS / Linux
                      </button>
                      <button
                        id="os-switch-windows"
                        type="button"
                        aria-pressed={selectedOS === "windows"}
                        onClick={() => handleOSChange("windows")}
                        className={`px-2.5 py-1.5 rounded-[3px] font-medium transition-colors cursor-pointer border-0 ${
                          selectedOS === "windows"
                            ? "bg-[var(--ob-secondary)] text-[var(--ob-on-secondary)]"
                            : "bg-transparent text-[var(--ob-ink)] hover:bg-[var(--ob-paper-hover)]"
                        }`}
                      >
                        Windows (PowerShell)
                      </button>
                    </div>
                  </div>
                  <p className="text-sm text-[var(--ob-ink-muted)] leading-relaxed">
                    {osDetected
                      ? `Showing commands for ${activeOS.label}.`
                      : `Select your operating system above if needed.`}{" "}
                    This installs AWS Clarity into its own folder using Python&apos;s built-in{" "}
                    <GlossaryTerm term="venv">venv</GlossaryTerm>.
                  </p>
                  <CommandBlock
                    label={activeOS.shellLabel}
                    command={activeOS.installCmd}
                    copyKey={`install-${activeOS.id}`}
                    copiedKey={copiedKey}
                    onCopy={handleCopy}
                    copyAriaLabel={`${activeOS.label} install command`}
                  />
                </div>

                {/* 1.3 Verify Install */}
                <div className="space-y-2.5">
                  <p className="text-base font-semibold text-[var(--ob-ink)]">
                    3. Confirm the scanner is ready
                  </p>
                  <CommandBlock
                    label="Verify installation"
                    command={activeOS.verifyCmd}
                    copyKey={`verify-${activeOS.id}`}
                    copiedKey={copiedKey}
                    onCopy={handleCopy}
                    copyAriaLabel={`${activeOS.label} verification command`}
                  />
                  <p className="text-sm text-[var(--ob-ink-muted)] leading-relaxed">
                    Expected output:{" "}
                    <code className="ob-code-inline">
                      aws-clarity {RELEASE_VERSION} (local-first, read-only, zero telemetry)
                    </code>
                    . If Python or AWS CLI is missing, test with{" "}
                    <code className="ob-code-inline">{activeOS.prereqNote}</code>.
                  </p>
                </div>

                {/* Integrity Verification Disclosure */}
                <div className="ob-rule-y">
                  <InlineDisclosure
                    title="Verify the download's integrity"
                    subtitle="Optional SHA-256 checksum and GitHub SLSA build provenance checks"
                    isOpen={Boolean(openPanels["verify-release"])}
                    onToggle={() => togglePanel("verify-release")}
                  >
                    <p>
                      Before installing, compare your download against the official{" "}
                      <a
                        href={RELEASE_CHECKSUMS_DOWNLOAD_URL}
                        rel="noopener noreferrer"
                        className="ob-link-action"
                      >
                        SHA256SUMS.txt
                      </a>{" "}
                      manifest from{" "}
                      <a
                        href={RELEASE_TAG_URL}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="ob-link-action"
                      >
                        GitHub Release v{RELEASE_VERSION}
                      </a>
                      . Release assets include{" "}
                      <code className="ob-code-inline">{RELEASE_WHEEL_FILE}</code>,{" "}
                      <code className="ob-code-inline">aws_clarity-{RELEASE_VERSION}.tar.gz</code>,{" "}
                      <code className="ob-code-inline">
                        aws-clarity-local-{RELEASE_VERSION}.tar.gz
                      </code>
                      , and <code className="ob-code-inline">SHA256SUMS.txt</code>.
                    </p>
                    <p>
                      A <GlossaryTerm term="SHA-256">SHA-256</GlossaryTerm> checksum verifies
                      download integrity against the release manifest — it is{" "}
                      <strong className="text-[var(--ob-ink)]">not</strong> a cryptographic{" "}
                      digital signature.
                    </p>
                    <div className="space-y-3 pt-1">
                      {VERIFY_CHECKSUM_COMMANDS.filter((item) => item.group === selectedOS).map(
                        (item) => (
                          <div key={item.id} className="space-y-1">
                            <CommandBlock
                              label={item.os}
                              command={item.cmd}
                              copyKey={item.id}
                              copiedKey={copiedKey}
                              onCopy={handleCopy}
                              copyAriaLabel={`${item.os} checksum command`}
                            />
                            <p className="text-xs text-[var(--ob-ink-subtle)]">{item.note}</p>
                          </div>
                        )
                      )}
                    </div>
                    <div className="space-y-2 pt-2">
                      <p className="text-sm font-semibold text-[var(--ob-ink)]">
                        Optional: verify GitHub SLSA build provenance
                      </p>
                      <p className="text-xs text-[var(--ob-ink-subtle)]">
                        Only if you already use GitHub CLI (<code className="ob-code-inline">gh</code>)
                        — installing <code className="ob-code-inline">gh</code> is not required.
                      </p>
                      <CommandBlock
                        label="SLSA provenance check (optional)"
                        command={provenanceCommand}
                        copyKey="slsa-verify"
                        copiedKey={copiedKey}
                        onCopy={handleCopy}
                        copyAriaLabel="GitHub SLSA provenance verification command"
                      />
                    </div>
                  </InlineDisclosure>
                </div>

                {/* Manual Next Step Row (No Fake Completion) */}
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 pt-1">
                  <p className="text-xs sm:text-sm text-[var(--ob-ink-subtle)]">
                    Installation runs on your computer. This page cannot detect when it completes.
                  </p>
                  <button
                    type="button"
                    onClick={() => selectStep(2, { scroll: true })}
                    className="ob-btn-primary w-full sm:w-auto shrink-0"
                  >
                    Continue to Connect AWS →
                  </button>
                </div>
              </div>

              {/* ==================== STEP 2: CONNECT ==================== */}
              <div
                id="step-2-panel"
                hidden={activeStep !== 2}
                className="ob-step-panel space-y-6"
              >
                <div className="space-y-2">
                  <p className="ob-kicker">Step 02 of 03</p>
                  <h3 className="ob-h3">Connect your AWS login</h3>
                  <p className="text-sm sm:text-base text-[var(--ob-ink-muted)] leading-relaxed">
                    Use an AWS login already configured on your computer. Never paste AWS keys into
                    this website.
                  </p>
                </div>

                <StepSummaryBand
                  whatYouDo="Run aws-clarity doctor with your local AWS login."
                  why="Confirms your identity and read-only permissions before scanning."
                  whatYouSee="A list of verified read-only permissions and your masked account ID."
                />

                {/* Plain-Language Explanation + Visible Read-Only Role Callout */}
                <div className="space-y-3 text-sm sm:text-[15px] text-[var(--ob-ink-muted)] leading-relaxed">
                  <p>
                    The scanner uses your saved <strong className="text-[var(--ob-ink)]">AWS CLI profile</strong>{" "}
                    or <GlossaryTerm term="SSO">AWS SSO</GlossaryTerm> session. Use a commercial AWS
                    account (<code className="ob-code-inline">arn:aws:...</code>) you own or have
                    explicit permission to assess — never create permanent AWS access keys for AWS
                    Clarity.
                  </p>
                  <div className="p-3.5 rounded-[4px] bg-[var(--ob-paper-alt)] border-l-[3px] border-[var(--ob-secondary)] text-sm text-[var(--ob-ink)]">
                    <strong className="font-semibold">
                      Recommended: use a dedicated read-only role first
                    </strong>{" "}
                    when assessing shared or production accounts. A{" "}
                    <GlossaryTerm term="read-only role">read-only role</GlossaryTerm> limits the
                    session to inspection only (creating a new role is optional if your existing{" "}
                    <GlossaryTerm term="IAM">IAM</GlossaryTerm> identity already has read-only
                    access).
                  </div>
                </div>

                {/* Compact 9 Default Service Groups Summary */}
                <div className="space-y-3 py-4 ob-rule-y">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <p className="text-sm font-semibold text-[var(--ob-ink)]">
                      What AWS Clarity checks
                    </p>
                    <span className="ob-mono text-xs text-[var(--ob-ink-subtle)]">
                      {DEFAULT_SERVICES.length} AWS service groups ·{" "}
                      {DEFAULT_ZERO_COST_IAM_ACTIONS.length} default read-only actions
                    </span>
                  </div>
                  <p className="text-sm text-[var(--ob-ink-muted)] leading-relaxed">
                    Checks nine supported AWS service groups using{" "}
                    {DEFAULT_ZERO_COST_IAM_ACTIONS.length} read-only AWS permissions. It inspects
                    configuration metadata only, not your application data.
                  </p>
                  <ul
                    aria-label="Default supported AWS service groups"
                    className="flex flex-wrap gap-1.5 pt-0.5"
                  >
                    {DEFAULT_SERVICE_GROUPS.map((svc) => (
                      <li key={svc.name} className="ob-service-chip">
                        {svc.name}
                      </li>
                    ))}
                  </ul>
                  <p className="text-xs text-[var(--ob-ink-subtle)]">
                    S3 is optional and disabled by default (S3 object contents are never read). Zero
                    write, delete, stop, or modify actions are requested.
                  </p>
                </div>

                {/* Doctor Command */}
                <div className="space-y-3">
                  <p className="text-base font-semibold text-[var(--ob-ink)]">
                    Check your AWS connection and permissions
                  </p>
                  <p className="text-sm text-[var(--ob-ink-muted)] leading-relaxed">
                    Run <code className="ob-code-inline">doctor</code> before scanning. It tests
                    read-only access and does not change any AWS resources.
                  </p>
                  <CommandBlock
                    label={`Pre-scan check (${activeOS.label})`}
                    command={doctorCommand}
                    copyKey="doctor-cmd"
                    copiedKey={copiedKey}
                    onCopy={handleCopy}
                    copyAriaLabel="Doctor permission check command"
                  />
                  <p className="text-sm text-[var(--ob-ink-muted)] leading-relaxed">
                    Using a named profile? Append{" "}
                    <code className="ob-code-inline">--profile your-profile</code> (and sign in
                    first with{" "}
                    <code className="ob-code-inline">aws sso login --profile your-profile</code> if
                    using AWS SSO). If <code className="ob-code-inline">doctor</code> reports
                    missing permissions, ask your AWS administrator to grant the read-only actions
                    before scanning.
                  </p>
                </div>

                {/* Two Compact Expandable Disclosures */}
                <div className="ob-rule-y">
                  <InlineDisclosure
                    title="See exact resources and permissions"
                    subtitle="Resource types for all 9 default services, 29 IAM actions, S3 exclusion, and policy JSON"
                    isOpen={Boolean(openPanels["iam-details"])}
                    onToggle={() => togglePanel("iam-details")}
                  >
                    <ul className="grid grid-cols-1 sm:grid-cols-2 gap-x-5 gap-y-2 pb-3 ob-rule-bottom text-sm">
                      {DEFAULT_SERVICE_GROUPS.map((svc) => (
                        <li key={svc.name} className="leading-snug">
                          <strong className="ob-mono text-xs font-medium text-[var(--ob-secondary)]">
                            {svc.name}:
                          </strong>{" "}
                          <span className="text-[var(--ob-ink-muted)]">{svc.summary}.</span>
                        </li>
                      ))}
                    </ul>
                    <p>
                      The default assessment requests{" "}
                      <strong className="text-[var(--ob-ink)]">
                        {DEFAULT_ZERO_COST_IAM_ACTIONS.length} read-only IAM actions
                      </strong>{" "}
                      across {DEFAULT_SERVICES.length} default service groups (plus{" "}
                      <code className="ob-code-inline">sts:GetCallerIdentity</code> and{" "}
                      <code className="ob-code-inline">ec2:DescribeRegions</code>). It requests
                      zero write, delete, stop, or modify actions.{" "}
                      <strong className="text-[var(--ob-ink)]">S3</strong> is the optional tenth
                      supported service — disabled by default (
                      <code className="ob-code-inline">SKIPPED_OPTIONAL</code>) because AWS bills
                      S3 LIST/GET metadata requests outside the 12-month Free Tier (
                      {OPTIONAL_S3_IAM_ACTIONS.length} optional metadata actions;{" "}
                      {DEFAULT_ZERO_COST_IAM_ACTIONS.length + OPTIONAL_S3_IAM_ACTIONS.length} total
                      when explicitly enabled). S3 object contents (
                      <code className="ob-code-inline">s3:ListBucket</code>,{" "}
                      <code className="ob-code-inline">s3:GetObject</code>) are never requested.
                    </p>
                    <p>
                      <strong className="text-[var(--ob-ink)]">Operational boundaries:</strong>{" "}
                      Read-only access does not mean zero operational risk. Real AWS API calls can
                      encounter throttling or service limits, coverage depends on granted
                      permissions, supported services, and selected regions, and AWS Clarity does
                      not guarantee detection of every security issue. Root credentials are refused
                      by default, a <code className="ob-code-inline">ReadOnly</code> role name does
                      not prove your identity&apos;s complete effective IAM permissions, and{" "}
                      <strong className="text-[var(--ob-ink)]">
                        Commercial AWS partition only
                      </strong>{" "}
                      (<code className="ob-code-inline">arn:aws:...</code>) is supported.
                    </p>
                    <p>
                      <strong className="text-[var(--ob-ink)]">Collected vs. never collected:</strong>{" "}
                      Retains allowlisted configuration metadata, sanitized resource{" "}
                      <code className="ob-code-inline">Name</code> tags for display, and masked IAM
                      Access Key IDs (solely for key-age checks). Never collects S3 objects,
                      RDS/DynamoDB rows, Lambda source code or environment variable values,
                      non-<code className="ob-code-inline">Name</code> tags, CloudWatch log events,
                      AWS secret access keys, session tokens, or IAM passwords.
                    </p>
                    <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          aria-pressed={policyVariant === "default"}
                          onClick={() => setPolicyVariant("default")}
                          className={`text-xs px-3 py-1.5 rounded-[4px] border cursor-pointer font-medium ${
                            policyVariant === "default"
                              ? "bg-[var(--ob-secondary)] border-[var(--ob-secondary)] text-[var(--ob-on-secondary)]"
                              : "bg-[var(--ob-paper-raised)] border-[var(--ob-rule-ui)] text-[var(--ob-ink)] hover:bg-[var(--ob-paper-alt)]"
                          }`}
                        >
                          {DEFAULT_ZERO_COST_IAM_ACTIONS.length} Actions (Default)
                        </button>
                        <button
                          type="button"
                          aria-pressed={policyVariant === "with-s3"}
                          onClick={() => setPolicyVariant("with-s3")}
                          className={`text-xs px-3 py-1.5 rounded-[4px] border cursor-pointer font-medium ${
                            policyVariant === "with-s3"
                              ? "bg-[var(--ob-secondary)] border-[var(--ob-secondary)] text-[var(--ob-on-secondary)]"
                              : "bg-[var(--ob-paper-raised)] border-[var(--ob-rule-ui)] text-[var(--ob-ink)] hover:bg-[var(--ob-paper-alt)]"
                          }`}
                        >
                          {DEFAULT_ZERO_COST_IAM_ACTIONS.length + OPTIONAL_S3_IAM_ACTIONS.length}{" "}
                          Actions (With S3)
                        </button>
                      </div>
                      <div className="flex flex-wrap items-center gap-3">
                        <button
                          type="button"
                          aria-expanded={showPolicyJson}
                          onClick={() => setShowPolicyJson((prev) => !prev)}
                          className="ob-link-action text-xs"
                        >
                          {showPolicyJson ? "Hide JSON" : "View JSON"}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleCopy("policy", activePolicyJson, "IAM policy JSON")}
                          className="text-xs font-medium px-3 py-1.5 rounded-[4px] border border-[var(--ob-rule-ui)] bg-[var(--ob-paper-raised)] text-[var(--ob-ink)] hover:bg-[var(--ob-paper-alt)] cursor-pointer"
                        >
                          {copiedKey === "policy" ? "Copied" : "Copy Policy"}
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            downloadLocalFile(
                              activePolicyFilename,
                              `${activePolicyJson}\n`,
                              "application/json;charset=utf-8;"
                            )
                          }
                          className="text-xs font-semibold px-3 py-1.5 rounded-[4px] bg-[var(--ob-secondary)] text-[var(--ob-on-secondary)] border border-[var(--ob-secondary)] hover:bg-[var(--ob-secondary-hover)] cursor-pointer"
                        >
                          Download JSON
                        </button>
                      </div>
                    </div>
                    {showPolicyJson && (
                      <div className="ob-receipt">
                        <div className="ob-receipt-header">
                          <span className="ob-receipt-label">{activePolicyFilename}</span>
                        </div>
                        <pre tabIndex={0} className="ob-receipt-pre max-h-56 text-xs">
                          {activePolicyJson}
                        </pre>
                      </div>
                    )}
                    <p className="text-xs text-[var(--ob-ink-subtle)]">
                      Action-by-action breakdown:{" "}
                      <a
                        href="https://github.com/DavidDanso/aws-clarity/blob/main/docs/IAM_PERMISSIONS.md"
                        target="_blank"
                        rel="noopener noreferrer"
                        className="ob-link-action"
                      >
                        docs/IAM_PERMISSIONS.md
                      </a>
                    </p>
                  </InlineDisclosure>

                  <InlineDisclosure
                    title="Need to configure read-only AWS access?"
                    subtitle="Optional CloudFormation role template, ExternalId guidance, and MFA profiles"
                    isOpen={Boolean(openPanels["role-setup"])}
                    onToggle={() => togglePanel("role-setup")}
                  >
                    <p>
                      <strong className="text-[var(--ob-ink)]">
                        Recommended: use a dedicated read-only role first
                      </strong>{" "}
                      when assessing shared or production accounts. An authorized AWS administrator
                      must review and approve any IAM change — AWS Clarity never deploys IAM roles
                      or modifies your AWS account automatically.
                    </p>
                    <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-sm">
                      <a
                        href="https://github.com/DavidDanso/aws-clarity/blob/main/infra/aws-clarity-readonly-role.yaml"
                        target="_blank"
                        rel="noopener noreferrer"
                        className="ob-link-action"
                      >
                        CloudFormation role template (YAML)
                      </a>
                      <a
                        href="https://github.com/DavidDanso/aws-clarity/blob/main/docs/IAM_PERMISSIONS.md"
                        target="_blank"
                        rel="noopener noreferrer"
                        className="ob-link-action"
                      >
                        IAM permissions reference
                      </a>
                      <button
                        type="button"
                        onClick={() =>
                          downloadLocalFile(
                            "aws-clarity-readonly-policy-default.json",
                            `${IAM_POLICY_DEFAULT_JSON}\n`,
                            "application/json;charset=utf-8;"
                          )
                        }
                        className="ob-link-action"
                      >
                        Download default policy JSON
                      </button>
                    </div>
                    <ol className="list-decimal pl-5 space-y-2 text-[var(--ob-ink-muted)] pt-1">
                      <li>
                        <strong className="text-[var(--ob-ink)]">
                          Guided CloudFormation setup:
                        </strong>{" "}
                        In your target commercial AWS account, open{" "}
                        <strong className="text-[var(--ob-ink)]">
                          CloudFormation → Create stack
                        </strong>
                        , choose{" "}
                        <strong className="text-[var(--ob-ink)]">Upload a template file</strong>,
                        and upload{" "}
                        <code className="ob-code-inline">aws-clarity-readonly-role.yaml</code> (keep{" "}
                        <code className="ob-code-inline">IncludeS3Checks=false</code> by default).
                      </li>
                      <li>
                        <strong className="text-[var(--ob-ink)]">
                          Set <code className="ob-code-inline">TrustedPrincipalArn</code>:
                        </strong>{" "}
                        Use an exact IAM user or IAM role ARN. For AWS SSO / assumed-role sessions,
                        do not paste the STS{" "}
                        <code className="ob-code-inline">assumed-role</code> ARN from{" "}
                        <code className="ob-code-inline">aws sts get-caller-identity</code> — copy
                        the underlying IAM Role ARN from{" "}
                        <strong className="text-[var(--ob-ink)]">IAM → Roles</strong> (or{" "}
                        <code className="ob-code-inline">aws iam list-roles</code>). Avoid
                        account-root (<code className="ob-code-inline">:root</code>) ARNs: an
                        account-root ARN delegates trust to the entire AWS account (not only the
                        root user).
                      </li>
                      <li>
                        <strong className="text-[var(--ob-ink)]">
                          Copy <code className="ob-code-inline">ReadOnlyRoleArn</code>:
                        </strong>{" "}
                        From the stack Outputs tab, pass it locally via{" "}
                        <code className="ob-code-inline">--role-arn &lt;ReadOnlyRoleArn&gt;</code>.
                      </li>
                    </ol>
                    <p className="text-xs text-[var(--ob-ink-muted)] leading-relaxed pt-1">
                      <strong className="text-[var(--ob-ink)]">ExternalId &amp; MFA:</strong>{" "}
                      <code className="ob-code-inline">sts:ExternalId</code> is an optional
                      confused-deputy control (not a password or secret) — pass{" "}
                      <code className="ob-code-inline">--external-id</code> only when required by
                      your role&apos;s trust policy. If your role requires MFA, configure a
                      shared-config profile in <code className="ob-code-inline">~/.aws/config</code>{" "}
                      with <code className="ob-code-inline">source_profile</code>,{" "}
                      <code className="ob-code-inline">role_arn</code>,{" "}
                      <code className="ob-code-inline">mfa_serial</code>,{" "}
                      <code className="ob-code-inline">duration_seconds</code>, and optional{" "}
                      <code className="ob-code-inline">
                        external_id = your-customer-specific-external-id
                      </code>
                      , then run with <code className="ob-code-inline">--profile</code> (without{" "}
                      <code className="ob-code-inline">--role-arn</code>); AWS SDK handles the MFA
                      prompt with masked input.
                    </p>
                  </InlineDisclosure>
                </div>

                {/* Step 2 Navigation */}
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 pt-1">
                  <button
                    type="button"
                    onClick={() => selectStep(1)}
                    className="ob-link-action text-sm self-start sm:self-auto"
                  >
                    ← Back to Install
                  </button>
                  <button
                    type="button"
                    onClick={() => selectStep(3, { scroll: true })}
                    className="ob-btn-primary w-full sm:w-auto shrink-0"
                  >
                    Continue to Run &amp; Review →
                  </button>
                </div>
              </div>

              {/* ==================== STEP 3: SCAN & REVIEW ==================== */}
              <div
                id="step-3-panel"
                hidden={activeStep !== 3}
                className="ob-step-panel space-y-6"
              >
                <div className="space-y-2">
                  <p className="ob-kicker">Step 03 of 03</p>
                  <h3 className="ob-h3">Scan and review your report</h3>
                  <p className="text-sm sm:text-base text-[var(--ob-ink-muted)] leading-relaxed">
                    Run one scan command on your computer, then open the saved JSON file here in
                    your browser.
                  </p>
                </div>

                <StepSummaryBand
                  whatYouDo="Run the scan command, approve the CLI summary, and drop the JSON file below."
                  why="Generates a local report; AWS Clarity's website and project servers never receive it."
                  whatYouSee="aws-clarity-report.json on disk, then your dashboard in this tab."
                />

                {/* 3.1 Scan Command */}
                <div className="space-y-3">
                  <p className="text-base font-semibold text-[var(--ob-ink)]">
                    1. Run the local read-only scan
                  </p>
                  <p className="text-sm text-[var(--ob-ink-muted)] leading-relaxed">
                    By default, the scanner checks all enabled commercial AWS regions across the{" "}
                    {DEFAULT_SERVICES.length} default service groups (S3 stays off). Before
                    collecting anything, the CLI displays a{" "}
                    <strong className="text-[var(--ob-ink)]">pre-scan confirmation</strong> showing
                    your account, identity, target regions, services, what is collected, and any AWS
                    fee details so you can type <code className="ob-code-inline">y</code> to
                    proceed or <code className="ob-code-inline">n</code> to cancel.
                  </p>

                  <div className="ob-receipt">
                    <div className="ob-receipt-header">
                      <span className="ob-receipt-label">Scan command ({activeOS.label})</span>
                      <CopyButton
                        isCopied={copiedKey === "scan-cmd"}
                        onClick={() => handleCopy("scan-cmd", scanCommand, "Scan command")}
                        label="Scan command"
                      />
                    </div>
                    <pre tabIndex={0} className="ob-receipt-pre">
                      <span>{activeOS.cliPrefix} scan</span>
                      {includeS3 && (
                        <span className="mx-1 px-1.5 py-0.5 rounded-[2px] bg-[var(--ob-accent)] text-[var(--ob-ink)] font-semibold">
                          --include-s3-checks
                        </span>
                      )}
                      <span> --output aws-clarity-report.json</span>
                    </pre>
                  </div>

                  <p className="text-sm text-[var(--ob-ink-muted)] leading-relaxed">
                    This creates <code className="ob-code-inline">aws-clarity-report.json</code> on
                    your computer. It is never uploaded to any server.
                  </p>

                  {/* Optional S3 & Region Options Disclosure */}
                  <div className="ob-rule-y">
                    <InlineDisclosure
                      title="Optional S3 checks & region options"
                      subtitle="S3 is off by default (optional checks can incur S3 request charges); you do not need it for your first assessment"
                      isOpen={Boolean(openPanels["s3-optional"])}
                      onToggle={() => togglePanel("s3-optional")}
                    >
                      <p>
                        S3 bucket metadata checks are{" "}
                        <strong className="text-[var(--ob-ink)]">optional and off by default</strong>{" "}
                        (marked <code className="ob-code-inline">SKIPPED_OPTIONAL</code>, never
                        Healthy). Enabling them adds {OPTIONAL_S3_IAM_ACTIONS.length} metadata
                        actions (never <code className="ob-code-inline">s3:ListBucket</code> or{" "}
                        <code className="ob-code-inline">s3:GetObject</code>) and may incur small
                        AWS S3 LIST ($0.005/1,000) and GET ($0.0004/1,000) charges outside your
                        12-month S3 Free Tier. The CLI always prompts for explicit confirmation
                        first (or pass{" "}
                        <code className="ob-code-inline">--confirm-s3-request-costs</code> in
                        scripts).
                      </p>
                      <label className="inline-flex items-start gap-2.5 pt-1 cursor-pointer text-[var(--ob-ink)] select-none">
                        <input
                          id="include-s3-checkbox"
                          type="checkbox"
                          checked={includeS3}
                          onChange={(e) => setIncludeS3(e.target.checked)}
                          className="mt-1 h-4 w-4 accent-[var(--ob-secondary)] cursor-pointer shrink-0"
                        />
                        <span>
                          Include <code className="ob-code-inline">--include-s3-checks</code> in the
                          scan command above
                        </span>
                      </label>
                      <p className="text-xs text-[var(--ob-ink-subtle)] pt-1">
                        Large account or want a quick test? Scope specific regions with{" "}
                        <code className="ob-code-inline">--regions us-east-1,eu-west-1</code> (the
                        default scan checks all enabled regions within a region-scaled 90–180 second budget depending on region count). Append{" "}
                        <code className="ob-code-inline">--profile your-profile</code> if using a
                        named profile.
                      </p>
                    </InlineDisclosure>
                  </div>
                </div>

                {/* 3.2 Local Report Dropzone */}
                <div className="space-y-3">
                  <p className="text-base font-semibold text-[var(--ob-ink)]">
                    2. Open your report in the dashboard
                  </p>
                  <div
                    ref={importDropzoneRef}
                    id="import-report"
                    data-dragging={isDragging ? "true" : "false"}
                    onDragOver={(e) => {
                      e.preventDefault();
                      setIsDragging(true);
                    }}
                    onDragLeave={() => setIsDragging(false)}
                    onDrop={handleDrop}
                    className="ob-dropzone p-6 sm:p-8 text-center"
                  >
                    <div className="space-y-4 max-w-md mx-auto">
                      <div className="space-y-1.5">
                        <p className="ob-display text-lg sm:text-xl font-semibold text-[var(--ob-ink)]">
                          {isParsingFile
                            ? "Validating report locally..."
                            : "Drop aws-clarity-report.json here"}
                        </p>
                        <p className="text-sm text-[var(--ob-ink-muted)] leading-relaxed">
                          After this page loads, report import works completely offline. You can
                          turn off your Wi-Fi before dropping your report file. It works the same.
                        </p>
                      </div>

                      <button
                        ref={chooseFileBtnRef}
                        id="choose-report-btn"
                        type="button"
                        disabled={isParsingFile}
                        onClick={() => fileInputRef.current?.click()}
                        className="ob-btn-primary"
                      >
                        {isParsingFile ? "Reading File..." : "Choose Local Report File"}
                      </button>

                      <p className="ob-mono text-xs text-[var(--ob-ink-subtle)]">
                        Accepts .json · Max 25 MB · Browser memory only · Rejects AWS credential
                        files
                      </p>
                    </div>

                    {importError && (
                      <div
                        role="alert"
                        className="mt-5 flex items-start gap-2.5 rounded-[4px] border px-4 py-3 text-sm text-left break-words leading-relaxed"
                        style={{
                          backgroundColor: "var(--ob-sev-critical-bg)",
                          borderColor: "var(--ob-sev-critical-rule)",
                          color: "var(--ob-sev-critical-ink)",
                        }}
                      >
                        <svg
                          aria-hidden="true"
                          width="16"
                          height="16"
                          viewBox="0 0 24 24"
                          fill="none"
                          stroke="currentColor"
                          strokeWidth="2.2"
                          className="mt-0.5 shrink-0"
                        >
                          <circle cx="12" cy="12" r="10" />
                          <line x1="12" y1="8" x2="12" y2="12" />
                          <line x1="12" y1="16" x2="12.01" y2="16" />
                        </svg>
                        <span className="min-w-0 font-medium">{importError}</span>
                      </div>
                    )}
                  </div>
                </div>

                {/* 3.3 What opens & beta feedback link */}
                <div className="space-y-3 pt-1">
                  <p className="text-sm font-semibold text-[var(--ob-ink)]">
                    What opens in your browser
                  </p>
                  <ul className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-3 text-sm text-[var(--ob-ink-muted)] leading-relaxed">
                    <li>
                      <strong className="text-[var(--ob-ink)] block">
                        Resources and findings
                      </strong>
                      Inspected resources, severity levels, and supporting configuration evidence.
                    </li>
                    <li>
                      <strong className="text-[var(--ob-ink)] block">
                        Coverage and incomplete checks
                      </strong>
                      Completed, failed, and skipped checks. Score is withheld when mandatory
                      coverage is incomplete.
                    </li>
                    <li>
                      <strong className="text-[var(--ob-ink)] block">
                        Manual fixes and verification
                      </strong>
                      Step-by-step instructions to review and apply yourself. AWS Clarity never
                      alters AWS resources.
                    </li>
                    <li>
                      <strong className="text-[var(--ob-ink)] block">Honest scope limits</strong>
                      Evaluates supported configurations and available evidence — not an exhaustive
                      audit or certification.
                    </li>
                  </ul>
                  <p className="text-xs sm:text-sm text-[var(--ob-ink-subtle)] pt-1">
                    Hit friction or have feedback? Share sanitized notes via the{" "}
                    <a
                      href="https://github.com/DavidDanso/aws-clarity/blob/main/docs/BETA_FEEDBACK.md"
                      target="_blank"
                      rel="noopener noreferrer"
                      className="ob-link-action"
                    >
                      Beta Feedback Guide
                    </a>{" "}
                    or{" "}
                    <a
                      href="https://github.com/DavidDanso/aws-clarity/issues/new?template=bug_report.md"
                      target="_blank"
                      rel="noopener noreferrer"
                      className="ob-link-action"
                    >
                      report a bug on GitHub
                    </a>{" "}
                    (never share credentials or raw scan reports).
                  </p>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 pt-4 ob-rule-top">
                  <button
                    type="button"
                    onClick={() => selectStep(2)}
                    className="ob-link-action text-sm"
                  >
                    ← Back to Connect
                  </button>
                  <p className="text-xs sm:text-sm text-[var(--ob-ink-subtle)]">
                    Closing or refreshing this tab clears the active report from browser memory.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* E. Trust Block: What It Reads / Never Touches / Where Your Report Goes */}
        <section
          ref={securityRef}
          id="security-control"
          aria-labelledby="security-heading"
          className="py-8 sm:py-11 ob-rule-top space-y-6"
        >
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-end">
            <div className="lg:col-span-7 space-y-1.5">
              <p className="ob-kicker">Trust &amp; verification</p>
              <h2 id="security-heading" className="ob-h2">
                Your AWS access stays under your control
              </h2>
              <p className="text-sm sm:text-base text-[var(--ob-ink-muted)] max-w-[58ch] leading-relaxed">
                Every permission, rule, and security boundary is open source and inspectable before
                you run a command.
              </p>
            </div>
            <div className="lg:col-span-5 flex flex-wrap lg:justify-end items-center gap-x-5 gap-y-2 text-sm">
              <a
                href="https://github.com/DavidDanso/aws-clarity/blob/main/docs/IAM_PERMISSIONS.md"
                target="_blank"
                rel="noopener noreferrer"
                className="ob-link-action"
              >
                IAM permissions
              </a>
              <a
                href="https://github.com/DavidDanso/aws-clarity"
                target="_blank"
                rel="noopener noreferrer"
                className="ob-link-action"
              >
                Source code
              </a>
              <a
                href="https://github.com/DavidDanso/aws-clarity/blob/main/docs/AUDIT.md"
                target="_blank"
                rel="noopener noreferrer"
                className="ob-link-action"
              >
                Audit guide
              </a>
              <a
                href="https://github.com/DavidDanso/aws-clarity/blob/main/SECURITY.md"
                target="_blank"
                rel="noopener noreferrer"
                className="ob-link-action"
              >
                Security policy
              </a>
              <button
                type="button"
                onClick={() => setTrustModalOpen(true)}
                className="ob-link-action"
              >
                Trust &amp; Privacy Centre
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6 lg:gap-8">
            {TRUST_COLUMNS.map((col) => (
              <div key={col.title} className="pt-4 ob-rule-top space-y-2">
                <p className="ob-mono text-xs text-[var(--ob-ink-subtle)]">{col.index}</p>
                <h3 className="ob-display text-lg font-semibold text-[var(--ob-ink)]">
                  {col.title}
                </h3>
                <p className="text-sm sm:text-[15px] text-[var(--ob-ink-muted)] leading-relaxed">
                  {col.body}
                </p>
              </div>
            ))}
          </div>

          <p className="text-xs text-[var(--ob-ink-subtle)] leading-relaxed max-w-[74ch]">
            Static hosting note: while your AWS assessment report is never uploaded to any server,
            the static host serving this website (CloudFront) still receives standard web request
            metadata such as IP address, User-Agent, and page URL when loading the page itself.
          </p>
        </section>

        {/* F. Scope Block: Services, Resource Types, Rules & Honest "Not Assessed" List */}
        <section
          ref={scopeRef}
          id="assessment-scope"
          aria-labelledby="coverage-heading"
          className="py-8 sm:py-11 ob-rule-top space-y-6"
        >
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-end">
            <div className="lg:col-span-8 space-y-1.5">
              <p className="ob-kicker">Assessment scope</p>
              <h2 id="coverage-heading" className="ob-h2">
                What AWS Clarity assesses — and what it skips
              </h2>
              <p className="text-sm sm:text-base text-[var(--ob-ink-muted)] max-w-[60ch] leading-relaxed">
                Defined scope across {SUPPORTED_SERVICES.length} AWS services,{" "}
                {TOTAL_RESOURCE_TYPES} resource types, and {TOTAL_RULES_COUNT} deterministic rules.
                Anything outside this list is not assessed.
              </p>
            </div>
            <div className="lg:col-span-4 flex flex-wrap lg:justify-end items-center gap-5 text-sm">
              <a
                href="https://github.com/DavidDanso/aws-clarity/blob/main/docs/SUPPORTED_SERVICES_AND_RULES.md"
                target="_blank"
                rel="noopener noreferrer"
                className="ob-link-action"
              >
                Full services &amp; rules reference
              </a>
            </div>
          </div>

          {/* Numeric Scope Ledger */}
          <dl className="grid grid-cols-2 sm:grid-cols-4 gap-4 py-4 ob-rule-y">
            <div>
              <dt className="ob-mono text-xs text-[var(--ob-ink-subtle)]">Supported services</dt>
              <dd className="ob-display text-2xl font-semibold text-[var(--ob-ink)] mt-0.5">
                {SUPPORTED_SERVICES.length}{" "}
                <span className="ob-mono text-xs font-normal text-[var(--ob-ink-subtle)]">
                  ({DEFAULT_SERVICES.length} default + S3)
                </span>
              </dd>
            </div>
            <div>
              <dt className="ob-mono text-xs text-[var(--ob-ink-subtle)]">Resource types</dt>
              <dd className="ob-display text-2xl font-semibold text-[var(--ob-ink)] mt-0.5">
                {TOTAL_RESOURCE_TYPES}
              </dd>
            </div>
            <div>
              <dt className="ob-mono text-xs text-[var(--ob-ink-subtle)]">Deterministic rules</dt>
              <dd className="ob-display text-2xl font-semibold text-[var(--ob-ink)] mt-0.5">
                {TOTAL_RULES_COUNT}
              </dd>
            </div>
            <div>
              <dt className="ob-mono text-xs text-[var(--ob-ink-subtle)]">Default API actions</dt>
              <dd className="ob-display text-2xl font-semibold text-[var(--ob-ink)] mt-0.5">
                {DEFAULT_ZERO_COST_IAM_ACTIONS.length}{" "}
                <span className="ob-mono text-xs font-normal text-[var(--ob-ink-subtle)]">
                  (S3 off)
                </span>
              </dd>
            </div>
          </dl>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8">
            {/* Covered */}
            <div className="lg:col-span-7 space-y-5">
              <div className="space-y-1.5">
                <h3 className="text-base font-semibold text-[var(--ob-secondary)]">
                  Default assessment ({DEFAULT_SERVICES.length} services ·{" "}
                  {DEFAULT_ZERO_COST_IAM_ACTIONS.length} default read-only APIs)
                </h3>
                <p className="text-sm sm:text-[15px] text-[var(--ob-ink-muted)] leading-relaxed">
                  {DEFAULT_SERVICES.join(", ")}. Covers common exposure, encryption, logging, IAM
                  hygiene, and unused-resource checks using read-only control-plane APIs not
                  expected to add request charges for typical accounts (actual cost depends on
                  account usage, AWS pricing, and free allowances; see{" "}
                  <code className="ob-code-inline">docs/COST_TRANSPARENCY.md</code>).
                </p>
              </div>
              <div className="space-y-1.5">
                <h3 className="text-base font-semibold text-[var(--ob-ink)]">
                  Optional S3 assessment (+{OPTIONAL_S3_IAM_ACTIONS.length} metadata APIs, opt-in)
                </h3>
                <p className="text-sm sm:text-[15px] text-[var(--ob-ink-muted)] leading-relaxed">
                  Skipped by default (<code className="ob-code-inline">SKIPPED_OPTIONAL</code>).
                  Checks public bucket policies, ACLs, Block Public Access, and encryption without
                  listing or reading S3 objects.
                </p>
              </div>
            </div>

            {/* Not assessed */}
            <div className="lg:col-span-5 p-4 rounded-[4px] bg-[var(--ob-paper-alt)] border border-[var(--ob-rule)] space-y-2.5">
              <h3 className="ob-mono text-xs font-medium uppercase tracking-wider text-[var(--ob-ink)]">
                Not assessed in v1
              </h3>
              <ul className="space-y-2 text-sm text-[var(--ob-ink-muted)] leading-snug list-disc pl-4">
                {NOT_ASSESSED_ITEMS.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>
          </div>

          <details className="clarity-disclosure ob-rule-top pt-4">
            <summary className="text-sm sm:text-base font-semibold text-[var(--ob-ink)] hover:text-[var(--ob-secondary)] transition-colors">
              <span>Inspect detailed service matrix &amp; IAM permission groups</span>
            </summary>

            <div className="pt-5 space-y-6 text-sm">
              <div className="divide-y divide-[var(--ob-rule)] ob-rule-y">
                {SERVICE_COVERAGE_MATRIX.map((row) => (
                  <div
                    key={row.service}
                    className="py-3 grid grid-cols-1 md:grid-cols-12 gap-1.5 md:gap-4"
                  >
                    <div className="md:col-span-3">
                      <span className="ob-mono text-xs font-medium text-[var(--ob-secondary)]">
                        {row.service}
                      </span>
                      <span className="block text-xs text-[var(--ob-ink-subtle)]">{row.scope}</span>
                    </div>
                    <div className="md:col-span-4 font-medium text-[var(--ob-ink)]">
                      {row.resources.join(", ")}
                    </div>
                    <div className="md:col-span-5 text-[var(--ob-ink-muted)] leading-relaxed">
                      {row.checks}
                    </div>
                  </div>
                ))}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-8 gap-y-4">
                {PERMISSION_PREVIEW_GROUPS.map((grp) => (
                  <div key={grp.service} className="space-y-1">
                    <p className="font-semibold text-[var(--ob-ink)]">
                      {grp.service}{" "}
                      <span className="ob-mono text-xs font-normal text-[var(--ob-ink-subtle)]">
                        ({grp.actions.length} {grp.actions.length === 1 ? "action" : "actions"})
                      </span>
                    </p>
                    <p className="text-xs text-[var(--ob-ink-muted)] leading-relaxed">
                      {grp.summary}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          </details>
        </section>

        {/* G. FAQ */}
        <section
          aria-labelledby="faq-heading"
          className="py-8 sm:py-11 ob-rule-top space-y-5"
        >
          <div className="space-y-1.5">
            <p className="ob-kicker">Questions &amp; answers</p>
            <h2 id="faq-heading" className="ob-h2">
              Frequently asked questions
            </h2>
          </div>

          <div className="divide-y divide-[var(--ob-rule)] ob-rule-y">
            {FAQ_ITEMS.map((item) => (
              <details key={item.question} className="clarity-disclosure py-4">
                <summary className="text-base font-semibold text-[var(--ob-ink)] hover:text-[var(--ob-secondary)] transition-colors">
                  <span>{item.question}</span>
                </summary>
                <p className="text-sm sm:text-[15px] text-[var(--ob-ink-muted)] pt-3 pl-5 leading-relaxed max-w-[68ch]">
                  {item.answer}
                </p>
              </details>
            ))}
          </div>
        </section>

        {/* H. Security Assurance and Limitations */}
        <section
          aria-labelledby="security-assurance-heading"
          className="py-8 sm:py-10"
        >
          <div className="border-l-[3px] border-[var(--ob-ink)] pl-5 space-y-2 max-w-[74ch]">
            <h2
              id="security-assurance-heading"
              className="ob-display text-lg font-semibold text-[var(--ob-ink)]"
            >
              Security Assurance and Limitations
            </h2>
            <p className="text-sm sm:text-[15px] text-[var(--ob-ink-muted)] leading-relaxed">
              AWS Clarity has undergone maintainer-led security hardening, automated testing, and
              release verification, but it has{" "}
              <strong className="text-[var(--ob-ink)]">not</strong> undergone an independent
              third-party penetration test or received a formal security certification. It provides
              visibility into supported AWS configurations and does not guarantee account security,
              replace AWS security services, or substitute for an independent professional security
              assessment.
            </p>
          </div>
        </section>
      </main>

      {/* Architectural Field-Manual Footer */}
      <footer className="ob-rule-top mt-6">
        <div className="clarity-shell py-6 flex flex-col sm:flex-row items-center justify-between gap-4 text-sm text-[var(--ob-ink-muted)]">
          <div className="flex items-center gap-3 flex-wrap justify-center">
            <span>
              Built by{" "}
              <a
                href="https://www.linkedin.com/in/david-danso/"
                target="_blank"
                rel="noopener noreferrer"
                className="text-[var(--ob-ink)] hover:text-[var(--ob-secondary)] underline underline-offset-4 font-medium"
              >
                David Danso
              </a>
            </span>
            <span aria-hidden="true">·</span>
            <a
              href={CANONICAL_WEBSITE_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="text-[var(--ob-ink)] hover:text-[var(--ob-secondary)] underline underline-offset-4 font-medium"
            >
              Production Site (CloudFront)
            </a>
            <span aria-hidden="true">·</span>
            <a
              href="https://github.com/DavidDanso/aws-clarity"
              target="_blank"
              rel="noopener noreferrer"
              className="text-[var(--ob-ink)] hover:text-[var(--ob-secondary)] underline underline-offset-4 font-medium"
            >
              GitHub Source (MIT License)
            </a>
          </div>

          <div className="flex items-center gap-5 flex-wrap justify-center">
            <a
              href="https://github.com/DavidDanso/aws-clarity/blob/main/docs/AUDIT.md"
              target="_blank"
              rel="noopener noreferrer"
              className="hover:text-[var(--ob-ink)] underline underline-offset-4"
            >
              Audit Guide
            </a>
            <a
              href="https://github.com/DavidDanso/aws-clarity/blob/main/SECURITY.md"
              target="_blank"
              rel="noopener noreferrer"
              className="hover:text-[var(--ob-ink)] underline underline-offset-4"
            >
              Security
            </a>
            <button
              type="button"
              onClick={() => setTrustModalOpen(true)}
              className="ob-link-action text-sm"
            >
              Trust &amp; Privacy Centre
            </button>
            <FeedbackMenu variant="setup" />
          </div>
        </div>
      </footer>

      <TrustModal
        isOpen={trustModalOpen}
        onClose={() => setTrustModalOpen(false)}
        dataControls={dataControls}
      />
    </div>
  );
}
