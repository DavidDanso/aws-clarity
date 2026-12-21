import { useEffect, useRef, useState } from "react";

export default function FeedbackMenu({ variant = "dashboard" }) {
  const [open, setOpen] = useState(false);
  const containerRef = useRef(null);
  const buttonRef = useRef(null);
  const isSetup = variant === "setup";

  useEffect(() => {
    if (!open) return;
    const handleClickOutside = (e) => {
      if (containerRef.current && !containerRef.current.contains(e.target)) {
        setOpen(false);
      }
    };
    const handleEscape = (e) => {
      if (e.key === "Escape") {
        setOpen(false);
        buttonRef.current?.focus();
      }
    };
    document.addEventListener("mousedown", handleClickOutside);
    document.addEventListener("keydown", handleEscape);
    return () => {
      document.removeEventListener("mousedown", handleClickOutside);
      document.removeEventListener("keydown", handleEscape);
    };
  }, [open]);

  return (
    <div
      ref={containerRef}
      className={`relative inline-flex flex-col items-end ${isSetup ? "ob-feedback-light" : ""}`}
    >
      {open && (
        <div
          id="feedback-menu"
          role="menu"
          aria-label="Feedback and security links"
          className={
            isSetup
              ? "ob-feedback-menu absolute bottom-full left-1/2 -translate-x-1/2 sm:left-auto sm:translate-x-0 sm:right-0 mb-2 z-40 w-60 max-w-[calc(100vw-2rem)] rounded-[4px] overflow-hidden text-left"
              : "absolute bottom-full left-0 sm:left-auto sm:right-0 mb-2 z-40 w-56 max-w-[calc(100vw-2rem)] bg-slate-900 border border-slate-700 rounded-xl shadow-2xl overflow-hidden text-left"
          }
        >
          <div
            className={
              isSetup
                ? "px-3 py-2 border-b border-[var(--ob-rule)] bg-[var(--ob-paper-alt)]"
                : "px-3 py-2 border-b border-slate-800"
            }
          >
            <p
              className={
                isSetup
                  ? "text-xs font-semibold text-[var(--ob-ink-subtle)] uppercase tracking-wider"
                  : "text-xs font-semibold text-slate-400 uppercase tracking-wider"
              }
            >
              Feedback &amp; Security
            </p>
          </div>
          <div className="p-1">
            <a
              role="menuitem"
              href="https://github.com/DavidDanso/aws-clarity/issues/new?template=bug_report.md&title=[Bug]"
              target="_blank"
              rel="noopener noreferrer"
              onClick={() => setOpen(false)}
              className={
                isSetup
                  ? "ob-feedback-item flex items-center gap-2.5 px-3 py-2.5 rounded-[3px] transition-colors group"
                  : "flex items-center gap-2.5 px-3 py-2.5 rounded-lg hover:bg-slate-800 transition-colors group"
              }
            >
              <svg
                aria-hidden="true"
                xmlns="http://www.w3.org/2000/svg"
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                className={isSetup ? "text-[#991b1b] shrink-0" : "text-red-400 shrink-0"}
              >
                <circle cx="12" cy="12" r="10" />
                <line x1="12" y1="8" x2="12" y2="12" />
                <line x1="12" y1="16" x2="12.01" y2="16" />
              </svg>
              <div>
                <p
                  className={
                    isSetup
                      ? "text-xs font-semibold text-[var(--ob-ink)]"
                      : "text-xs font-medium text-slate-200 group-hover:text-white"
                  }
                >
                  Report a Bug
                </p>
                <p
                  className={
                    isSetup
                      ? "text-xs text-[var(--ob-ink-muted)]"
                      : "text-xs text-slate-400"
                  }
                >
                  Open a GitHub issue
                </p>
              </div>
            </a>
            <a
              role="menuitem"
              href="https://github.com/DavidDanso/aws-clarity/issues/new?template=feature_request.md&title=[Feature]"
              target="_blank"
              rel="noopener noreferrer"
              onClick={() => setOpen(false)}
              className={
                isSetup
                  ? "ob-feedback-item flex items-center gap-2.5 px-3 py-2.5 rounded-[3px] transition-colors group"
                  : "flex items-center gap-2.5 px-3 py-2.5 rounded-lg hover:bg-slate-800 transition-colors group"
              }
            >
              <svg
                aria-hidden="true"
                xmlns="http://www.w3.org/2000/svg"
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                className={isSetup ? "text-[#14532d] shrink-0" : "text-teal-400 shrink-0"}
              >
                <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
              </svg>
              <div>
                <p
                  className={
                    isSetup
                      ? "text-xs font-semibold text-[var(--ob-ink)]"
                      : "text-xs font-medium text-slate-200 group-hover:text-white"
                  }
                >
                  Request a Feature
                </p>
                <p
                  className={
                    isSetup
                      ? "text-xs text-[var(--ob-ink-muted)]"
                      : "text-xs text-slate-400"
                  }
                >
                  Share an idea
                </p>
              </div>
            </a>
            <a
              role="menuitem"
              href="https://github.com/DavidDanso/aws-clarity/security/advisories/new"
              target="_blank"
              rel="noopener noreferrer"
              onClick={() => setOpen(false)}
              className={
                isSetup
                  ? "ob-feedback-item flex items-center gap-2.5 px-3 py-2.5 rounded-[3px] transition-colors group"
                  : "flex items-center gap-2.5 px-3 py-2.5 rounded-lg hover:bg-slate-800 transition-colors group"
              }
            >
              <svg
                aria-hidden="true"
                xmlns="http://www.w3.org/2000/svg"
                width="14"
                height="14"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                className={isSetup ? "text-[#854d0e] shrink-0" : "text-amber-400 shrink-0"}
              >
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              </svg>
              <div>
                <p
                  className={
                    isSetup
                      ? "text-xs font-semibold text-[var(--ob-ink)]"
                      : "text-xs font-medium text-slate-200 group-hover:text-white"
                  }
                >
                  Report Security Issue
                </p>
                <p
                  className={
                    isSetup
                      ? "text-xs text-[var(--ob-ink-muted)]"
                      : "text-xs text-slate-400"
                  }
                >
                  Private GitHub advisory
                </p>
              </div>
            </a>
          </div>
        </div>
      )}

      <button
        ref={buttonRef}
        type="button"
        aria-expanded={open}
        aria-haspopup="menu"
        aria-controls="feedback-menu"
        onClick={() => setOpen((prev) => !prev)}
        className={
          isSetup
            ? "ob-feedback-pill inline-flex items-center gap-2 text-xs font-semibold px-3.5 py-2 min-h-[36px] rounded-[4px] transition-colors duration-150 cursor-pointer"
            : `inline-flex items-center gap-2 text-xs font-medium px-3.5 py-2 min-h-[36px] rounded-full border transition-colors duration-200 cursor-pointer ${
                open
                  ? "bg-slate-800 border-slate-600 text-slate-200"
                  : "bg-slate-900 border-slate-700 text-slate-300 hover:text-white hover:border-slate-600 hover:bg-slate-800"
              }`
        }
      >
        <svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="shrink-0">
          <path d="M21 15a2 2 0 01-2 2H7l-4 4V5a2 2 0 012-2h14a2 2 0 012 2z" />
        </svg>
        Feedback
      </button>
    </div>
  );
}
