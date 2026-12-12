import { useId, useState } from "react";

const GLOSSARY_DEFINITIONS = {
  IAM: "IAM (Identity and Access Management) is the AWS service that controls who can sign in and which AWS actions they are allowed to run.",
  SSO: "AWS SSO (IAM Identity Center) lets you sign in with temporary credentials from your organization instead of permanent access keys.",
  "read-only role":
    "A read-only IAM role grants temporary permission to inspect configuration metadata without allowing any create, change, stop, or delete actions.",
  venv: "A Python venv (virtual environment) is an isolated folder on your computer so installing AWS Clarity does not alter your system Python packages.",
  "SHA-256":
    "A SHA-256 checksum is a 64-character fingerprint used to confirm a downloaded file matches the release manifest without corruption.",
};

export default function GlossaryTerm({ term, children }) {
  const [open, setOpen] = useState(false);
  const noteId = useId();
  const definition = GLOSSARY_DEFINITIONS[term];

  if (!definition) {
    return <span>{children || term}</span>;
  }

  return (
    <span className="inline">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={noteId}
        onClick={() => setOpen((prev) => !prev)}
        onKeyDown={(e) => {
          if (e.key === "Escape" && open) {
            setOpen(false);
          }
        }}
        className="ob-glossary-trigger"
      >
        {children || term}
      </button>
      {open && (
        <span id={noteId} role="note" className="ob-glossary-note">
          <strong className="ob-mono text-xs uppercase tracking-wider text-[var(--ob-secondary)] mr-1.5">
            {term}:
          </strong>
          {definition}
        </span>
      )}
    </span>
  );
}
