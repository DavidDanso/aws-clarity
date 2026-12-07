---
name: Bug report
about: Report a bug, CLI error, dashboard issue, or inaccurate finding (sanitized only — never include credentials or private reports)
title: "[Bug] "
labels: ["bug"]
assignees: ""
---

> **STOP — PRIVACY & SECURITY WARNING (READ BEFORE SUBMITTING)**
>
> **NEVER submit any of the following in a public GitHub issue:**
> - AWS access key IDs (`AKIA...` / `ASIA...`), secret access keys, or session tokens
> - Full 12-digit AWS account IDs (mask them as `********1234` or `123456789012`)
> - Full IAM principal ARNs or resource ARNs when not strictly necessary (mask account IDs and sensitive names)
> - Raw private `aws-clarity-report.json` files
> - Private infrastructure configurations, internal IPs, or customer-identifiable metadata
>
> **Reporting a security or privacy vulnerability?** Do **NOT** open a public issue. Use our private [GitHub Security Advisory form](https://github.com/DavidDanso/aws-clarity/security/advisories/new) instead.

---

## Environment

- **AWS Clarity version (`aws-clarity --version`):** (e.g., `1.1.2`)
- **Operating System & shell:** (e.g., macOS 15 zsh / Ubuntu 24.04 bash / Windows 11 PowerShell)
- **Python version (`python3 --version` or `py --version`):** (e.g., `3.12.x`)
- **Install method:** (e.g., `v1.1.2` wheel in `venv` / `pipx` / source checkout / browser dashboard only)
- **Browser (if dashboard issue):** (e.g., Chrome / Firefox / Safari / Edge)

## Failed Command or Workflow

Which command or dashboard workflow failed? *(Redact any full account IDs, profile names if sensitive, or private resource names.)*

```text
# Example: aws-clarity doctor --profile my-readonly-profile
```

## Sanitized Reproduction Steps

1. ...
2. ...
3. ...

## Expected Behavior

What did you expect AWS Clarity to do?

## Actual Behavior

What happened instead?

## Sanitized Error Output / Redacted Screenshots

Paste only **sanitized** terminal errors or attach **redacted** screenshots (or synthetic Live Demo screenshots). Double-check that no credentials, session tokens, full 12-digit account IDs, or private report contents appear below.

```text
# Paste sanitized error output here
```

## Privacy Confirmation Checklist

- [ ] I have removed all AWS credentials, access keys, secret keys, and session tokens.
- [ ] I have masked any 12-digit AWS account IDs and unnecessary principal/resource ARNs.
- [ ] I have NOT attached a raw private scan report or private infrastructure configuration.
- [ ] This is a general bug (not a security/privacy vulnerability requiring a private Security Advisory).
