#!/usr/bin/env python3
"""AWS Clarity Local CLI — privacy-first, read-only AWS account scanner.

Usage:
  aws-clarity doctor --profile my-profile
  aws-clarity scan --profile my-profile --output aws-clarity-report.json
  aws-clarity scan --profile my-profile --yes --output aws-clarity-report.json
  aws-clarity scan --profile my-profile --include-s3-checks --output aws-clarity-report.json
  aws-clarity policy --zero-cost-only
"""

import argparse
import errno
import json
import os
import secrets
import stat
import sys

from exceptions import InvalidRoleARNError, RootIdentityBlockedError
from local_engine import (
    CLI_VERSION,
    S3_OPTIONAL_COST_NOTICE,
    build_policy_document,
    create_local_session,
    describe_credential_source,
    enforce_identity_guards,
    format_admin_heuristic_warning,
    mask_account_id,
    mask_caller_arn,
    run_doctor,
    run_local_scan,
    verify_identity,
)
from utils import redact_credential_strings, validate_external_id


def _supports_posix_dir_fd() -> bool:
    """Return True on POSIX platforms supporting dir_fd pinning for open/stat/unlink (Linux & macOS)."""
    return (
        os.name == "posix"
        and hasattr(os, "O_DIRECTORY")
        and os.open in os.supports_dir_fd
        and os.stat in os.supports_dir_fd
        and os.stat in os.supports_follow_symlinks
        and os.unlink in os.supports_dir_fd
    )


def _supports_replace_dir_fd() -> bool:
    """Return True when atomic os.replace also supports src_dir_fd/dst_dir_fd (e.g., Linux)."""
    return _supports_posix_dir_fd() and os.replace in os.supports_dir_fd


def _validate_output_path_syntax(path: str) -> tuple[str, str, str]:
    """Validate output path syntax and return `(abs_path, parent_dir, base_name)`."""
    if not isinstance(path, str) or not path.strip():
        raise ValueError("Output file path must be a non-empty regular file path.")
    if "\x00" in path:
        raise ValueError("Output file path contains an invalid NUL byte.")
    if path.endswith(os.sep) or (os.altsep and path.endswith(os.altsep)):
        raise IsADirectoryError(f"Output path '{path}' ends with a directory separator; specify a regular file path.")
    abs_path = os.path.abspath(path)
    parent_dir = os.path.dirname(abs_path)
    base_name = os.path.basename(abs_path)
    if not parent_dir or base_name in ("", ".", ".."):
        raise ValueError(f"Output path '{path}' must reference a regular file name.")
    return abs_path, parent_dir, base_name


_WINDOWS_LINK_REPARSE_TAGS = frozenset({
    getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
    getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003),
})

_DARWIN_OS_ROOT_SYMLINKS = {
    "/tmp": ("private/tmp", "/private/tmp"),
    "/var": ("private/var", "/private/var"),
    "/etc": ("private/etc", "/private/etc"),
}


def _resolve_allowed_darwin_root_symlink(comp: str, st: os.stat_result) -> str | None:
    """Allow only macOS's root-owned immutable OS compatibility symlinks (/tmp, /var, /etc)."""
    if sys.platform != "darwin":
        return None
    expected = _DARWIN_OS_ROOT_SYMLINKS.get(comp)
    if expected is None or getattr(st, "st_uid", None) != 0:
        return None
    expected_link_target, canonical_dir = expected
    try:
        if os.readlink(comp) != expected_link_target:
            return None
        for check_path in ("/private", canonical_dir):
            cst = os.lstat(check_path)
            if stat.S_ISLNK(cst.st_mode) or not stat.S_ISDIR(cst.st_mode):
                return None
    except OSError:
        return None
    return canonical_dir


def _validate_directory_component(comp: str, st: os.stat_result, display_path: str) -> str:
    """Validate an existing ancestor component is a real directory (not a symlink or NTFS junction)."""
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    if stat.S_ISLNK(st.st_mode) or reparse_tag in _WINDOWS_LINK_REPARSE_TAGS:
        canonical = _resolve_allowed_darwin_root_symlink(comp, st)
        if canonical is not None:
            return canonical
        raise PermissionError(
            f"Refusing to write to '{display_path}': parent path component '{comp}' is a symbolic link or junction."
        )
    if not stat.S_ISDIR(st.st_mode):
        raise NotADirectoryError(
            f"Output parent path component '{comp}' for '{display_path}' is not a directory."
        )
    return comp


def _validate_and_prepare_parent_dir(
    parent_dir: str,
    display_path: str,
    *,
    allow_mkdir: bool,
) -> tuple[str, bool]:
    """Walk ancestor directories without following symlinks/junctions; optionally mkdir missing leaves (0700).

    Returns `(safe_parent_dir, exists)`. On macOS, verified root-owned OS compatibility
    symlinks (`/tmp`, `/var`, `/etc` -> `/private/...`) are normalized to `/private/...` so
    that opening the directory descriptor with `O_NOFOLLOW` succeeds cleanly on standard
    macOS paths while still rejecting any user-controlled symlinked parent or ancestor.
    """
    drive, tail = os.path.splitdrive(parent_dir)
    seps = os.sep + (os.altsep or "")
    if tail and tail[0] in seps:
        anchor = drive + os.sep
        remainder = tail.lstrip(seps)
    else:
        anchor = drive or os.sep
        remainder = tail

    normalized_remainder = remainder.replace(os.altsep, os.sep) if os.altsep else remainder
    parts = [part for part in normalized_remainder.split(os.sep) if part]

    anchor_st = os.lstat(anchor)
    current = _validate_directory_component(anchor, anchor_st, display_path)

    for idx, part in enumerate(parts):
        candidate = os.path.join(current, part)
        try:
            st = os.lstat(candidate)
        except FileNotFoundError:
            if not allow_mkdir:
                remaining = os.path.join(candidate, *parts[idx + 1 :]) if idx + 1 < len(parts) else candidate
                return remaining, False
            try:
                os.mkdir(candidate, 0o700)
            except FileExistsError:
                pass
            st = os.lstat(candidate)
        current = _validate_directory_component(candidate, st, display_path)

    return current, True


def _lstat_entry(target_name: str, *, dir_fd: int | None = None) -> os.stat_result:
    """Stat an entry without following symlinks, using dir_fd on Linux and macOS."""
    if dir_fd is not None:
        return os.stat(target_name, dir_fd=dir_fd, follow_symlinks=False)
    return os.lstat(target_name)


def _validate_target_stat(st: os.stat_result, display_path: str) -> None:
    """Reject symbolic links, NTFS junctions, directories, and non-regular files."""
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    if stat.S_ISLNK(st.st_mode) or reparse_tag in _WINDOWS_LINK_REPARSE_TAGS:
        raise PermissionError(
            f"Refusing to write to symbolic link '{display_path}'. Specify a regular file path instead."
        )
    if stat.S_ISDIR(st.st_mode):
        raise IsADirectoryError(
            f"Output path '{display_path}' is a directory; specify a regular file path."
        )
    if not stat.S_ISREG(st.st_mode):
        raise OSError(
            f"Refusing to write to non-regular file '{display_path}'; specify a regular file path."
        )


def _check_existing_target(target_name: str, display_path: str, *, dir_fd: int | None = None) -> None:
    """Inspect existing leaf target without following symlinks and reject unsafe targets."""
    try:
        st = _lstat_entry(target_name, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    _validate_target_stat(st, display_path)


def _preflight_output_target(path: str) -> None:
    """Fail fast on syntactically invalid paths, symlinked parents, or unsafe existing targets without creating files."""
    _, parent_dir, base_name = _validate_output_path_syntax(path)
    safe_parent_dir, parent_exists = _validate_and_prepare_parent_dir(
        parent_dir,
        path,
        allow_mkdir=False,
    )
    if parent_exists:
        _check_existing_target(os.path.join(safe_parent_dir, base_name), path)


def _open_unique_temp_file(
    parent_dir: str,
    mode: int,
    *,
    dir_fd: int | None = None,
) -> tuple[str, int]:
    """Open a new, unpredictable, owner-only temp file with O_CREAT|O_EXCL (+ O_NOFOLLOW when supported)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY

    for _ in range(8):
        tmp_name = f".aws-clarity-{secrets.token_hex(12)}.tmp"
        open_target = tmp_name if dir_fd is not None else os.path.join(parent_dir, tmp_name)
        try:
            fd = (
                os.open(open_target, flags, mode, dir_fd=dir_fd)
                if dir_fd is not None
                else os.open(open_target, flags, mode)
            )
            return open_target, fd
        except FileExistsError:
            continue
    raise OSError("Could not allocate a unique temporary output file after multiple attempts.")


def _write_temp_fd_and_sync(fd: int, text: str, mode: int) -> None:
    """Verify regular-file FD, enforce FD-based permissions on POSIX, write, flush, and fsync."""
    fd_owned_by_fh = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("Temporary output descriptor is not a regular file.")
        if os.name == "posix" and hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fd_owned_by_fh = True
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
    finally:
        if not fd_owned_by_fh:
            try:
                os.close(fd)
            except OSError:
                pass


def _write_secure_text(path: str, text: str, *, mode: int = 0o600) -> None:
    """Atomically write UTF-8 text to a regular file without following symlinks.

    Security properties:
    - Walks and validates every parent/ancestor directory component without following symlinks
      or NTFS junctions, creating missing subdirectories component-by-component with `0700`.
    - Refuses existing symlinks (including dangling symlinks), NTFS link reparse points,
      directories, and non-regular files.
    - Pins parent directory operations via `dir_fd` opened with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`
      on both Linux and macOS.
    - Creates an unpredictable CSPRNG-named temporary file in the same directory using
      `O_CREAT | O_EXCL` (+ `O_NOFOLLOW` and `O_CLOEXEC` where supported).
    - Enforces owner-only permissions (`0600`) via `os.fchmod(fd, mode)` on the open file
      descriptor on POSIX (eliminating pathname-based `chmod` TOCTOU races and never silently
      ignoring permission failures).
    - Flushes and `fsync`s before atomic `os.replace` (using `src_dir_fd`/`dst_dir_fd` on Linux,
      and pinned-inode re-verification immediately before `os.replace` on macOS), and unlinks
      the temporary file on any error.
    """
    _, parent_dir, base_name = _validate_output_path_syntax(path)
    safe_parent_dir, _ = _validate_and_prepare_parent_dir(
        parent_dir,
        path,
        allow_mkdir=True,
    )

    if _supports_posix_dir_fd():
        dir_flags = (
            os.O_RDONLY
            | os.O_DIRECTORY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            dir_fd = os.open(safe_parent_dir, dir_flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PermissionError(
                    f"Refusing to write to '{path}': parent directory '{safe_parent_dir}' is a symbolic link."
                ) from exc
            if exc.errno == errno.ENOTDIR:
                try:
                    if stat.S_ISLNK(os.lstat(safe_parent_dir).st_mode):
                        raise PermissionError(
                            f"Refusing to write to '{path}': parent directory '{safe_parent_dir}' is a symbolic link."
                        ) from exc
                except OSError:
                    pass
            raise
        try:
            pinned_dir_stat = os.fstat(dir_fd)
            _check_existing_target(base_name, path, dir_fd=dir_fd)
            tmp_name, fd = _open_unique_temp_file(safe_parent_dir, mode, dir_fd=dir_fd)
            replaced = False
            try:
                _write_temp_fd_and_sync(fd, text, mode)
                _check_existing_target(base_name, path, dir_fd=dir_fd)
                if _supports_replace_dir_fd():
                    os.replace(tmp_name, base_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                else:
                    # macOS: dir_fd pins open/stat/unlink, while os.replace takes paths;
                    # re-validate the parent chain and verify the pinned directory inode is unchanged.
                    _validate_and_prepare_parent_dir(safe_parent_dir, path, allow_mkdir=False)
                    cur_dir_stat = os.lstat(safe_parent_dir)
                    if (cur_dir_stat.st_dev, cur_dir_stat.st_ino) != (
                        pinned_dir_stat.st_dev,
                        pinned_dir_stat.st_ino,
                    ):
                        raise PermissionError(
                            f"Refusing to replace output file '{path}': parent directory changed during write."
                        )
                    os.replace(
                        os.path.join(safe_parent_dir, tmp_name),
                        os.path.join(safe_parent_dir, base_name),
                    )
                replaced = True
            finally:
                if not replaced:
                    try:
                        os.unlink(tmp_name, dir_fd=dir_fd)
                    except OSError:
                        pass
        finally:
            os.close(dir_fd)
        return

    # Cross-platform fallback (e.g., Windows where dir_fd / O_NOFOLLOW / fchmod are unavailable)
    safe_abs_path = os.path.join(safe_parent_dir, base_name)
    _check_existing_target(safe_abs_path, path)
    tmp_path, fd = _open_unique_temp_file(safe_parent_dir, mode)
    replaced = False
    try:
        _write_temp_fd_and_sync(fd, text, mode)
        _validate_and_prepare_parent_dir(safe_parent_dir, path, allow_mkdir=False)
        _check_existing_target(safe_abs_path, path)
        os.replace(tmp_path, safe_abs_path)
        replaced = True
    finally:
        if not replaced:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _write_secure_json(path: str, payload: dict, pretty: bool = True) -> None:
    """Serialize and atomically write report JSON with owner-only permissions (0600 on POSIX)."""
    text = json.dumps(payload, default=str, indent=2 if pretty else None) + "\n"
    _write_secure_text(path, text, mode=0o600)


def _prompt_s3_consent(confirm_flag: bool) -> bool:
    if confirm_flag:
        return True
    print("\n[Optional S3 Checks — Cost Disclosure]", file=sys.stderr)
    print(f"  {S3_OPTIONAL_COST_NOTICE}", file=sys.stderr)
    if not sys.stdin.isatty():
        print(
            "  Non-interactive shell detected. Pass --confirm-s3-request-costs to explicitly consent, "
            "or omit --include-s3-checks to run the 9 default control-plane services (see docs/COST_TRANSPARENCY.md).",
            file=sys.stderr,
        )
        return False
    try:
        answer = input("  Enable optional S3 bucket configuration checks? [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in ("y", "yes")


def _print_prescan_confirmation_and_prompt(
    *,
    account_id: str,
    caller_arn: str,
    credential_source: str,
    regions_arg,
    include_s3: bool,
    auto_yes: bool,
) -> bool:
    """Print transparent pre-scan scope & identity summary before any collector runs."""
    regions_display = (
        "All enabled AWS regions (auto-discovered via ec2:DescribeRegions)"
        if regions_arg == "all"
        else ", ".join(regions_arg)
    )
    scope_display = (
        "10 AWS services / 35 allowlisted read-only actions (optional S3 ENABLED)"
        if include_s3
        else "9 AWS services / 29 allowlisted read-only actions (S3 skipped by default)"
    )
    charges_display = (
        "Potential small AWS S3 LIST ($0.005/1k) & GET ($0.0004/1k) request fees outside 12-mo S3 Free Tier"
        if include_s3
        else "Default control-plane read APIs (not expected to add request charges for typical accounts; S3 off — see docs/COST_TRANSPARENCY.md)"
    )

    print(
        f"\nAWS Clarity Local Scanner v{CLI_VERSION} — Pre-Scan Confirmation (local-only; zero uploads)",
        file=sys.stderr,
    )
    print(f"  Target AWS Account  : {mask_account_id(account_id)}", file=sys.stderr)
    print(f"  Caller ARN          : {mask_caller_arn(caller_arn)}", file=sys.stderr)
    print(f"  Credential Source   : {credential_source}", file=sys.stderr)
    print(f"  Read-Only Scope     : {scope_display}", file=sys.stderr)
    print(f"  Target Regions      : {regions_display}", file=sys.stderr)
    print(f"  Optional S3 Checks  : {'ENABLED (with consent)' if include_s3 else 'OFF (default)'}", file=sys.stderr)
    print(f"  Potential AWS Cost  : {charges_display}", file=sys.stderr)
    print(
        "  Collected           : Allowlisted configuration metadata, sanitized resource Name tags (for display),\n"
        "                        and masked IAM Access Key IDs for age checks (no resource modifications).",
        file=sys.stderr,
    )
    print(
        "  NOT Collected       : S3 object lists/contents, RDS/DynamoDB rows, Lambda code or env var values,\n"
        "                        non-Name resource tags, free-text descriptions, CloudWatch log events,\n"
        "                        full Access Key IDs, secret access keys, session tokens, or IAM passwords.",
        file=sys.stderr,
    )
    print(
        "  Permission Note     : AWS Clarity does not inspect or claim your identity's full effective IAM permissions.",
        file=sys.stderr,
    )

    if auto_yes:
        print("  Confirmation        : Auto-confirmed via --yes.", file=sys.stderr)
        return True

    if not sys.stdin.isatty():
        print(
            "  Non-interactive shell detected. Review the target account and scope above, then re-run with --yes.",
            file=sys.stderr,
        )
        return False

    try:
        answer = input("\n  Proceed with this read-only local scan? [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in ("y", "yes")


def _validate_auth_args(args: argparse.Namespace) -> str | None:
    """Validate `--external-id` coupling and syntax before any prompt or AWS API call."""
    ext_id = getattr(args, "external_id", None)
    if ext_id is not None:
        if not (getattr(args, "role_arn", None) or "").strip():
            return (
                "`--external-id` cannot be used without `--role-arn`.\n"
                "  Why: The CLI `--external-id` flag applies only to custom role assumption with `--role-arn`.\n"
                "  Next: Either pass `--role-arn <RoleArn>` with `--external-id`, or—if you are using an AWS CLI "
                "shared-config role profile (including MFA role profiles)—set `external_id = <value>` in "
                "`~/.aws/config` and run with `--profile <name>` only."
            )
        try:
            validate_external_id(ext_id, allow_default=False)
        except InvalidRoleARNError as exc:
            return str(exc)
    return None


def cmd_doctor(args: argparse.Namespace) -> int:
    auth_err = _validate_auth_args(args)
    if auth_err:
        print(f"Error: {auth_err}", file=sys.stderr)
        return 2

    include_s3 = bool(args.include_s3_checks)
    s3_confirmed = False
    if include_s3:
        s3_confirmed = _prompt_s3_consent(args.confirm_s3_request_costs)
        if not s3_confirmed:
            print(
                "Aborting: optional S3 permission probes were not confirmed. Re-run without --include-s3-checks "
                "for default read-only checks (optional S3 disabled).",
                file=sys.stderr,
            )
            return 2

    try:
        session = create_local_session(
            profile=args.profile,
            role_arn=args.role_arn,
            external_id=args.external_id,
        )
        result = run_doctor(
            session,
            include_s3_checks=include_s3,
            confirm_s3_request_costs=s3_confirmed,
            allow_root=args.allow_root,
        )
    except RootIdentityBlockedError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Error: {redact_credential_strings(str(exc))}", file=sys.stderr)
        return 1

    if result.get("admin_name_heuristic"):
        print(f"\n{format_admin_heuristic_warning(result['caller_arn'])}\n", file=sys.stderr)

    if args.json:
        print(json.dumps(result, indent=2))
        if result["status"] in ("OK", "OK_WITH_UNTESTED"):
            return 0
        if result["status"] == "UNAVAILABLE":
            return 1
        return 2

    summary = result.get("summary") or {}
    probe_region = result.get("probe_region", "us-east-1")
    enabled_region_count = len(result["enabled_regions"])
    print(f"AWS Clarity Doctor v{CLI_VERSION} (local-only; zero data uploaded)")
    print(f"  AWS Account ID : {mask_account_id(result['account_id'])}")
    print(f"  Caller ARN     : {mask_caller_arn(result['caller_arn'])}")
    print(f"  Probe Region   : {probe_region}")
    print(f"  Enabled Regions: {enabled_region_count} ({result['region_discovery'].get('status')})")
    print(
        f"  Probe Scope    : Permissions were probed in {probe_region} (plus global IAM). "
        f"A full assessment will also attempt all {enabled_region_count} enabled region"
        f"{'' if enabled_region_count == 1 else 's'}, subject to regional endpoint availability "
        "and region-specific policies."
    )
    if summary:
        print(
            f"  Action Summary : {summary.get('passed', 0)} PASSED | "
            f"{summary.get('missing', 0)} MISSING | "
            f"{summary.get('unavailable', 0)} UNAVAILABLE | "
            f"{summary.get('not_tested', 0)} NOT_TESTED | "
            f"{summary.get('skipped_optional', 0)} SKIPPED_OPTIONAL "
            f"(out of {summary.get('total_actions', 0)} allowlisted actions)"
        )
    print("")
    print("Service Read-Only Permission Probes:")
    marker_map = {
        "PASSED": "OK  ",
        "MISSING": "MISS",
        "UNAVAILABLE": "UNAV",
        "NOT_TESTED": "PART",
        "SKIPPED_OPTIONAL": "SKIP",
    }
    for svc, info in result["permission_checks"].items():
        status = info["status"]
        marker = marker_map.get(status, "UNAV")
        total = info.get("total_actions")
        passed_n = info.get("passed_count")
        counts = (
            f" ({passed_n}/{total} passed)"
            if isinstance(total, int) and status in ("PASSED", "NOT_TESTED", "MISSING", "UNAVAILABLE")
            else ""
        )
        detail = f" — {info['message']}" if info.get("message") else ""
        print(f"  [{marker}] {svc:<12} {status}{counts}{detail}")
        for act in info.get("actions") or []:
            if act["status"] in ("MISSING", "UNAVAILABLE", "NOT_TESTED"):
                act_msg = f" — {act['message']}" if act.get("message") else ""
                print(f"           - {act['action']}: {act['status']}{act_msg}")

    if result["status"] == "INCOMPLETE":
        if result["missing_services"]:
            print(
                f"\nAuthorization denied for {len(result['missing_services'])} service(s): "
                + ", ".join(result["missing_services"]),
                file=sys.stderr,
            )
            print(
                "Run `aws-clarity policy --zero-cost-only` to inspect the required read-only IAM policy "
                "(denials can also stem from resource policies, SCPs, VPC endpoint policies, or explicit denies).",
                file=sys.stderr,
            )
        if result.get("unavailable_services"):
            print(
                f"Additionally, {len(result['unavailable_services'])} service probe(s) were UNAVAILABLE due to "
                "network, proxy, timeout, throttling, or AWS service errors (not confirmed as missing IAM permissions): "
                + ", ".join(result["unavailable_services"]),
                file=sys.stderr,
            )
        return 2

    if result["status"] == "UNAVAILABLE":
        unavail_svcs = result.get("unavailable_services") or []
        print(
            f"\nDiagnostic probes were UNAVAILABLE for {len(unavail_svcs)} service(s): "
            + (", ".join(unavail_svcs) if unavail_svcs else "region discovery"),
            file=sys.stderr,
        )
        print(
            "These probes failed due to network, proxy, DNS, TLS, timeout, throttling, or AWS service errors — "
            "NOT confirmed missing IAM permissions. Do not modify IAM policies for probe failures; "
            "check connectivity/proxy settings and re-run `aws-clarity doctor`.",
            file=sys.stderr,
        )
        return 1

    if result["status"] == "OK_WITH_UNTESTED":
        untested_count = len(result.get("untested_actions") or [])
        print(
            f"\nAll testable permissions passed in {probe_region} (plus global IAM); "
            f"{untested_count} resource-dependent action(s) were NOT_TESTED because no matching "
            "resource existed in the probe region (they will be verified during `aws-clarity scan`)."
        )
        if enabled_region_count > 1:
            print(
                f"Note: `aws-clarity scan` will also attempt all {enabled_region_count} enabled regions; "
                "use `--regions` to limit scope if any distant opt-in region is unreachable."
            )
        return 0

    print(
        f"\nAll required permissions tested and passed in {probe_region} (plus global IAM). "
        "Ready to run `aws-clarity scan`."
    )
    if enabled_region_count > 1:
        print(
            f"Note: A full assessment will also attempt all {enabled_region_count} enabled regions, "
            "subject to regional endpoint availability and region-specific policies."
        )
    return 0


def _resolve_dashboard_url() -> str | None:
    """Return an optional user-configured dashboard URL if explicitly set and safe."""
    raw = os.environ.get("AWS_CLARITY_DASHBOARD_URL", "").strip()
    if raw.startswith("https://") or raw.startswith("http://localhost") or raw.startswith("http://127.0.0.1"):
        return raw
    return None


def _format_cli_progress(event: dict) -> str:
    """Render a calm, non-sensitive progress line for stderr (zero raw ARNs or account IDs)."""
    stage = event.get("stage", "")
    msg = redact_credential_strings(str(event.get("message", "")))
    if stage == "start":
        return f"[1/5] {msg}"
    if stage == "identity":
        return f"[2/5] {msg}"
    if stage == "regions":
        return f"[3/5] {msg}"
    if stage == "collect_start":
        return f"[4/5] {msg}"
    if stage == "collect_service":
        svc = event.get("service", "")
        status = event.get("status", "INCOMPLETE")
        count = int(event.get("resource_count", 0) or 0)
        failures = int(event.get("failure_count", 0) or 0)
        if status == "COMPLETED":
            return f"      [DONE]       {svc:<11} {count} resource(s) collected"
        if status == "SKIPPED_OPTIONAL":
            return f"      [SKIPPED]    {svc:<11} optional check not enabled (not marked healthy)"
        if status == "FAILED":
            return f"      [FAILED]     {svc:<11} {failures} collection failure(s)"
        return f"      [INCOMPLETE] {svc:<11} {count} resource(s), {failures} failure(s)"
    if stage == "evaluate":
        return f"[5/5] {msg}"
    return f"      {msg}"


def _print_final_scan_summary(report: dict, output_path: str, include_s3: bool) -> None:
    """Print an honest, structured final assessment summary to stderr."""
    s = report.get("summary") or {}
    cov = report.get("coverage") or {}
    fc = s.get("finding_counts") or {}
    duration_s = float(report.get("scan_duration_ms", 0) or 0) / 1000.0
    cov_status = cov.get("status", "INCOMPLETE" if report.get("partial") else "COMPLETE")
    is_incomplete = cov_status != "COMPLETE" or bool(report.get("partial"))

    crit_count = fc.get("critical", s.get("critical_issues", 0))
    warn_count = fc.get("warning", s.get("warnings", 0))
    unused_count = fc.get("unused", s.get("unused", 0))
    info_count = fc.get("info", s.get("info_observations", 0))
    total_findings = crit_count + warn_count + unused_count + info_count

    status_banner = (
        "INCOMPLETE — coverage gaps detected (health score withheld)"
        if is_incomplete
        else (
            "COMPLETE — findings detected for review"
            if total_findings > 0
            else "COMPLETE — no findings detected across scanned services"
        )
    )

    regions_failed = cov.get("regions_failed") or []
    regions_scanned = cov.get("regions_scanned") or report.get("regions") or []
    skipped_optional = cov.get("services_skipped_optional") or []
    s3_status = (
        "ENABLED (with explicit consent)"
        if include_s3 and "S3" not in skipped_optional
        else "SKIPPED_OPTIONAL (not evaluated; not marked healthy)"
    )

    print(f"\nAWS Clarity Scan Summary ({duration_s:.1f}s)", file=sys.stderr)
    print(f"  Assessment Result   : {status_banner}", file=sys.stderr)
    print(f"  Discovered Resources: {s.get('total_resources', 0)}", file=sys.stderr)
    print(
        f"  Findings (Severity) : Critical: {crit_count} | Warning: {warn_count} | "
        f"Unused: {unused_count} | Info: {info_count}",
        file=sys.stderr,
    )
    if any(k in s for k in ("security_risks", "operational_concerns", "potential_cost_waste")):
        print(
            f"  Findings (Category) : Security Risk: {s.get('security_risks', 0)} | "
            f"Operational Concern: {s.get('operational_concerns', 0)} | "
            f"Potential Cost Waste: {s.get('potential_cost_waste', 0)}",
            file=sys.stderr,
        )
    print(
        f"  Coverage Status     : {cov_status} "
        f"({max(0, len(regions_scanned) - len(regions_failed))}/{len(regions_scanned)} region(s) succeeded)",
        file=sys.stderr,
    )
    print(
        f"  Failed Regions      : {', '.join(regions_failed) if regions_failed else 'None'}",
        file=sys.stderr,
    )
    failure_summary = cov.get("failure_summary") or {}
    cat_counts = failure_summary.get("counts_by_category") or {}
    active_cats = [
        (label, cat_counts.get(key, 0))
        for key, label in (
            ("TIME_BUDGET_EXCEEDED", "Time-budget"),
            ("ENDPOINT_CONNECT_TIMEOUT", "Endpoint timeout"),
            ("PREFLIGHT_UNREACHABLE", "Preflight unreachable"),
            ("PERMISSION_DENIED", "Permission"),
            ("THROTTLING", "Throttling"),
            ("COLLECTION_ERROR", "Other"),
        )
        if cat_counts.get(key, 0) > 0
    ]
    if active_cats:
        breakdown = " | ".join(f"{label}: {cnt}" for label, cnt in active_cats)
        print(f"  Failure Breakdown   : {breakdown}", file=sys.stderr)
    print(f"  Optional S3 Checks  : {s3_status}", file=sys.stderr)

    perm_note = "mode 0600" if os.name == "posix" else "standard Windows user directory ACLs (0600 N/A on Windows)"
    abs_path = os.path.abspath(output_path)
    print(f"  Local Report Written: {abs_path} ({perm_note}; not uploaded anywhere)", file=sys.stderr)

    dashboard_url = _resolve_dashboard_url()
    if dashboard_url:
        print(f"  Next: open {dashboard_url} and import {output_path}.", file=sys.stderr)
    else:
        print(f"  Next: open the AWS Clarity dashboard and import {output_path}.", file=sys.stderr)


def cmd_scan(args: argparse.Namespace) -> int:
    auth_err = _validate_auth_args(args)
    if auth_err:
        print(f"Error: {auth_err}", file=sys.stderr)
        return 2

    if args.output != "-":
        try:
            _preflight_output_target(args.output)
        except (OSError, ValueError) as exc:
            print(f"Error: {redact_credential_strings(str(exc))}", file=sys.stderr)
            return 1

    include_s3 = bool(args.include_s3_checks)
    s3_confirmed = False
    if include_s3:
        s3_confirmed = _prompt_s3_consent(args.confirm_s3_request_costs)
        if not s3_confirmed:
            print(
                "Aborting: optional S3 checks were not confirmed. Re-run without --include-s3-checks "
                "for default read-only checks (optional S3 disabled).",
                file=sys.stderr,
            )
            return 2

    regions_arg = "all"
    if args.regions and args.regions.strip().lower() != "all":
        regions_arg = [r.strip() for r in args.regions.split(",") if r.strip()]

    try:
        session = create_local_session(
            profile=args.profile,
            role_arn=args.role_arn,
            external_id=args.external_id,
        )
        ident = verify_identity(session)
        guard_info = enforce_identity_guards(ident, allow_root=args.allow_root)
    except RootIdentityBlockedError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Error: {redact_credential_strings(str(exc))}", file=sys.stderr)
        return 1

    if guard_info["admin_name_heuristic"]:
        print(f"\n{format_admin_heuristic_warning(ident['caller_arn'])}", file=sys.stderr)

    cred_source = describe_credential_source(session, profile=args.profile, role_arn=args.role_arn)
    proceed = _print_prescan_confirmation_and_prompt(
        account_id=ident["account_id"],
        caller_arn=ident["caller_arn"],
        credential_source=cred_source,
        regions_arg=regions_arg,
        include_s3=include_s3,
        auto_yes=args.yes,
    )
    if not proceed:
        print("Scan cancelled before calling any AWS service collectors.", file=sys.stderr)
        return 2

    def _emit_progress(event: dict) -> None:
        print(_format_cli_progress(event), file=sys.stderr)

    try:
        report = run_local_scan(
            session,
            regions=regions_arg,
            include_s3_checks=include_s3,
            confirm_s3_request_costs=s3_confirmed,
            allow_root=args.allow_root,
            progress_callback=_emit_progress,
        )
    except RootIdentityBlockedError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Error: {redact_credential_strings(str(exc))}", file=sys.stderr)
        return 1

    output_path = args.output
    if output_path == "-":
        print(json.dumps(report, default=str, indent=2 if not args.compact else None))
    else:
        print(f"  Writing local report to {output_path}...", file=sys.stderr)
        try:
            _write_secure_json(output_path, report, pretty=not args.compact)
        except (OSError, ValueError) as exc:
            print(f"Error: Failed to write local report safely: {redact_credential_strings(str(exc))}", file=sys.stderr)
            return 1
        _print_final_scan_summary(report, output_path, include_s3=include_s3)

    return 0


def cmd_policy(args: argparse.Namespace) -> int:
    include_s3 = bool(getattr(args, "include_s3_checks", False)) and not bool(getattr(args, "zero_cost_only", False))
    doc = build_policy_document(include_s3=include_s3)
    text = json.dumps(doc, indent=2) + "\n"
    if args.output is not None:
        try:
            _write_secure_text(args.output, text, mode=0o600)
        except (OSError, ValueError) as exc:
            print(f"Error: Failed to write IAM policy safely: {redact_credential_strings(str(exc))}", file=sys.stderr)
            return 1
        print(f"Wrote read-only IAM policy ({len(doc['Statement'][0]['Action'])} actions) to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aws-clarity",
        description=(
            "AWS Clarity local-first, strictly read-only AWS account scanner. "
            "Runs entirely on your computer using your AWS CLI / IAM Identity Center credentials "
            "and writes a local JSON report for offline viewing in the AWS Clarity web dashboard."
        ),
    )
    parser.add_argument(
        "--version",
        "-V",
        action="version",
        version=f"aws-clarity {CLI_VERSION} (local-first, read-only, zero telemetry)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ver = sub.add_parser("version", help="Print AWS Clarity CLI version and privacy guarantees")
    p_ver.set_defaults(func=lambda _a: (print(f"aws-clarity {CLI_VERSION} (local-first, read-only, zero telemetry)"), 0)[1])

    p_doc = sub.add_parser("doctor", help="Verify active AWS identity, enabled regions, and read-only permissions")
    p_doc.add_argument("--profile", help="AWS CLI / IAM Identity Center profile name")
    p_doc.add_argument("--role-arn", help="Optional customer-owned read-only IAM Role ARN to assume locally")
    p_doc.add_argument("--external-id", help="Optional External ID when using --role-arn")
    p_doc.add_argument(
        "--include-s3-checks",
        action="store_true",
        help="Also probe optional S3 read permissions (uses S3 LIST/GET requests; requires explicit consent)",
    )
    p_doc.add_argument(
        "--confirm-s3-request-costs",
        action="store_true",
        help="Explicitly confirm potential S3 API request charges for non-interactive `doctor --include-s3-checks` runs",
    )
    p_doc.add_argument("--allow-root", action="store_true", help="Override safety refusal for AWS account root credentials (not recommended)")
    p_doc.add_argument("--json", action="store_true", help="Emit JSON output")
    p_doc.set_defaults(func=cmd_doctor)

    p_scan = sub.add_parser("scan", help="Run a local read-only assessment and save a local JSON report")
    p_scan.add_argument("--profile", help="AWS CLI / IAM Identity Center profile name")
    p_scan.add_argument("--role-arn", help="Optional customer-owned read-only IAM Role ARN to assume locally")
    p_scan.add_argument("--external-id", help="Optional External ID when using --role-arn")
    p_scan.add_argument("--regions", default="all", help="Comma-separated AWS regions or 'all' (default: all enabled regions)")
    p_scan.add_argument(
        "--include-s3-checks",
        action="store_true",
        help="Opt in to S3 bucket configuration checks (uses S3 LIST/GET API requests; requires explicit consent)",
    )
    p_scan.add_argument(
        "--confirm-s3-request-costs",
        action="store_true",
        help="Explicitly confirm potential S3 API request charges for non-interactive runs with --include-s3-checks",
    )
    p_scan.add_argument(
        "--yes",
        "-y",
        action="store_true",
        help="Skip interactive pre-scan confirmation prompt (for non-interactive/CI use)",
    )
    p_scan.add_argument(
        "--allow-root",
        action="store_true",
        help="Override safety refusal for AWS account root credentials (not recommended)",
    )
    p_scan.add_argument(
        "--output",
        "-o",
        default="aws-clarity-report.json",
        help="Local output path for the JSON report (use '-' for stdout; default: aws-clarity-report.json)",
    )
    p_scan.add_argument("--compact", action="store_true", help="Write compact JSON instead of pretty-printed JSON")
    p_scan.set_defaults(func=cmd_scan)

    p_pol = sub.add_parser("policy", help="Print the exact least-privilege read-only IAM policy JSON (29 default read-only actions; optional S3 off)")
    p_pol.add_argument(
        "--include-s3-checks",
        action="store_true",
        help="Include the 6 optional S3 metadata actions (35 total actions) for --include-s3-checks scans",
    )
    p_pol.add_argument(
        "--zero-cost-only",
        action="store_true",
        help="Emit only the 29 default read-only actions with S3 off (default behavior; kept for compatibility)",
    )
    p_pol.add_argument("--output", "-o", help="Optional path to write the IAM policy JSON")
    p_pol.set_defaults(func=cmd_policy)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
