"""Stage 4B.3 Regression Tests: Local File-Write Security Hardening.

Verifies symlink-safe, descriptor-based, atomic local file writing across
`_write_secure_json()`, `_write_secure_text()`, `cmd_scan --output`, and
`cmd_policy --output` on Linux, macOS, and Windows.
"""

import io
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import aws_clarity_cli  # noqa: E402


def _try_symlink(src: str, dst: str) -> bool:
    """Create a symlink if supported by the current OS/privilege context."""
    try:
        os.symlink(src, dst)
        return True
    except (OSError, NotImplementedError):
        return False


def _list_leftover_tmp_files(directory: str) -> list[str]:
    return [name for name in os.listdir(directory) if name.startswith(".aws-clarity-") and name.endswith(".tmp")]


class TestSecureFileWritingPrimitives(unittest.TestCase):
    def test_new_report_file_creation_permissions_and_parent_creation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            nested_dir = os.path.join(tmpdir, "nested", "reports")
            out_path = os.path.join(nested_dir, "aws-clarity-report.json")
            payload = {"schema_version": "aws-clarity-report/v1", "status": "COMPLETE", "resources": {}}

            with patch.object(os, "chmod", side_effect=AssertionError("Pathname os.chmod must not be called")):
                aws_clarity_cli._write_secure_json(out_path, payload, pretty=True)

            self.assertTrue(os.path.isfile(out_path))
            self.assertEqual(_list_leftover_tmp_files(nested_dir), [])
            with open(out_path, encoding="utf-8") as fh:
                self.assertEqual(json.loads(fh.read()), payload)

            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(out_path).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.stat(nested_dir).st_mode) & 0o077, 0)

    def test_existing_regular_file_overwrite_tightens_loose_permissions_on_posix(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "existing-report.json")
            with open(out_path, "w", encoding="utf-8") as fh:
                fh.write('{"old": true}\n')
            if os.name == "posix":
                os.chmod(out_path, 0o644)
                self.assertEqual(stat.S_IMODE(os.stat(out_path).st_mode), 0o644)

            new_payload = {"schema_version": "aws-clarity-report/v1", "status": "COMPLETE", "updated": True}
            aws_clarity_cli._write_secure_json(out_path, new_payload, pretty=False)

            with open(out_path, encoding="utf-8") as fh:
                self.assertEqual(json.loads(fh.read()), new_payload)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(out_path).st_mode), 0o600)
            self.assertEqual(_list_leftover_tmp_files(tmpdir), [])

    def test_symlink_and_dangling_symlink_targets_are_refused_and_never_overwritten(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            victim_path = os.path.join(tmpdir, "victim.txt")
            with open(victim_path, "w", encoding="utf-8") as fh:
                fh.write("ORIGINAL-VICTIM-CONTENT\n")
            if os.name == "posix":
                os.chmod(victim_path, 0o644)

            link_path = os.path.join(tmpdir, "report-link.json")
            if not _try_symlink(victim_path, link_path):
                self.skipTest("Symlink creation is not permitted in this environment")

            with self.assertRaises(PermissionError) as ctx:
                aws_clarity_cli._write_secure_json(link_path, {"injected": True})
            self.assertIn("symbolic link", str(ctx.exception).lower())

            # Victim content and permissions must be completely untouched
            with open(victim_path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "ORIGINAL-VICTIM-CONTENT\n")
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(victim_path).st_mode), 0o644)
            self.assertTrue(os.path.islink(link_path))
            self.assertEqual(_list_leftover_tmp_files(tmpdir), [])

            # Dangling symlink pointing to non-existent file must also be refused
            missing_target = os.path.join(tmpdir, "should-never-exist.txt")
            dangling_link = os.path.join(tmpdir, "dangling-link.json")
            self.assertTrue(_try_symlink(missing_target, dangling_link))

            with self.assertRaises(PermissionError):
                aws_clarity_cli._write_secure_json(dangling_link, {"injected": True})
            self.assertFalse(os.path.exists(missing_target))
            self.assertEqual(_list_leftover_tmp_files(tmpdir), [])

    def test_invalid_paths_directory_and_fifo_targets_are_refused(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # Empty / whitespace / NUL / trailing separator
            for bad_path in ("", "   ", os.path.join(tmpdir, "bad\x00name.json"), tmpdir + os.sep):
                with self.assertRaises((ValueError, OSError)):
                    aws_clarity_cli._write_secure_text(bad_path, "{}\n")

            # Existing directory
            with self.assertRaises(IsADirectoryError):
                aws_clarity_cli._write_secure_text(tmpdir, "{}\n")

            # Existing FIFO / named pipe on POSIX
            if os.name == "posix" and hasattr(os, "mkfifo"):
                fifo_path = os.path.join(tmpdir, "named-pipe.json")
                os.mkfifo(fifo_path)
                with self.assertRaises(OSError) as ctx:
                    aws_clarity_cli._write_secure_text(fifo_path, "{}\n")
                self.assertIn("non-regular", str(ctx.exception).lower())
                self.assertEqual(_list_leftover_tmp_files(tmpdir), [])

    def test_atomic_failure_cleans_up_temp_file_and_preserves_existing_report(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "aws-clarity-report.json")
            original = {"schema_version": "aws-clarity-report/v1", "preserved": True}
            aws_clarity_cli._write_secure_json(out_path, original)

            # Simulate mid-write failure (os.fsync raises OSError)
            with patch("aws_clarity_cli.os.fsync", side_effect=OSError("Simulated disk full")):
                with self.assertRaises(OSError):
                    aws_clarity_cli._write_secure_json(out_path, {"corrupted": True})

            # Existing report remains intact and temp file was cleaned up
            with open(out_path, encoding="utf-8") as fh:
                self.assertEqual(json.loads(fh.read()), original)
            self.assertEqual(_list_leftover_tmp_files(tmpdir), [])

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "fchmod"), "POSIX fchmod check")
    def test_fchmod_failure_fails_closed_and_cleans_up_temp_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "report.json")
            with patch("aws_clarity_cli.os.fchmod", side_effect=PermissionError("fchmod denied")):
                with self.assertRaises(PermissionError):
                    aws_clarity_cli._write_secure_json(out_path, {"sensitive": True})
            self.assertFalse(os.path.exists(out_path))
            self.assertEqual(_list_leftover_tmp_files(tmpdir), [])

    def test_toctou_symlink_swap_before_replace_is_rejected_and_cleans_temp_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            victim_path = os.path.join(tmpdir, "victim.txt")
            with open(victim_path, "w", encoding="utf-8") as fh:
                fh.write("KEEP-ME\n")
            out_path = os.path.join(tmpdir, "raced-report.json")

            real_lstat_entry = aws_clarity_cli._lstat_entry
            call_count = {"n": 0}

            def racing_lstat_entry(target, *, dir_fd=None):
                call_count["n"] += 1
                if call_count["n"] == 2:
                    # Simulate attacker swapping in a symlink between initial check and replace
                    return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_reparse_tag=0)
                return real_lstat_entry(target, dir_fd=dir_fd)

            with patch("aws_clarity_cli._lstat_entry", side_effect=racing_lstat_entry):
                with self.assertRaises(PermissionError):
                    aws_clarity_cli._write_secure_json(out_path, {"injected": True})

            self.assertFalse(os.path.exists(out_path))
            with open(victim_path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "KEEP-ME\n")
            self.assertEqual(_list_leftover_tmp_files(tmpdir), [])

    def test_temp_file_flags_use_o_excl_o_nofollow_and_unpredictable_names(self):
        captured = []
        real_open = os.open

        def spy_open(target, flags, mode=0o777, **kwargs):
            captured.append((target, flags, mode))
            return real_open(target, flags, mode, **kwargs)

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("aws_clarity_cli.os.open", side_effect=spy_open):
                p1, fd1 = aws_clarity_cli._open_unique_temp_file(tmpdir, 0o600)
                os.close(fd1)
                p2, fd2 = aws_clarity_cli._open_unique_temp_file(tmpdir, 0o600)
                os.close(fd2)

            self.assertNotEqual(p1, p2)
            for _target, flags, mode in captured:
                self.assertTrue(flags & os.O_CREAT)
                self.assertTrue(flags & os.O_EXCL)
                self.assertEqual(mode, 0o600)
                if hasattr(os, "O_NOFOLLOW"):
                    self.assertTrue(flags & os.O_NOFOLLOW)

    def test_cross_platform_fallback_path_and_windows_reparse_tag_classification(self):
        # 1. Exercise non-dir_fd fallback path (used on Windows) deterministically on all OSes
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "fallback-report.json")
            with patch("aws_clarity_cli._supports_posix_dir_fd", return_value=False):
                aws_clarity_cli._write_secure_json(out_path, {"platform": "fallback"})
            with open(out_path, encoding="utf-8") as fh:
                self.assertEqual(json.loads(fh.read()), {"platform": "fallback"})
            self.assertEqual(_list_leftover_tmp_files(tmpdir), [])

            # Fallback preserves existing file and cleans up temp file on replace failure
            with patch("aws_clarity_cli._supports_posix_dir_fd", return_value=False), \
                 patch("aws_clarity_cli.os.replace", side_effect=OSError("replace failed")):
                with self.assertRaises(OSError):
                    aws_clarity_cli._write_secure_json(out_path, {"platform": "broken"})
            with open(out_path, encoding="utf-8") as fh:
                self.assertEqual(json.loads(fh.read()), {"platform": "fallback"})
            self.assertEqual(_list_leftover_tmp_files(tmpdir), [])

        # 2. Windows NTFS symlink (0xA000000C) and mount point/junction (0xA0000003) are rejected
        #    for BOTH leaf targets and parent directories, while OneDrive/cloud reparse tag
        #    (0x9000001A) is NOT falsely rejected
        for link_tag in (0xA000000C, 0xA0000003):
            with self.assertRaises(PermissionError):
                aws_clarity_cli._validate_target_stat(
                    SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_reparse_tag=link_tag),
                    "C:\\Users\\alice\\link.json",
                )
            with self.assertRaises(PermissionError):
                aws_clarity_cli._validate_directory_component(
                    "C:\\Users\\alice\\junction-dir",
                    SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=link_tag),
                    "C:\\Users\\alice\\junction-dir\\report.json",
                )
        # Regular cloud-synced file and directory (OneDrive) pass validation
        aws_clarity_cli._validate_target_stat(
            SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_reparse_tag=0x9000001A),
            "C:\\Users\\alice\\OneDrive\\report.json",
        )
        self.assertEqual(
            aws_clarity_cli._validate_directory_component(
                "C:\\Users\\alice\\OneDrive",
                SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=0x9000001A),
                "C:\\Users\\alice\\OneDrive\\report.json",
            ),
            "C:\\Users\\alice\\OneDrive",
        )

    def test_parent_directory_symlink_and_nested_ancestor_symlinks_are_refused(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            victim_dir = os.path.join(tmpdir, "victim-dir")
            os.mkdir(victim_dir, 0o700)
            victim_file = os.path.join(victim_dir, "report.json")
            with open(victim_file, "w", encoding="utf-8") as fh:
                fh.write("DO-NOT-TOUCH\n")

            parent_link = os.path.join(tmpdir, "linked-reports")
            if not _try_symlink(victim_dir, parent_link):
                self.skipTest("Directory symlink creation is not permitted in this environment")

            # Direct parent symlink -> refused; victim file untouched
            with self.assertRaises(PermissionError) as ctx:
                aws_clarity_cli._write_secure_json(os.path.join(parent_link, "report.json"), {"evil": True})
            self.assertIn("symbolic link", str(ctx.exception).lower())
            with open(victim_file, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "DO-NOT-TOUCH\n")
            self.assertEqual(_list_leftover_tmp_files(victim_dir), [])

            # Nested non-existent child under symlinked ancestor -> refused without creating dirs inside victim_dir
            nested_through_link = os.path.join(parent_link, "nested-sub", "report.json")
            with self.assertRaises(PermissionError):
                aws_clarity_cli._write_secure_json(nested_through_link, {"evil": True})
            self.assertFalse(os.path.exists(os.path.join(victim_dir, "nested-sub")))

            # Regular file used as ancestor directory -> NotADirectoryError
            blocker_file = os.path.join(tmpdir, "blocker-file")
            with open(blocker_file, "w", encoding="utf-8") as fh:
                fh.write("not a dir\n")
            with self.assertRaises(NotADirectoryError):
                aws_clarity_cli._preflight_output_target(os.path.join(blocker_file, "sub", "report.json"))
            with self.assertRaises(NotADirectoryError):
                aws_clarity_cli._write_secure_json(os.path.join(blocker_file, "sub", "report.json"), {"x": 1})

    @unittest.skipUnless(sys.platform in ("darwin", "linux"), "Linux/macOS POSIX dir_fd pinning test")
    def test_posix_dir_fd_pinning_enabled_on_linux_and_macos_with_o_nofollow(self):
        # Verify real runtime capability check (before patching os.open, which alters `os.open in os.supports_dir_fd`)
        self.assertTrue(aws_clarity_cli._supports_posix_dir_fd())
        open_calls = []
        real_open = os.open

        def spy_open(target, flags, mode=0o777, **kwargs):
            open_calls.append((target, flags, kwargs.get("dir_fd")))
            return real_open(target, flags, mode, **kwargs)

        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "pinned-report.json")
            with patch("aws_clarity_cli._supports_posix_dir_fd", return_value=True), \
                 patch("aws_clarity_cli.os.open", side_effect=spy_open):
                aws_clarity_cli._write_secure_json(out_path, {"pinned": True})

            self.assertEqual(len(open_calls), 2)
            # First open: parent directory pinned with O_DIRECTORY | O_NOFOLLOW
            _dir_target, dir_flags, dir_parent_fd = open_calls[0]
            self.assertIsNone(dir_parent_fd)
            self.assertTrue(dir_flags & os.O_DIRECTORY)
            self.assertTrue(dir_flags & os.O_NOFOLLOW)
            # Second open: temp file opened relative to pinned dir_fd
            _tmp_target, tmp_flags, tmp_parent_fd = open_calls[1]
            self.assertIsNotNone(tmp_parent_fd)
            self.assertTrue(tmp_flags & os.O_CREAT)
            self.assertTrue(tmp_flags & os.O_EXCL)
            self.assertTrue(tmp_flags & os.O_NOFOLLOW)

    @unittest.skipUnless(sys.platform in ("darwin", "linux"), "POSIX directory-swap detection test")
    def test_parent_directory_swap_before_replace_is_detected_and_cleans_pinned_temp(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            real_dir = os.path.join(tmpdir, "work")
            attacker_dir = os.path.join(tmpdir, "attacker")
            moved_dir = os.path.join(tmpdir, "work-moved")
            os.mkdir(real_dir, 0o700)
            os.mkdir(attacker_dir, 0o700)
            out_path = os.path.join(real_dir, "report.json")

            real_write_temp = aws_clarity_cli._write_temp_fd_and_sync

            def swap_parent_after_write(fd, text, mode):
                real_write_temp(fd, text, mode)
                # Attacker moves real_dir aside and substitutes attacker_dir at the same path
                os.rename(real_dir, moved_dir)
                os.rename(attacker_dir, real_dir)

            with patch("aws_clarity_cli._supports_replace_dir_fd", return_value=False), \
                 patch("aws_clarity_cli._write_temp_fd_and_sync", side_effect=swap_parent_after_write):
                with self.assertRaises(PermissionError) as ctx:
                    aws_clarity_cli._write_secure_json(out_path, {"sensitive": True})
            self.assertIn("parent directory changed", str(ctx.exception).lower())

            # Neither directory received report.json, and temp file was cleaned up from pinned dir_fd (moved_dir)
            self.assertFalse(os.path.exists(os.path.join(real_dir, "report.json")))
            self.assertFalse(os.path.exists(os.path.join(moved_dir, "report.json")))
            self.assertEqual(_list_leftover_tmp_files(moved_dir), [])
            self.assertEqual(_list_leftover_tmp_files(real_dir), [])

    def test_replace_failure_preserves_existing_report_and_cleans_temp_on_dir_fd_path(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "report.json")
            original = {"preserved": "before-replace-failure"}
            aws_clarity_cli._write_secure_json(out_path, original)

            with patch("aws_clarity_cli.os.replace", side_effect=OSError("EXDEV simulated")):
                with self.assertRaises(OSError):
                    aws_clarity_cli._write_secure_json(out_path, {"corrupted": True})

            with open(out_path, encoding="utf-8") as fh:
                self.assertEqual(json.loads(fh.read()), original)
            self.assertEqual(_list_leftover_tmp_files(tmpdir), [])

    @unittest.skipUnless(hasattr(os, "link"), "Platform supports os.link")
    def test_hard_linked_existing_target_is_replaced_atomically_without_modifying_peer_link(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            peer_path = os.path.join(tmpdir, "peer-original.txt")
            out_path = os.path.join(tmpdir, "report.json")
            with open(peer_path, "w", encoding="utf-8") as fh:
                fh.write("PEER-ORIGINAL-CONTENT\n")
            try:
                os.link(peer_path, out_path)
            except OSError:
                self.skipTest("Hard link creation is not permitted in this environment")

            peer_ino_before = os.stat(peer_path).st_ino
            aws_clarity_cli._write_secure_json(out_path, {"replaced": True})

            # Peer link still has original content and inode; out_path is a new 0600 inode
            with open(peer_path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "PEER-ORIGINAL-CONTENT\n")
            self.assertEqual(os.stat(peer_path).st_ino, peer_ino_before)
            self.assertNotEqual(os.stat(out_path).st_ino, peer_ino_before)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(out_path).st_mode), 0o600)

    def test_concurrent_writers_produce_valid_complete_json_with_no_temp_leaks(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "concurrent-report.json")
            errors = []
            barrier = threading.Barrier(6)

            def worker(idx: int) -> None:
                try:
                    barrier.wait(timeout=5)
                    for step in range(4):
                        aws_clarity_cli._write_secure_json(
                            out_path,
                            {"worker": idx, "step": step, "blob": "x" * 2048},
                            pretty=False,
                        )
                except Exception as exc:
                    # On Windows, concurrent os.replace against an open/in-flight file can raise PermissionError
                    if os.name == "nt" and isinstance(exc, PermissionError):
                        return
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=15)

            self.assertEqual(errors, [])
            with open(out_path, encoding="utf-8") as fh:
                parsed = json.loads(fh.read())
            self.assertIn("worker", parsed)
            self.assertEqual(len(parsed["blob"]), 2048)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(out_path).st_mode), 0o600)
            self.assertEqual(_list_leftover_tmp_files(tmpdir), [])

    def test_static_guard_aws_clarity_cli_avoids_pathname_chmod_makedirs_o_trunc_and_raw_open_w(self):
        src = (BACKEND_DIR / "aws_clarity_cli.py").read_text(encoding="utf-8")
        self.assertNotIn("os.chmod(", src, "aws_clarity_cli.py must use descriptor-based os.fchmod, not os.chmod")
        self.assertNotIn("os.makedirs(", src, "aws_clarity_cli.py must walk/mkdir parent directories safely, not os.makedirs")
        self.assertNotIn("O_TRUNC", src, "aws_clarity_cli.py must write atomically via temp file + os.replace, not O_TRUNC")
        self.assertNotIn('open(args.output, "w"', src, "cmd_policy --output must use _write_secure_text")


class TestCliCommandFileWriteSecurity(unittest.TestCase):
    def test_cmd_policy_output_writes_securely_and_refuses_symlinks(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pol_path = os.path.join(tmpdir, "iam-policy.json")
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = aws_clarity_cli.main(["policy", "--zero-cost-only", "--output", pol_path])
            self.assertEqual(rc, 0)
            with open(pol_path, encoding="utf-8") as fh:
                doc = json.loads(fh.read())
            self.assertEqual(len(doc["Statement"][0]["Action"]), 28)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(pol_path).st_mode), 0o600)

            # Empty or whitespace --output must fail cleanly instead of silently printing to stdout
            for empty_arg in ("", "   "):
                out_empty = io.StringIO()
                err_empty = io.StringIO()
                with redirect_stdout(out_empty), redirect_stderr(err_empty):
                    rc_empty = aws_clarity_cli.main(["policy", "--output", empty_arg])
                self.assertEqual(rc_empty, 1)
                self.assertEqual(out_empty.getvalue(), "")
                self.assertIn("Error:", err_empty.getvalue())

            # Directory target -> clean exit code 1
            err_dir = io.StringIO()
            with redirect_stderr(err_dir):
                rc_dir = aws_clarity_cli.main(["policy", "--output", tmpdir])
            self.assertEqual(rc_dir, 1)
            self.assertIn("Error:", err_dir.getvalue())

            # Symlink target -> refused with exit code 1, victim untouched
            victim_path = os.path.join(tmpdir, "policy-victim.txt")
            with open(victim_path, "w", encoding="utf-8") as fh:
                fh.write("DO-NOT-OVERWRITE\n")
            link_path = os.path.join(tmpdir, "policy-link.json")
            if _try_symlink(victim_path, link_path):
                err_link = io.StringIO()
                with redirect_stderr(err_link):
                    rc_link = aws_clarity_cli.main(["policy", "--output", link_path])
                self.assertEqual(rc_link, 1)
                self.assertIn("symbolic link", err_link.getvalue().lower())
                with open(victim_path, encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), "DO-NOT-OVERWRITE\n")

            # Parent directory symlink -> refused with exit code 1, victim dir untouched
            victim_dir = os.path.join(tmpdir, "policy-victim-dir")
            os.mkdir(victim_dir, 0o700)
            parent_link = os.path.join(tmpdir, "policy-parent-link")
            if _try_symlink(victim_dir, parent_link):
                err_plink = io.StringIO()
                with redirect_stderr(err_plink):
                    rc_plink = aws_clarity_cli.main(["policy", "--output", os.path.join(parent_link, "policy.json")])
                self.assertEqual(rc_plink, 1)
                self.assertIn("symbolic link", err_plink.getvalue().lower())
                self.assertEqual(os.listdir(victim_dir), [])

    def test_cmd_scan_preflight_refuses_symlink_and_parent_symlink_before_any_aws_call(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            victim_path = os.path.join(tmpdir, "scan-victim.txt")
            with open(victim_path, "w", encoding="utf-8") as fh:
                fh.write("SAFE-VICTIM\n")
            link_path = os.path.join(tmpdir, "scan-link.json")
            if not _try_symlink(victim_path, link_path):
                self.skipTest("Symlink creation is not permitted in this environment")

            err_buf = io.StringIO()
            with patch("aws_clarity_cli.create_local_session") as mock_sess, \
                 patch("aws_clarity_cli.run_local_scan") as mock_scan, \
                 redirect_stderr(err_buf):
                rc = aws_clarity_cli.main(["scan", "--yes", "--output", link_path])

            self.assertEqual(rc, 1)
            self.assertIn("symbolic link", err_buf.getvalue().lower())
            mock_sess.assert_not_called()
            mock_scan.assert_not_called()
            with open(victim_path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "SAFE-VICTIM\n")

            # Parent directory symlink also fails fast in preflight before any AWS call
            victim_dir = os.path.join(tmpdir, "scan-victim-dir")
            os.mkdir(victim_dir, 0o700)
            parent_link = os.path.join(tmpdir, "scan-parent-link")
            if _try_symlink(victim_dir, parent_link):
                err_parent = io.StringIO()
                with patch("aws_clarity_cli.create_local_session") as mock_sess2, \
                     patch("aws_clarity_cli.run_local_scan") as mock_scan2, \
                     redirect_stderr(err_parent):
                    rc_parent = aws_clarity_cli.main(
                        ["scan", "--yes", "--output", os.path.join(parent_link, "sub", "report.json")]
                    )
                self.assertEqual(rc_parent, 1)
                self.assertIn("symbolic link", err_parent.getvalue().lower())
                mock_sess2.assert_not_called()
                mock_scan2.assert_not_called()
                self.assertEqual(os.listdir(victim_dir), [])

    def test_cmd_scan_handles_permission_denied_cleanly_without_traceback(self):
        fake_session = MagicMock()
        fake_report = {
            "schema_version": "aws-clarity-report/v1",
            "status": "COMPLETE",
            "account_id": "123456789012",
            "caller_arn": "arn:aws:sts::123456789012:assumed-role/ReadOnly/alice",
            "regions": ["us-east-1"],
            "summary": {"total_resources": 0},
            "coverage": {"status": "COMPLETE", "services_skipped_optional": ["S3"], "failures": []},
            "resources": {},
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "report.json")
            err_buf = io.StringIO()
            with patch("aws_clarity_cli.create_local_session", return_value=fake_session), \
                 patch("aws_clarity_cli.verify_identity", return_value={"account_id": "123456789012", "caller_arn": fake_report["caller_arn"]}), \
                 patch("aws_clarity_cli.run_local_scan", return_value=fake_report), \
                 patch("aws_clarity_cli._write_secure_json", side_effect=PermissionError("Permission denied writing report")), \
                 redirect_stderr(err_buf):
                rc = aws_clarity_cli.main(["scan", "--yes", "--output", out_path])

            self.assertEqual(rc, 1)
            self.assertIn("Failed to write local report safely", err_buf.getvalue())
            self.assertIn("Permission denied", err_buf.getvalue())

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0, "Non-root POSIX permission test")
    def test_readonly_parent_directory_fails_cleanly_with_permission_error(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ro_dir = os.path.join(tmpdir, "readonly-dir")
            os.mkdir(ro_dir, 0o500)
            try:
                out_path = os.path.join(ro_dir, "report.json")
                with self.assertRaises(PermissionError):
                    aws_clarity_cli._write_secure_json(out_path, {"ok": True})
            finally:
                os.chmod(ro_dir, 0o700)


if __name__ == "__main__":
    unittest.main()
