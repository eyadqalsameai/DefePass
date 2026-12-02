"""
DefePass - Unit Tests for Unified CLI
Module: tests/test_main_cli.py

Verifies:
- Argument parser configuration and mutual exclusivity.
- Unified --audit flag auto-detecting Linux vs Windows.
- Strict CLI validation rules (exit code 2):
  * -i without -u
  * -u without -i
  * -i combined with explicit -p/-w
  * -o combined with --gui
  * --limit <= 0
  * Non-HTTPS URL
- Output formatting options and aliases.
"""

from io import StringIO
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import main as main_module
from main import (
    _VENV_PROBE_CMD,
    _create_venv_resilient,
    _run_pip_install,
    build_argument_parser,
    main,
    maybe_reexec_in_venv,
)


class TestMainCLI(unittest.TestCase):
    """Test suite for main CLI arguments and strict validation rules."""

    def setUp(self) -> None:
        self.parser = build_argument_parser()

    def test_mode_flags_mutual_exclusion(self) -> None:
        """Verify that mode flags cannot be combined."""
        with self.assertRaises(SystemExit):
            self.parser.parse_args(["--audit", "--gui"])

        with self.assertRaises(SystemExit):
            self.parser.parse_args(["--audit-linux", "--audit-windows"])

        with self.assertRaises(SystemExit):
            self.parser.parse_args([])

    def test_valid_mode_flags_parse(self) -> None:
        """Verify individual mode flags parse properly."""
        args_audit = self.parser.parse_args(["--audit"])
        self.assertTrue(args_audit.audit)

        args_gui = self.parser.parse_args(["--gui"])
        self.assertTrue(args_gui.gui)

        args_linux = self.parser.parse_args(["--audit-linux"])
        self.assertTrue(args_linux.audit_linux)

        args_windows = self.parser.parse_args(["--audit-windows"])
        self.assertTrue(args_windows.audit_windows)

    def test_aliases_and_options(self) -> None:
        """Verify -p is alias for -w, --limit, --format, and -o."""
        args = self.parser.parse_args([
            "--audit",
            "-p", "custom.txt",
            "-o", "out.csv",
            "--format", "csv",
            "--limit", "100",
        ])
        self.assertEqual(args.wordlist, "custom.txt")
        self.assertEqual(args.output, "out.csv")
        self.assertEqual(args.format, "csv")
        self.assertEqual(args.limit, 100)

    def test_validation_online_without_url(self) -> None:
        """Verify -i without -u raises parser error (exit code 2)."""
        with patch("sys.argv", ["main.py", "--audit", "-i"]):
            with self.assertRaises(SystemExit) as ctx:
                main()
            self.assertEqual(ctx.exception.code, 2)

    def test_validation_url_without_online(self) -> None:
        """Verify -u without -i raises parser error (exit code 2)."""
        with patch("sys.argv", ["main.py", "--audit", "-u", "https://example.com/list.txt"]):
            with self.assertRaises(SystemExit) as ctx:
                main()
            self.assertEqual(ctx.exception.code, 2)

    def test_validation_online_combined_with_explicit_local_path(self) -> None:
        """Verify -i combined with explicit -p/-w raises parser error (exit code 2)."""
        with patch("sys.argv", ["main.py", "--audit", "-i", "-u", "https://example.com/list.txt", "-p", "local.txt"]):
            with self.assertRaises(SystemExit) as ctx:
                main()
            self.assertEqual(ctx.exception.code, 2)

    def test_validation_output_combined_with_gui(self) -> None:
        """Verify -o combined with --gui is rejected to enforce GUI Zero-Logging policy."""
        with patch("sys.argv", ["main.py", "--gui", "-o", "report.txt"]):
            with self.assertRaises(SystemExit) as ctx:
                main()
            self.assertEqual(ctx.exception.code, 2)

    def test_validation_limit_non_positive(self) -> None:
        """Verify --limit <= 0 raises parser error (exit code 2)."""
        with patch("sys.argv", ["main.py", "--audit", "--limit", "0"]):
            with self.assertRaises(SystemExit) as ctx:
                main()
            self.assertEqual(ctx.exception.code, 2)

        with patch("sys.argv", ["main.py", "--audit", "--limit", "-10"]):
            with self.assertRaises(SystemExit) as ctx:
                main()
            self.assertEqual(ctx.exception.code, 2)

    def test_validation_insecure_url_scheme(self) -> None:
        """Verify non-https URL raises parser error (exit code 2)."""
        with patch("sys.argv", ["main.py", "--audit", "-i", "-u", "http://insecure.com/list.txt"]):
            with self.assertRaises(SystemExit) as ctx:
                main()
            self.assertEqual(ctx.exception.code, 2)

    @patch("platform.system", return_value="Linux")
    @patch("linux_auditor.LinuxShadowAuditor.audit_accounts", return_value=[])
    def test_auto_audit_routes_to_linux_on_linux_os(self, mock_audit, mock_sys) -> None:
        """Verify --audit triggers LinuxShadowAuditor when platform is Linux."""
        with patch("sys.argv", ["main.py", "--audit"]):
            with patch("sys.stdout", new_callable=StringIO) as mock_out:
                exit_code = main()
                self.assertEqual(exit_code, 0)
                mock_audit.assert_called_once()
                self.assertIn("DefePass", mock_out.getvalue())

    @patch("platform.system", return_value="Windows")
    @patch("windows_auditor.WindowsSamAuditor.audit_accounts", return_value=[])
    def test_auto_audit_routes_to_windows_on_windows_os(self, mock_audit, mock_sys) -> None:
        """Verify --audit triggers WindowsSamAuditor when platform is Windows."""
        with patch("sys.argv", ["main.py", "--audit"]):
            with patch("sys.stdout", new_callable=StringIO) as mock_out:
                exit_code = main()
                self.assertEqual(exit_code, 0)
                mock_audit.assert_called_once()
                self.assertIn("DefePass", mock_out.getvalue())

    @patch("gui_checker.launch_gui")
    def test_gui_flag_routes_to_launch_gui(self, mock_launch) -> None:
        """Verify --gui invokes launch_gui with configured source."""
        with patch("sys.argv", ["main.py", "--gui", "-w", "wordlist.txt"]):
            with patch("sys.stdout", new_callable=StringIO):
                exit_code = main()
                self.assertEqual(exit_code, 0)
                mock_launch.assert_called_once()
                source_cfg = mock_launch.call_args[1].get("source_config")
                self.assertIsNotNone(source_cfg)
                self.assertEqual(source_cfg.filepath, "wordlist.txt")

    @patch("subprocess.run")
    @patch("sys.exit")
    def test_maybe_reexec_in_venv_when_already_in_venv(self, mock_exit, mock_run) -> None:
        """Verify maybe_reexec_in_venv does nothing when already running in a virtual environment."""
        # 1. Active virtual environment (prefix != base_prefix)
        with patch("sys.prefix", "/home/user/DefePass/.venv"), patch("sys.base_prefix", "/usr"):
            result = maybe_reexec_in_venv()
            self.assertFalse(result)
            mock_run.assert_not_called()
            mock_exit.assert_not_called()

        # 2. Guard environment variable is active
        with patch("sys.prefix", "/usr"), patch("sys.base_prefix", "/usr"), patch.dict("os.environ", {"DEFEPASS_VENV_ACTIVE": "1"}):
            result = maybe_reexec_in_venv()
            self.assertFalse(result)
            mock_run.assert_not_called()
            mock_exit.assert_not_called()

    @patch("subprocess.run")
    @patch("sys.exit")
    def test_maybe_reexec_in_venv_triggers_when_outside_venv(self, mock_exit, mock_run) -> None:
        """
        Verify maybe_reexec_in_venv runs the deep submodule probe inside existing complete .venv,
        skips pip install, and immediately re-execs via subprocess.run.
        """
        mock_proc = MagicMock()
        mock_proc.returncode = 0
        mock_run.return_value = mock_proc

        dummy_sys_exe = "C:\\Python315\\python.exe" if sys.platform == "win32" else "/usr/bin/python3"
        clean_env = {k: v for k, v in os.environ.items() if k != "DEFEPASS_VENV_ACTIVE"}

        with patch("sys.prefix", "/usr"), patch("sys.base_prefix", "/usr"), \
             patch("sys.executable", dummy_sys_exe), \
             patch.dict("os.environ", clean_env, clear=True), \
             patch("sys.argv", ["main.py", "--audit", "-v"]):

            maybe_reexec_in_venv()
            # 1. Deep dependency probe + 2. Re-exec inside .venv (no pip install)
            self.assertEqual(mock_run.call_count, 2)

            probe_cmd = mock_run.call_args_list[0][0][0]
            self.assertEqual(probe_cmd[1:3], ["-c", _VENV_PROBE_CMD])
            self.assertIn("Crypto.Hash.MD4", probe_cmd[2])
            self.assertIn("impacket.examples.secretsdump", probe_cmd[2])
            self.assertIn("certifi", probe_cmd[2])
            self.assertEqual(mock_run.call_args_list[0][1]["stdout"], subprocess.DEVNULL)
            self.assertEqual(mock_run.call_args_list[0][1]["stderr"], subprocess.DEVNULL)

            reexec_cmd = mock_run.call_args_list[1][0][0]
            reexec_kwargs = mock_run.call_args_list[1][1]
            self.assertTrue(reexec_cmd[0].endswith("python.exe") or reexec_cmd[0].endswith("python"))
            self.assertTrue(reexec_cmd[1].endswith("main.py"))
            self.assertEqual(reexec_cmd[2:], ["--audit", "-v"])
            self.assertEqual(reexec_kwargs["env"].get("DEFEPASS_VENV_ACTIVE"), "1")
            mock_exit.assert_called_once_with(0)

    @patch("subprocess.run")
    @patch("sys.exit")
    @patch("pathlib.Path.is_file", return_value=False)
    def test_maybe_reexec_in_venv_when_venv_missing(self, mock_is_file, mock_exit, mock_run) -> None:
        """Verify maybe_reexec_in_venv does nothing if both .venv and requirements.txt are missing."""
        clean_env = {k: v for k, v in os.environ.items() if k != "DEFEPASS_VENV_ACTIVE"}
        with patch("sys.prefix", "/usr"), patch("sys.base_prefix", "/usr"), patch.dict("os.environ", clean_env, clear=True):
            result = maybe_reexec_in_venv()
            self.assertFalse(result)
            mock_run.assert_not_called()
            mock_exit.assert_not_called()

    @patch("subprocess.run")
    def test_create_venv_resilient_without_pip_fallback(self, mock_run) -> None:
        """Verify _create_venv_resilient cleans partial .venv and falls back to --without-pip."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            venv_dir = Path(tmp_dir) / ".venv"
            venv_dir.mkdir()
            (venv_dir / "partial.txt").write_text("leftover", encoding="utf-8")

            calls = []

            def fake_run(cmd, **kwargs):
                calls.append(cmd)
                if "--without-pip" not in cmd:
                    raise subprocess.CalledProcessError(returncode=1, cmd=cmd)
                return MagicMock(returncode=0)

            mock_run.side_effect = fake_run
            _create_venv_resilient(venv_dir)

            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0], [sys.executable, "-m", "venv", str(venv_dir)])
            self.assertEqual(calls[1], [sys.executable, "-m", "venv", "--without-pip", str(venv_dir)])
            self.assertFalse((venv_dir / "partial.txt").exists())

    @patch("subprocess.run")
    def test_run_pip_install_host_python_fallback(self, mock_run) -> None:
        """Verify _run_pip_install falls back to host 'pip --python' when venv has no pip."""
        fake_venv_py = Path("/tmp/.venv/bin/python")

        def fake_run(cmd, **kwargs):
            proc = MagicMock()
            if cmd[-2:] == ["pip", "--version"]:
                proc.returncode = 1
            else:
                proc.returncode = 0
            return proc

        mock_run.side_effect = fake_run
        _run_pip_install(fake_venv_py, ["-r", "requirements.txt"])

        self.assertEqual(mock_run.call_count, 2)
        self.assertEqual(mock_run.call_args_list[0][0][0], [str(fake_venv_py), "-m", "pip", "--version"])
        self.assertEqual(
            mock_run.call_args_list[1][0][0],
            [sys.executable, "-m", "pip", "--python", str(fake_venv_py), "install", "-r", "requirements.txt"],
        )

    @patch("subprocess.run")
    @patch("sys.exit")
    def test_maybe_reexec_in_venv_auto_creates_venv_and_installs_deps(self, mock_exit, mock_run) -> None:
        """
        Verify maybe_reexec_in_venv creates .venv, installs requirements.txt via smart pip,
        runs the deep import probe, and re-execs inside .venv when .venv is initially missing.
        """
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = Path(tmp_dir)
            fake_main = tmp_root / "main.py"
            fake_main.write_text("# fake", encoding="utf-8")
            fake_req = tmp_root / "requirements.txt"
            fake_req.write_text("pycryptodome>=3.20.0\n", encoding="utf-8")

            is_win = (sys.platform == "win32") or (os.name == "nt")
            expected_py = (
                tmp_root / ".venv" / "Scripts" / "python.exe"
                if is_win
                else tmp_root / ".venv" / "bin" / "python"
            )

            def fake_subprocess_run(cmd, **kwargs):
                if "-m" in cmd and "venv" in cmd:
                    expected_py.parent.mkdir(parents=True, exist_ok=True)
                    expected_py.write_text("fake_python", encoding="utf-8")
                proc = MagicMock()
                proc.returncode = 0
                return proc

            mock_run.side_effect = fake_subprocess_run
            dummy_sys_exe = "C:\\Python315\\python.exe" if is_win else "/usr/bin/python3"
            clean_env = {k: v for k, v in os.environ.items() if k != "DEFEPASS_VENV_ACTIVE"}

            with patch.object(main_module, "__file__", str(fake_main)), \
                 patch("sys.prefix", "/usr"), patch("sys.base_prefix", "/usr"), \
                 patch("sys.executable", dummy_sys_exe), \
                 patch.dict("os.environ", clean_env, clear=True), \
                 patch("sys.argv", ["main.py", "--audit"]), \
                 patch("sys.stdout", new_callable=StringIO) as mock_out:
                maybe_reexec_in_venv()

            self.assertIn("First-time setup", mock_out.getvalue())
            self.assertIn("requirements.txt", mock_out.getvalue())

            # 1. venv create, 2. pip --version, 3. pip install, 4. deep probe, 5. re-exec
            self.assertEqual(mock_run.call_count, 5)
            self.assertEqual(mock_run.call_args_list[0][0][0], [dummy_sys_exe, "-m", "venv", str(tmp_root / ".venv")])
            self.assertEqual(mock_run.call_args_list[1][0][0], [str(expected_py), "-m", "pip", "--version"])
            self.assertEqual(mock_run.call_args_list[2][0][0], [str(expected_py), "-m", "pip", "install", "-r", str(fake_req)])
            self.assertEqual(mock_run.call_args_list[3][0][0], [str(expected_py), "-c", _VENV_PROBE_CMD])
            self.assertEqual(mock_run.call_args_list[4][0][0], [str(expected_py), str(fake_main.resolve()), "--audit"])
            mock_exit.assert_called_once_with(0)

    @patch("subprocess.run")
    @patch("sys.exit")
    def test_maybe_reexec_in_venv_recreates_broken_venv_python(self, mock_exit, mock_run) -> None:
        """Verify existing .venv whose Python fails 'import sys' is deleted and recreated cleanly."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = Path(tmp_dir)
            fake_main = tmp_root / "main.py"
            fake_main.write_text("# fake", encoding="utf-8")
            fake_req = tmp_root / "requirements.txt"
            fake_req.write_text("pycryptodome>=3.20.0\n", encoding="utf-8")

            is_win = (sys.platform == "win32") or (os.name == "nt")
            expected_py = (
                tmp_root / ".venv" / "Scripts" / "python.exe"
                if is_win
                else tmp_root / ".venv" / "bin" / "python"
            )
            expected_py.parent.mkdir(parents=True, exist_ok=True)
            expected_py.write_text("corrupted_python", encoding="utf-8")
            marker_file = tmp_root / ".venv" / "stale_marker.txt"
            marker_file.write_text("stale", encoding="utf-8")

            recreated = [False]

            def fake_subprocess_run(cmd, **kwargs):
                proc = MagicMock()
                if "-m" in cmd and "venv" in cmd:
                    recreated[0] = True
                    expected_py.parent.mkdir(parents=True, exist_ok=True)
                    expected_py.write_text("fresh_python", encoding="utf-8")
                    proc.returncode = 0
                elif "-c" in cmd:
                    # Before recreation, both deep probe and 'import sys' fail
                    proc.returncode = 0 if recreated[0] else 1
                else:
                    proc.returncode = 0
                return proc

            mock_run.side_effect = fake_subprocess_run
            dummy_sys_exe = "C:\\Python315\\python.exe" if is_win else "/usr/bin/python3"
            clean_env = {k: v for k, v in os.environ.items() if k != "DEFEPASS_VENV_ACTIVE"}

            with patch.object(main_module, "__file__", str(fake_main)), \
                 patch("sys.prefix", "/usr"), patch("sys.base_prefix", "/usr"), \
                 patch("sys.executable", dummy_sys_exe), \
                 patch.dict("os.environ", clean_env, clear=True), \
                 patch("sys.argv", ["main.py", "--audit"]), \
                 patch("sys.stdout", new_callable=StringIO) as mock_out:
                maybe_reexec_in_venv()

            self.assertTrue(recreated[0])
            self.assertFalse(marker_file.exists())
            self.assertIn("First-time setup", mock_out.getvalue())
            mock_exit.assert_called_once_with(0)

    @patch("subprocess.run")
    @patch("sys.exit")
    def test_maybe_reexec_in_venv_two_stage_force_reinstall_recovery(self, mock_exit, mock_run) -> None:
        """
        Verify two-stage repair: if normal pip install succeeds because .dist-info remains
        but deep submodule probe STILL fails, forces '--force-reinstall --no-cache-dir',
        re-probes, and re-execs cleanly.
        """
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = Path(tmp_dir)
            fake_main = tmp_root / "main.py"
            fake_main.write_text("# fake", encoding="utf-8")
            fake_req = tmp_root / "requirements.txt"
            fake_req.write_text("pycryptodome>=3.20.0\n", encoding="utf-8")

            is_win = (sys.platform == "win32") or (os.name == "nt")
            expected_py = (
                tmp_root / ".venv" / "Scripts" / "python.exe"
                if is_win
                else tmp_root / ".venv" / "bin" / "python"
            )
            expected_py.parent.mkdir(parents=True, exist_ok=True)
            expected_py.write_text("fake_python", encoding="utf-8")

            forced_done = [False]

            def fake_subprocess_run(cmd, **kwargs):
                proc = MagicMock()
                if cmd[-2:] == ["-c", _VENV_PROBE_CMD]:
                    # Deep probe fails until --force-reinstall completes
                    proc.returncode = 0 if forced_done[0] else 1
                elif cmd[-2:] == ["-c", "import sys"]:
                    proc.returncode = 0
                elif "--force-reinstall" in cmd and "--no-cache-dir" in cmd:
                    forced_done[0] = True
                    proc.returncode = 0
                else:
                    proc.returncode = 0
                return proc

            mock_run.side_effect = fake_subprocess_run
            dummy_sys_exe = "C:\\Python315\\python.exe" if is_win else "/usr/bin/python3"
            clean_env = {k: v for k, v in os.environ.items() if k != "DEFEPASS_VENV_ACTIVE"}

            with patch.object(main_module, "__file__", str(fake_main)), \
                 patch("sys.prefix", "/usr"), patch("sys.base_prefix", "/usr"), \
                 patch("sys.executable", dummy_sys_exe), \
                 patch.dict("os.environ", clean_env, clear=True), \
                 patch("sys.argv", ["main.py", "--audit"]), \
                 patch("sys.stdout", new_callable=StringIO) as mock_out:
                maybe_reexec_in_venv()

            out_txt = mock_out.getvalue()
            self.assertIn("Incomplete or missing .venv dependencies detected", out_txt)
            self.assertIn("Corrupted package files detected: forcing clean reinstall", out_txt)

            # Verify --force-reinstall --no-cache-dir was invoked
            cmds = [call[0][0] for call in mock_run.call_args_list]
            self.assertTrue(
                any("--force-reinstall" in c and "--no-cache-dir" in c for c in cmds),
                "Expected forced clean reinstall invocation!",
            )
            self.assertEqual(cmds[-1], [str(expected_py), str(fake_main.resolve()), "--audit"])
            mock_exit.assert_called_once_with(0)

    @patch("subprocess.run")
    @patch("sys.exit")
    def test_maybe_reexec_in_venv_exits_if_post_install_probe_fails(self, mock_exit, mock_run) -> None:
        """Verify clear troubleshooting guidance (connectivity & Windows Defender) and exit if probe still fails."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = Path(tmp_dir)
            fake_main = tmp_root / "main.py"
            fake_main.write_text("# fake", encoding="utf-8")
            fake_req = tmp_root / "requirements.txt"
            fake_req.write_text("pycryptodome>=3.20.0\n", encoding="utf-8")

            is_win = (sys.platform == "win32") or (os.name == "nt")
            expected_py = (
                tmp_root / ".venv" / "Scripts" / "python.exe"
                if is_win
                else tmp_root / ".venv" / "bin" / "python"
            )
            expected_py.parent.mkdir(parents=True, exist_ok=True)
            expected_py.write_text("fake_python", encoding="utf-8")

            def fake_subprocess_run(cmd, **kwargs):
                proc = MagicMock()
                if cmd[-2:] == ["-c", _VENV_PROBE_CMD]:
                    proc.returncode = 1
                else:
                    proc.returncode = 0
                return proc

            mock_run.side_effect = fake_subprocess_run
            dummy_sys_exe = "C:\\Python315\\python.exe" if is_win else "/usr/bin/python3"
            clean_env = {k: v for k, v in os.environ.items() if k != "DEFEPASS_VENV_ACTIVE"}

            with patch.object(main_module, "__file__", str(fake_main)), \
                 patch("sys.prefix", "/usr"), patch("sys.base_prefix", "/usr"), \
                 patch("sys.executable", dummy_sys_exe), \
                 patch.dict("os.environ", clean_env, clear=True), \
                 patch("sys.stdout", new_callable=StringIO), \
                 patch("sys.stderr", new_callable=StringIO) as mock_err:
                result = maybe_reexec_in_venv()

            self.assertFalse(result)
            err_txt = mock_err.getvalue()
            self.assertIn("Setup Error", err_txt)
            self.assertIn("internet connectivity", err_txt)
            self.assertIn("Windows Defender", err_txt)
            mock_exit.assert_called_once_with(1)

    @patch("subprocess.run")
    @patch("sys.exit")
    def test_maybe_reexec_in_venv_handles_setup_failure(self, mock_exit, mock_run) -> None:
        """Verify CalledProcessError during .venv setup prints helpful error and exits."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = Path(tmp_dir)
            fake_main = tmp_root / "main.py"
            fake_main.write_text("# fake", encoding="utf-8")
            fake_req = tmp_root / "requirements.txt"
            fake_req.write_text("pycryptodome>=3.20.0\n", encoding="utf-8")

            mock_run.side_effect = subprocess.CalledProcessError(returncode=1, cmd=["venv"])
            clean_env = {k: v for k, v in os.environ.items() if k != "DEFEPASS_VENV_ACTIVE"}

            with patch.object(main_module, "__file__", str(fake_main)), \
                 patch("sys.prefix", "/usr"), patch("sys.base_prefix", "/usr"), \
                 patch.dict("os.environ", clean_env, clear=True), \
                 patch("sys.stdout", new_callable=StringIO), \
                 patch("sys.stderr", new_callable=StringIO) as mock_err:
                result = maybe_reexec_in_venv()

            self.assertFalse(result)
            err_txt = mock_err.getvalue()
            self.assertIn("Setup Error", err_txt)
            self.assertIn("Windows Defender", err_txt)
            mock_exit.assert_called_once_with(1)


if __name__ == "__main__":
    unittest.main()
