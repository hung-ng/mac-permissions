import os
import pathlib
import subprocess
import sys
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
BUILD_DIR = pathlib.Path(os.environ.get("MAC_PERMISSIONS_BUILD_DIR", ROOT / "build"))


class PrivateFiles(unittest.TestCase):
    def test_named_pipe_is_rejected_without_waiting_for_a_writer(self):
        with tempfile.TemporaryDirectory(prefix="mac-permissions-private-file-") as temp:
            credential = str(pathlib.Path(temp) / "owner.token")
            os.mkfifo(credential, 0o600)
            commands = [
                ("CLI token", [sys.executable, str(ROOT / "client/mpctl.py"), "--token-file", credential, "status"],
                 69, "Credential must be a regular file"),
                ("helper token", [str(BUILD_DIR / "Mac Permissions Helper.app/Contents/MacOS/MacPermissionsHelper"),
                                  "--headless", "--state-dir", temp],
                 1, "Credential must be a private regular file"),
                ("controller profile", [str(BUILD_DIR / "Mac Permissions.app/Contents/MacOS/Controller"),
                                        "--check", "--profile", credential],
                 1, "Connection files must belong to you"),
            ]
            for name, command, exit_code, message in commands:
                with self.subTest(file=name):
                    result = subprocess.run(command, capture_output=True, text=True, timeout=4)
                    self.assertEqual(exit_code, result.returncode, result.stderr)
                    self.assertIn(message, result.stderr)
