import os
import pathlib
import subprocess
import sys
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
BUILD_DIR = pathlib.Path(os.environ.get("MAC_PERMISSIONS_BUILD_DIR", ROOT / "build"))


class PrivateFiles(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="mac-permissions-private-file-")
        self.addCleanup(folder.cleanup)
        self.state = pathlib.Path(folder.name)
        self.credential = self.state / "owner.token"
        os.mkfifo(self.credential, 0o600)

    def verify_rejection(self, command, exit_code, message):
        result = subprocess.run(command, capture_output=True, text=True, timeout=4)
        self.assertEqual(exit_code, result.returncode, result.stderr)
        self.assertIn(message, result.stderr)

    def test_cli_token_rejects_a_named_pipe(self):
        self.verify_rejection([sys.executable, str(ROOT / "client/mpctl.py"), "--token-file", self.credential, "status"],
                              69, "Credential must be a regular file")

    def test_helper_token_rejects_a_named_pipe(self):
        helper = BUILD_DIR / "Mac Permissions Helper.app/Contents/MacOS/MacPermissionsHelper"
        self.verify_rejection([helper, "--headless", "--state-dir", self.state], 1,
                              "Credential must be a private regular file")

    @unittest.skipIf(os.environ.get("MAC_PERMISSIONS_HELPER_TESTS_ONLY") == "1", "Run the full suite for native connection tests")
    def test_controller_profile_rejects_a_named_pipe(self):
        controller = BUILD_DIR / "Mac Permissions.app/Contents/MacOS/Controller"
        self.verify_rejection([controller, "--check", "--profile", self.credential], 1,
                              "Connection files must belong to you")
