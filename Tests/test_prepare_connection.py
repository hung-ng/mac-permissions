import base64
import hashlib
import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("prepare_connection", ROOT / "scripts/prepare-connection.py")
prepare_connection = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prepare_connection)


class PrepareConnection(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = pathlib.Path(temp.name)
        self.output = self.folder / "connection"
        self.arguments = (self.output, self.folder / "state", "127.0.0.1", [], "Test mini", 43189, 43187)

    def export(self):
        return prepare_connection.prepare(*self.arguments, helper_sha="b" * 64, owner_token="a" * 64)

    def test_no_export_directory_when_helper_is_unavailable(self):
        with mock.patch.object(prepare_connection, "Client", side_effect=RuntimeError("Helper unavailable")):
            with self.assertRaisesRegex(RuntimeError, "Helper unavailable"):
                prepare_connection.prepare(*self.arguments)
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_interrupted_generation_leaves_no_export(self):
        with mock.patch.object(prepare_connection.subprocess, "run", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.export()
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_retry_after_profile_write_failure_publishes_complete_private_export(self):
        private_write = prepare_connection.private_write

        def fail_after_profile_write(path, data):
            private_write(path, data)
            if path.suffix == ".macpermissions":
                self.assertFalse(self.output.exists())
                raise OSError("Profile write failed")

        original_umask = os.umask(0o022)
        self.addCleanup(os.umask, original_umask)
        with mock.patch.object(prepare_connection, "private_write", side_effect=fail_after_profile_write):
            with self.assertRaisesRegex(OSError, "Profile write failed"):
                self.export()
        self.assertEqual(list(self.folder.iterdir()), [])

        config, profile, fingerprint = self.export()
        self.assertEqual(os.umask(0o022), 0o022)
        self.assertEqual(list(self.folder.iterdir()), [self.output])
        self.assertEqual(config, self.output / "bridge.json")
        self.assertEqual(profile, self.output / "Mini Connection.macpermissions")
        bridge = json.loads(config.read_bytes())
        connection = json.loads(profile.read_bytes())
        identity = self.output / "identity.p12"
        der = self.output / "server.der"
        pem = self.output / "server.pem"
        files = {config, profile, identity, der, pem}
        self.assertEqual(set(self.output.iterdir()), files)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o700)
        for path in files:
            with self.subTest(path=path.name):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(bridge["identityPath"], str(identity))
        self.assertEqual(connection["profileID"], bridge["profileID"])
        self.assertEqual(connection["ownerToken"], "a" * 64)
        self.assertEqual(connection["helperSHA256"], "b" * 64)
        self.assertEqual(base64.b64decode(connection["certificateDER"]), der.read_bytes())
        self.assertEqual(fingerprint, hashlib.sha256(der.read_bytes()).hexdigest())
        self.assertEqual(connection["certificateSHA256"], fingerprint)
        check = subprocess.run(
            ["/usr/bin/openssl", "pkcs12", "-in", str(identity), "-nokeys", "-clcerts", "-passin", "stdin"],
            input=bridge["identityPassword"].encode() + b"\n", capture_output=True, check=True, timeout=10,
        )
        self.assertIn(pem.read_bytes(), check.stdout)

        before = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in files}
        with self.assertRaisesRegex(ValueError, "connection already exists"):
            self.export()
        self.assertEqual({path: hashlib.sha256(path.read_bytes()).hexdigest() for path in files}, before)
