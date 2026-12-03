import base64
import hashlib
import importlib.util
import io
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

    def test_export_keeps_the_token_the_helper_authenticated(self):
        authenticated_token = "a" * 64
        helper_hash = "b" * 64
        state = self.folder / "state"
        state.mkdir(mode=0o700)
        token_path = state / "owner.token"
        replacement = state / "new.token"
        prepare_connection.private_write(token_path, authenticated_token.encode())
        prepare_connection.private_write(replacement, b"c" * 64)
        routes = []

        def helper_response(_opener, request, *, timeout):
            self.assertEqual(request.get_method(), "GET")
            self.assertEqual(request.get_header("Authorization"), "Bearer " + authenticated_token)
            routes.append(request.selector)
            if request.selector == "/v1/status":
                return io.BytesIO(json.dumps({"helper": {"sha256": helper_hash}}).encode())
            self.assertEqual(request.selector, "/v1/requests?limit=1")
            replacement.replace(token_path)
            return io.BytesIO(b'{"requests":[]}')

        with mock.patch("urllib.request.OpenerDirector.open", autospec=True, side_effect=helper_response):
            _, profile, _ = prepare_connection.prepare(*self.arguments)
        connection = json.loads(profile.read_bytes())
        self.assertEqual(routes, ["/v1/status", "/v1/requests?limit=1"])
        self.assertEqual(connection["ownerToken"], authenticated_token)
        self.assertEqual(connection["helperSHA256"], helper_hash)

    def test_interrupted_generation_leaves_no_export(self):
        with mock.patch.object(prepare_connection.subprocess, "run", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.export()
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_export_preserves_a_destination_created_during_generation(self):
        publish = prepare_connection.publish_export

        def create_destination(staging, output):
            output.mkdir()
            self.destination_inode = output.stat().st_ino
            publish(staging, output)

        with mock.patch.object(prepare_connection, "publish_export", side_effect=create_destination):
            with self.assertRaises(FileExistsError):
                self.export()
        self.assertEqual(self.destination_inode, self.output.stat().st_ino)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(list(self.folder.iterdir()), [self.output])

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

    def test_refresh_replaces_only_the_helper_identity_and_token(self):
        config, profile, certificate_sha = self.export()
        old_profile = json.loads(profile.read_bytes())
        bridge_files = {path: hashlib.sha256(path.read_bytes()).hexdigest()
                        for path in self.output.iterdir() if path != profile}
        with mock.patch.object(prepare_connection, "authenticated_helper", return_value=("c" * 64, "d" * 64)) as authenticate:
            paths = prepare_connection.refresh_profile(self.output, self.arguments[1])
        authenticate.assert_called_once_with(self.arguments[1], self.arguments[-1])
        self.assertEqual((config, profile, certificate_sha), paths)
        self.assertEqual(dict(old_profile, helperSHA256="c" * 64, ownerToken="d" * 64), json.loads(profile.read_bytes()))
        self.assertEqual(0o600, stat.S_IMODE(profile.stat().st_mode))
        self.assertEqual(bridge_files, {path: hashlib.sha256(path.read_bytes()).hexdigest()
                                       for path in self.output.iterdir() if path != profile})

    def test_refresh_rejects_an_expired_certificate_before_authenticating(self):
        _, profile, _ = self.export()
        original = profile.read_bytes()
        with mock.patch.object(prepare_connection.subprocess, "run", return_value=mock.Mock(returncode=1)) as certificate, \
             mock.patch.object(prepare_connection, "authenticated_helper") as authenticate:
            with self.assertRaisesRegex(ValueError, "invalid or expired"):
                prepare_connection.refresh_profile(self.output, self.arguments[1])
        certificate.assert_called_once()
        authenticate.assert_not_called()
        self.assertEqual(original, profile.read_bytes())

    def test_refresh_rejects_inconsistent_bridge_settings(self):
        config, profile, _ = self.export()
        original = profile.read_bytes()
        bridge = json.loads(config.read_bytes())
        other_config, _, _ = prepare_connection.prepare(self.folder / "other", *self.arguments[1:],
                                                        helper_sha="b" * 64, owner_token="a" * 64)
        other_bridge = json.loads(other_config.read_bytes())
        cases = (
            (dict(hosts=["localhost"]), "bridge and profile disagree"),
            (dict(identityPath=str(self.folder / "missing.p12")), "Cannot read the existing bridge TLS identity"),
            (dict(identityPassword="incorrect"), "Cannot read the existing bridge TLS identity"),
            (dict(identityPath=other_bridge["identityPath"], identityPassword=other_bridge["identityPassword"]),
             "bridge and profile disagree"),
        )
        for settings, error in cases:
            with self.subTest(error=error), mock.patch.object(prepare_connection, "authenticated_helper") as authenticate:
                config.write_text(json.dumps(dict(bridge, **settings)))
                with self.assertRaisesRegex(ValueError, error):
                    prepare_connection.refresh_profile(self.output, self.arguments[1])
                authenticate.assert_not_called()
                self.assertEqual(original, profile.read_bytes())

    def test_refresh_write_failure_preserves_the_existing_profile(self):
        _, profile, _ = self.export()
        original = profile.read_bytes()
        existing_paths = set(self.output.iterdir())
        write = prepare_connection.private_write

        def fail_before_publish(path, data):
            write(path, data)
            raise OSError("Profile write failed")

        with mock.patch.object(prepare_connection, "authenticated_helper", return_value=("c" * 64, "d" * 64)), \
             mock.patch.object(prepare_connection, "private_write", side_effect=fail_before_publish):
            with self.assertRaisesRegex(OSError, "Profile write failed"):
                prepare_connection.refresh_profile(self.output, self.arguments[1])
        self.assertEqual(original, profile.read_bytes())
        self.assertEqual(existing_paths, set(self.output.iterdir()))
