import base64
import errno
import hashlib
import http.client
import http.server
import importlib.util
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
BUILD_DIR = pathlib.Path(os.environ.get("MAC_PERMISSIONS_BUILD_DIR", ROOT / "build"))
HELPER = BUILD_DIR / "Mac Permissions Helper.app/Contents/MacOS/MacPermissionsHelper"
sys.path.insert(0, str(ROOT / "client"))
from api import APIError, Client


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(callback):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        value = callback()
        if value:
            return value
        time.sleep(.03)
    raise AssertionError("Timed out")


@unittest.skipIf(os.environ.get("MAC_PERMISSIONS_HELPER_TESTS_ONLY") == "1", "Run the full suite for native connection tests")
class NativeConnection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="mac-permissions-tls-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.folder = pathlib.Path(cls.temp.name)
        cls.state = cls.folder / "state"
        cls.helper_port, cls.bridge_port = port(), port()
        cls.log = (cls.folder / "process.log").open("wb")
        cls.addClassCleanup(cls.log.close)
        cls.helper_command = [str(HELPER), "--headless", "--state-dir", str(cls.state), "--port", str(cls.helper_port)]
        cls.helper = cls.start_app(cls.helper_command)
        wait_for(lambda: (cls.state / "owner.token").exists())
        cls.owner = Client("http://127.0.0.1:" + str(cls.helper_port), str(cls.state / "owner.token"))
        def ready():
            try:
                return cls.owner.call("GET", "/v1/status")
            except APIError:
                return None
        wait_for(ready)
        spec = importlib.util.spec_from_file_location("prepare", ROOT / "scripts/prepare-connection.py")
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        cls.config, cls.profile, _ = module.prepare(cls.folder / "connection", cls.state, "127.0.0.1", [], "Test mini", cls.bridge_port, cls.helper_port)
        cls.profile_value = json.loads(cls.profile.read_text())
        value = json.loads(cls.config.read_text()); value["hosts"].append("localhost"); cls.config.write_text(json.dumps(value)); cls.config.chmod(0o600)
        cls.controller = str(BUILD_DIR / "Mac Permissions.app/Contents/MacOS/Controller")
        cls.bridge_command = [str(BUILD_DIR / "Mac Permissions Bridge.app/Contents/MacOS/Bridge"), "--headless", "--config", str(cls.config)]
        cls.bridge = cls.start_app(cls.bridge_command)
        def listening():
            try:
                with socket.create_connection(("127.0.0.1", cls.bridge_port), timeout=.2):
                    return True
            except OSError:
                return False
        wait_for(listening)

    @classmethod
    def start_app(cls, command):
        process = subprocess.Popen(command, stdout=cls.log, stderr=cls.log)
        cls.addClassCleanup(cls.stop_app, process)
        return process

    @staticmethod
    def stop_app(process):
        process.terminate()
        try:
            process.wait(6)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

    def changed_profile(self, **changes):
        value = dict(self.profile_value, **changes)
        path = self.folder / (str(time.monotonic_ns()) + ".macpermissions")
        path.write_text(json.dumps(value)); path.chmod(0o600)
        return path

    def check(self, profile=None):
        return subprocess.run([self.controller, "--check", "--profile", str(profile or self.profile)], capture_output=True, text=True, timeout=20)

    def request(self, method, path, body=None, authorization=None, host=None, origin=None, read_delay=0):
        data = b"" if body is None else json.dumps(body).encode()
        token = self.profile_value["ownerToken"] if authorization is None else authorization
        headers = [method + " " + path + " HTTP/1.1", "Host: " + (host or "127.0.0.1:" + str(self.bridge_port)),
            "Content-Length: " + str(len(data)), "Content-Type: application/json", "Connection: close"]
        if token:
            headers.append("Authorization: Bearer " + token)
        if origin:
            headers.append("Origin: " + origin)
        # Apple's bundled Python links an older TLS library. Use the system TLS 1.3 client.
        command = ["/usr/bin/openssl", "s_client", "-connect", f"127.0.0.1:{self.bridge_port}", "-tls1_3", "-quiet",
                   "-CAfile", str(self.folder / "connection/server.pem"), "-verify_return_error"]
        wire_request = "\r\n".join(headers).encode() + b"\r\n\r\n" + data
        with tempfile.TemporaryFile() as log, subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log) as client:
            deadline = threading.Timer(8, client.kill)
            deadline.start()
            try:
                client.stdin.write(wire_request)
                client.stdin.close()
                if read_delay:
                    time.sleep(read_delay)
                with http.client.HTTPResponse(types.SimpleNamespace(makefile=lambda mode: client.stdout)) as response:
                    response.begin()
                    self.assertIsNotNone(response.length)
                    return response.status, json.loads(response.read())
            except http.client.HTTPException as error:
                log.seek(0)
                self.fail(f"{error}\n{log.read().decode(errors='replace')}")
            finally:
                deadline.cancel()
                self.stop_app(client)

    def test_01_native_pinned_tls_authenticates_helper(self):
        result = self.check()
        self.assertEqual(0, result.returncode, result.stderr)
        value = json.loads(result.stdout)
        self.assertTrue(value["connected"])
        self.assertEqual(self.profile_value["helperSHA256"], value["helper"]["helper"]["sha256"])

    def test_02_no_auth_wrong_auth_origin_and_host_are_rejected(self):
        for extra, expected in [({"authorization": ""},401), ({"authorization": "0"*64},401),
                ({"origin":"https://attacker.invalid"},403), ({"host":"attacker.invalid:"+str(self.bridge_port)},403)]:
            self.assertEqual(expected, self.request("GET","/v1/status",**extra)[0])

    def test_03_real_request_fingerprint_and_role_are_enforced_over_tls(self):
        status, request = self.request("POST","/v1/requests",dict(operation="probe",path=self.temp.name))
        self.assertEqual(200,status)
        route="/v1/requests/"+request["id"]+"/approve"
        launcher=(self.state/"launcher.token").read_text().strip()
        self.assertEqual(409,self.request("POST",route,dict(fingerprint=request["fingerprint"]),authorization=launcher)[0])
        self.assertEqual(409,self.request("POST",route,dict(fingerprint="wrong"))[0])
        code,result=self.request("POST",route,dict(fingerprint=request["fingerprint"]))
        self.assertEqual(200,code);self.assertEqual("succeeded",result["state"])
        self.assertEqual(0,result["result"]["errno"])

    def test_04_wrong_certificate_is_not_trusted(self):
        spec=importlib.util.spec_from_file_location("prepare",ROOT/"scripts/prepare-connection.py")
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        _config,path,_pin=module.prepare(self.folder/"other-certificate",self.state,"127.0.0.1",[],"Other mini",self.bridge_port,self.helper_port)
        value=json.loads(path.read_text())
        changed=self.changed_profile(certificateDER=value["certificateDER"],certificateSHA256=value["certificateSHA256"])
        result=self.check(changed)
        self.assertNotEqual(0,result.returncode)
        self.assertIn("Connection failed",result.stderr)

    def test_05_wrong_helper_binary_blocks_pairing(self):
        result=self.check(self.changed_profile(helperSHA256="0"*64))
        self.assertNotEqual(0,result.returncode)
        self.assertIn("helper binary changed",result.stderr)

    def test_06_launcher_token_cannot_be_used_as_owner_profile(self):
        result=self.check(self.changed_profile(ownerToken=(self.state/"launcher.token").read_text().strip()))
        self.assertNotEqual(0,result.returncode)
        self.assertIn("Owner view unavailable",result.stderr)

    def test_07_native_ui_handles_profile_before_window_initialization(self):
        image=self.folder/"native-ui.png"
        result=subprocess.run([self.controller,"--smoke","--profile",str(self.profile),"--snapshot",str(image)],capture_output=True,text=True,timeout=15)
        self.assertEqual(0,result.returncode,result.stderr+result.stdout)
        self.assertIn('"connected":"Connected to remote helper"',result.stdout)
        self.assertEqual(b"\x89PNG\r\n\x1a\n",image.read_bytes()[:8])

    def test_08_native_client_checks_certificate_hostname(self):
        result=self.check(self.changed_profile(endpoint="https://localhost:"+str(self.bridge_port)))
        self.assertNotEqual(0,result.returncode)
        self.assertIn("Connection failed",result.stderr)

    def test_09_native_ui_approval_performs_the_real_operation(self):
        request=self.owner.call("POST","/v1/requests",dict(operation="probe",path=self.temp.name))
        result=subprocess.run([self.controller,"--smoke","--profile",str(self.profile),"--approve-test-request",request["id"]],capture_output=True,text=True,timeout=15)
        self.assertEqual(0,result.returncode,result.stderr+result.stdout)
        actual=self.owner.call("GET","/v1/requests/"+request["id"])
        self.assertEqual("succeeded",actual["state"]);self.assertEqual(0,actual["result"]["errno"])

    def test_10_headless_native_approval_performs_the_real_operation(self):
        request=self.owner.call("POST","/v1/requests",dict(operation="probe",path=self.temp.name))
        result=subprocess.run([self.controller,"--profile",str(self.profile),"--approve-test-request",request["id"]],capture_output=True,text=True,timeout=15)
        self.assertEqual(0,result.returncode,result.stderr+result.stdout)
        value=json.loads(result.stdout)
        self.assertEqual("succeeded",value["state"]);self.assertEqual(0,value["result"]["errno"])
        actual=self.owner.call("GET","/v1/requests/"+request["id"])
        self.assertEqual("succeeded",actual["state"]);self.assertEqual(0,actual["result"]["errno"])

    def test_11_headless_self_test_creates_and_approves_its_probe(self):
        result=subprocess.run([self.controller,"--self-test","--profile",str(self.profile),"--self-test-path",str(self.temp.name)],capture_output=True,text=True,timeout=20)
        self.assertEqual(0,result.returncode,result.stderr+result.stdout)
        value=json.loads(result.stdout)
        self.assertTrue(value["connected"]);self.assertEqual("succeeded",value["result"]);self.assertEqual(0,value["errno"])
        request=value["request"]
        self.assertEqual("succeeded",request["state"]);self.assertEqual(0,request["result"]["errno"])

    def test_self_test_recovers_only_a_recorded_probe_approval(self):
        traffic = []
        approval_route = None
        behavior = None
        upstream_port = self.helper_port

        class ApprovalRelay(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def relay(self):
                nonlocal approval_route
                traffic.append((self.command, self.path))
                if self.path.endswith("/approve"):
                    approval_route = self.path
                    if behavior == "pending":
                        self.send_json(503, b'{"error":"Approval response unavailable"}')
                        return
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else None
                helper = http.client.HTTPConnection("127.0.0.1", upstream_port, timeout=5)
                try:
                    helper.request(self.command, self.path, body, {
                        "Authorization": self.headers["Authorization"], "Content-Type": "application/json",
                    })
                    response = helper.getresponse()
                    status, payload = response.status, response.read()
                finally:
                    helper.close()
                if self.path.endswith("/approve") and status == 200:
                    self.close_connection = True
                    return
                if behavior == "changed helper" and approval_route and self.path == "/v1/status":
                    value = json.loads(payload)
                    value["helper"]["sha256"] = "0" * 64
                    payload = json.dumps(value).encode()
                if behavior in ("Boolean errno", "different path") and self.path + "/approve" == approval_route:
                    value = json.loads(payload)
                    if behavior == "Boolean errno":
                        value["result"]["errno"] = False
                    else:
                        value["result"]["path"] += "/other"
                    payload = json.dumps(value).encode()
                self.send_json(status, payload)

            def send_json(self, status, data):
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = relay

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), ApprovalRelay) as relay:
            thread = threading.Thread(target=relay.serve_forever, daemon=True)
            thread.start()
            try:
                bridge_port = port()
                value = dict(json.loads(self.config.read_text()), port=bridge_port, helperPort=relay.server_port)
                config = self.folder / "approval-relay.json"
                config.write_text(json.dumps(value))
                config.chmod(0o600)
                profile = self.changed_profile(endpoint=f"https://127.0.0.1:{bridge_port}")
                command = [*self.bridge_command[:-1], str(config)]
                with subprocess.Popen(command, stdout=self.log, stderr=self.log) as bridge:
                    try:
                        def listening():
                            try:
                                with socket.create_connection(("127.0.0.1", bridge_port), timeout=.2):
                                    return True
                            except OSError:
                                return False
                        wait_for(listening)
                        for behavior, path in (("recorded", self.folder), ("pending", self.folder),
                                               ("blocked", self.folder / "missing"), ("changed helper", self.folder),
                                               ("Boolean errno", self.folder), ("different path", self.folder)):
                            with self.subTest(behavior=behavior):
                                traffic.clear()
                                approval_route = None
                                checked = subprocess.run([self.controller, "--self-test", "--profile", profile,
                                                          "--self-test-path", path],
                                                         capture_output=True, text=True, timeout=20)
                                self.assertIsNotNone(approval_route, checked.stderr)
                                request_route = approval_route.rsplit("/", 1)[0]
                                self.assertEqual(1, traffic.count(("POST", approval_route)))
                                self.assertEqual(1, traffic.count(("POST", "/v1/requests")))
                                index = traffic.index(("POST", approval_route))
                                self.assertEqual([("GET", "/v1/status")], traffic[index + 1:index + 2], checked.stderr)
                                actual = self.owner.call("GET", request_route)
                                if behavior == "changed helper":
                                    self.assertEqual(1, checked.returncode)
                                    self.assertIn("The helper binary changed", checked.stderr)
                                    self.assertEqual([("GET", "/v1/status")], traffic[index + 1:])
                                elif behavior == "pending":
                                    self.assertEqual(1, checked.returncode)
                                    self.assertIn("Approval response unavailable", checked.stderr)
                                    self.assertEqual("pending", actual["state"])
                                    self.assertIn(("GET", request_route), traffic[index + 1:])
                                elif behavior in ("Boolean errno", "different path"):
                                    self.assertEqual("succeeded", actual["state"])
                                    self.assertEqual(1, checked.returncode, checked.stdout)
                                    self.assertEqual("", checked.stdout)
                                    self.assertIn("Could not confirm probe approval", checked.stderr)
                                else:
                                    self.assertEqual(int(behavior == "blocked"), checked.returncode, checked.stderr)
                                    result = json.loads(checked.stdout)
                                    self.assertEqual(actual, result["request"])
                                    self.assertEqual(errno.ENOENT if behavior == "blocked" else 0, result["errno"])
                        for behavior in ("recorded", "pending"):
                            with self.subTest(browser_view=behavior):
                                request = self.owner.call("POST", "/v1/requests", {"operation": "probe", "path": self.temp.name})
                                request_route = "/v1/requests/" + request["id"]
                                traffic.clear()
                                approval_route = None
                                checked = subprocess.run([self.controller, "--smoke", "--profile", profile,
                                                          "--approve-test-request", request["id"]],
                                                         capture_output=True, text=True, timeout=20)
                                actual = self.owner.call("GET", request_route)
                                self.assertEqual(1, traffic.count(("POST", request_route + "/approve")))
                                if behavior == "recorded":
                                    self.assertEqual(0, checked.returncode, checked.stderr)
                                    self.assertEqual("", json.loads(checked.stdout)["error"])
                                    self.assertEqual("succeeded", actual["state"])
                                else:
                                    self.assertEqual(1, checked.returncode, checked.stdout)
                                    self.assertIn("Approval response unavailable", checked.stderr)
                                    self.assertEqual("pending", actual["state"])
                    finally:
                        self.stop_app(bridge)
            finally:
                relay.shutdown()
                thread.join(timeout=3)

    def test_12_transport_does_not_proxy_arbitrary_urls(self):
        for target in ("https://attacker.invalid/", "//attacker.invalid/", "/outside-helper"):
            self.assertEqual(404,self.request("GET",target)[0])

    def test_13_world_readable_profile_is_rejected_by_cli(self):
        path=self.changed_profile();path.chmod(0o644)
        result=self.check(path)
        self.assertNotEqual(0,result.returncode)
        self.assertIn("mode 0600",result.stderr)

    def test_14_bridge_restart_recovers_without_new_trust_or_auto_approval(self):
        request=self.owner.call("POST","/v1/requests",dict(operation="probe",path=self.temp.name))
        type(self).bridge.terminate();type(self).bridge.wait(5)
        result=self.check();self.assertNotEqual(0,result.returncode)
        type(self).bridge = self.start_app(self.bridge_command)
        def connected():
            result=self.check()
            return result if result.returncode==0 else None
        result=wait_for(connected);self.assertTrue(json.loads(result.stdout)["connected"])
        self.assertEqual("pending",self.owner.call("GET","/v1/requests/"+request["id"])["state"])

    def test_15_helper_restart_reports_unavailable_and_recovers_with_same_profile(self):
        type(self).helper.terminate();type(self).helper.wait(6)
        result=self.check();self.assertNotEqual(0,result.returncode)
        self.assertIn("mini helper is unavailable",result.stderr)
        type(self).helper = self.start_app(self.helper_command)
        def connected():
            result=self.check()
            return result if result.returncode==0 else None
        result=wait_for(connected)
        self.assertEqual(0,json.loads(result.stdout)["requestCount"])

    def test_16_packaged_controller_keeps_its_signature_and_finds_its_profile(self):
        package_build = self.folder / "package build"
        package_build.mkdir()
        app = pathlib.Path(self.controller).parents[2]
        subprocess.run(["ditto", app, package_build / app.name], check=True, timeout=10)
        releases = package_build / "releases"
        releases.mkdir()
        archive = releases / "Mac-Permissions-MacBook.zip"
        with zipfile.ZipFile(archive, "w") as stale:
            stale.writestr("stale-file", "this is from a previous package")
        subprocess.run(["bash", ROOT / "scripts/package-controller.sh"], cwd=ROOT,
                       env=dict(os.environ, MAC_PERMISSIONS_BUILD_DIR=str(package_build)), check=True, timeout=20)
        with zipfile.ZipFile(archive) as package:
            roots = {name.split("/", 1)[0] for name in package.namelist()}
            self.assertEqual({app.name, "macbook-self-test.sh"}, roots - {"__MACOSX"})
        subprocess.run(["shasum", "-a", "256", "-c", "SHA256SUMS.txt"], cwd=releases, check=True, timeout=10)

        unpacked = self.folder / "unpacked controller"
        subprocess.run(["ditto", "-x", "-k", archive, unpacked], check=True, timeout=10)
        subprocess.run(["codesign", "--verify", "--strict", unpacked / app.name], check=True, timeout=10)
        controller = unpacked / app.name / "Contents/MacOS/Controller"
        architectures = subprocess.check_output(["lipo", "-archs", controller], text=True, timeout=10)
        self.assertEqual({"arm64", "x86_64"}, set(architectures.split()))
        result = subprocess.run([controller, "--check", "--profile", self.profile],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertTrue(json.loads(result.stdout)["connected"])

        profile = unpacked / "Mini Connection.macpermissions"
        profile.write_text("{}")
        profile.chmod(0o644)
        env = os.environ.copy()
        env.pop("MAC_PERMISSIONS_APP", None)
        result = subprocess.run([unpacked / "macbook-self-test.sh"], cwd=self.folder, env=env,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("mode 0600", result.stderr)

        result = subprocess.run(["make", "macbook-self-test"], cwd=ROOT, capture_output=True, text=True, timeout=10,
                                env=dict(env, MAC_PERMISSIONS_BUILD_DIR=str(package_build), PROFILE=str(profile)))
        self.assertNotEqual(0, result.returncode)
        self.assertIn("mode 0600", result.stderr)

        checkout = self.folder / "make checkout"
        default_profile = checkout / "build/private-connection" / profile.name
        default_profile.parent.mkdir(parents=True)
        default_profile.write_bytes(profile.read_bytes())
        default_profile.chmod(0o644)
        (checkout / "Makefile").write_bytes((ROOT / "Makefile").read_bytes())
        (checkout / "scripts").symlink_to(ROOT / "scripts", target_is_directory=True)
        env.pop("PROFILE", None)
        result = subprocess.run(["make", "macbook-self-test"], cwd=checkout, capture_output=True, text=True, timeout=10,
                                env=dict(env, MAC_PERMISSIONS_BUILD_DIR=str(package_build)))
        self.assertNotEqual(0, result.returncode)
        self.assertIn("mode 0600", result.stderr)

    def test_17_failed_publication_clears_the_old_checksum(self):
        package_build = self.folder / "blocked package build"
        releases = package_build / "releases"
        blocked_archive = releases / "Mac-Permissions-MacBook.zip"
        blocked_archive.mkdir(parents=True)
        checksum = releases / "SHA256SUMS.txt"
        checksum.write_text("stale checksum\n")
        app = pathlib.Path(self.controller).parents[2]
        (package_build / app.name).symlink_to(app.resolve(), target_is_directory=True)
        result = subprocess.run(["bash", ROOT / "scripts/package-controller.sh"], cwd=ROOT,
                                env=dict(os.environ, MAC_PERMISSIONS_BUILD_DIR=str(package_build)),
                                capture_output=True, text=True, timeout=20)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("IsADirectoryError", result.stderr)
        self.assertTrue(blocked_archive.is_dir())
        self.assertFalse(checksum.exists())

    def test_18_large_owner_history_is_delivered_in_full(self):
        expected = {}
        for index in range(48):
            value = str(index).ljust(65536, "x")
            request = self.owner.submit("/usr/bin/true", [], self.temp.name, {"TEST_PAYLOAD": value})
            expected[request["id"]] = value

        status, response = self.request("GET", "/v1/requests", read_delay=.2)
        self.assertEqual(200, status, response.get("error"))
        history = {request["id"]: request["spec"]["env"]["TEST_PAYLOAD"] for request in response["requests"]
                   if request["id"] in expected}
        self.assertEqual(expected, history)

    def test_19_completed_requests_release_bridge_connections(self):
        for _ in range(65):
            status, response = self.request("GET", "/v1/status")
            self.assertEqual(200, status, response.get("error"))

    def test_20_failed_profile_import_keeps_the_working_connection(self):
        saved = self.changed_profile(name="Original pairing")
        bad_pin = self.changed_profile(name="Wrong helper", helperSHA256="0" * 64)
        wrong_role = self.changed_profile(name="Wrong role", ownerToken=(self.state / "launcher.token").read_text().strip())
        malformed = self.changed_profile(version=0)
        malformed.chmod(0o644)
        invalid_digest = self.changed_profile(helperSHA256="g" * 64)
        invalid_digest.chmod(0o644)
        valid = self.changed_profile(name="Verified pairing")
        valid.chmod(0o644)
        original_digest = hashlib.sha256(saved.read_bytes()).hexdigest()

        for candidate, error in ((bad_pin, "The helper binary changed"), (wrong_role, "Owner view unavailable"),
                                 (malformed, "Invalid connection profile"), (invalid_digest, "Invalid connection profile")):
            with self.subTest(error=error):
                result = subprocess.run([self.controller, "--smoke", "--profile", candidate, "--smoke-saved-profile", saved],
                                        capture_output=True, text=True, timeout=15)
                self.assertEqual(0, result.returncode, result.stderr + result.stdout)
                snapshot = json.loads(result.stdout)
                self.assertEqual("Connected to remote helper", snapshot["connected"])
                self.assertIn("Original pairing", snapshot["connectionFileStatus"])
                self.assertIn(error, snapshot["connectionFileStatus"])
                self.assertEqual(original_digest, hashlib.sha256(saved.read_bytes()).hexdigest())

        self.assertEqual(0o644, malformed.stat().st_mode & 0o777)
        self.assertEqual(0o644, invalid_digest.stat().st_mode & 0o777)
        result = subprocess.run([self.controller, "--smoke", "--profile", valid, "--smoke-saved-profile", saved],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(0, result.returncode, result.stderr + result.stdout)
        self.assertIn("Verified pairing", json.loads(result.stdout)["connectionFileStatus"])
        self.assertEqual(hashlib.sha256(valid.read_bytes()).hexdigest(), hashlib.sha256(saved.read_bytes()).hexdigest())
        self.assertEqual(0o600, saved.stat().st_mode & 0o777)
        self.assertEqual(0o600, valid.stat().st_mode & 0o777)

    def test_21_refreshed_profile_connects_without_restarting_the_bridge(self):
        output = self.folder / "profile refresh"
        output.mkdir(mode=0o700)
        for path in (self.config, self.profile.parent / "server.der"):
            copy = output / path.name
            copy.write_bytes(path.read_bytes())
            copy.chmod(0o600)
        profile = output / self.profile.name
        profile.write_text(json.dumps(dict(self.profile_value, helperSHA256="0" * 64)))
        profile.chmod(0o600)
        self.assertIn("helper binary changed", self.check(profile).stderr)

        bridge_pid = self.bridge.pid
        result = subprocess.run([sys.executable, ROOT / "scripts/prepare-connection.py", "--refresh-profile",
                                 "--state-dir", self.state, "--output", output],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(0, result.returncode, result.stderr)
        refreshed = self.check(profile)
        self.assertEqual(0, refreshed.returncode, refreshed.stderr)
        self.assertTrue(json.loads(refreshed.stdout)["connected"])
        self.assertEqual(bridge_pid, self.bridge.pid)
        self.assertIsNone(self.bridge.poll())

    def test_22_closed_client_rejects_followup_request_without_crashing(self):
        probe = self.folder / "closed-client"
        build = subprocess.run(["/usr/bin/xcrun", "swiftc", "-swift-version", "5",
                                "-module-cache-path", BUILD_DIR / "connection-module-cache", ROOT / "Connection/Shared.swift",
                                ROOT / "Tests/fixtures/closed_client.swift", "-o", probe],
                               capture_output=True, text=True, timeout=30)
        self.assertEqual(0, build.returncode, build.stderr)
        result = subprocess.run([probe, self.profile], capture_output=True, text=True, timeout=20)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("The connection was closed.", result.stdout.strip())

    def test_23_new_selection_supersedes_unverified_first_import(self):
        saved = self.folder / "first-import.macpermissions"
        first = self.changed_profile()
        first.chmod(0o700)
        malformed = self.changed_profile(version=0)
        result = subprocess.run([self.controller, "--smoke", "--profile", first, "--smoke-saved-profile", saved,
                                 "--smoke-replacement-profile", malformed],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(1, result.returncode, result.stderr + result.stdout)
        self.assertIn("Invalid connection profile", json.loads(result.stdout)["connectionFileStatus"])
        self.assertFalse(saved.exists())
        self.assertEqual(0o600, first.stat().st_mode & 0o777)

    def test_24_native_approvals_work_when_full_history_exceeds_bridge_limit(self):
        older_probe = self.owner.call("POST", "/v1/requests", dict(operation="probe", path=self.temp.name))
        expected_ids = {older_probe["id"]}
        payload_size = 225000
        for _ in range(39):
            request = self.owner.submit("/usr/bin/true", [], self.temp.name, {"TEST_PAYLOAD": "x" * payload_size})
            expected_ids.add(request["id"])
        self.assertGreater(39 * payload_size, 8 * 1024 * 1024)
        self.assertEqual(503, self.request("GET", "/v1/requests")[0])
        seen = set()
        ordered = []
        count = None
        path = "/v1/requests?limit=50"
        while path:
            status, page = self.request("GET", path)
            self.assertEqual(200, status, page.get("error"))
            self.assertLessEqual(len(json.dumps(page).encode()), 1024 * 1024 + 1024)
            page_ids = [item["id"] for item in page["requests"]]
            self.assertTrue(page_ids)
            self.assertTrue(seen.isdisjoint(page_ids))
            seen.update(page_ids)
            ordered.extend(page_ids)
            count = page["requestCount"]
            cursor = page.get("nextBefore")
            path = "/v1/requests?limit=50&before=" + cursor if cursor else None
        self.assertTrue(expected_ids <= seen)
        self.assertEqual(len(seen), count)

        # The system Python cannot connect to the TLS 1.3 bridge. Exercise the CLI on the same helper.
        cli = subprocess.run([sys.executable, ROOT / "client/mpctl.py", "--endpoint", self.owner.endpoint,
                              "--token-file", self.state / "owner.token", "requests"],
                             capture_output=True, text=True, timeout=25)
        self.assertEqual(0, cli.returncode, cli.stderr)
        value = json.loads(cli.stdout)
        self.assertEqual({"requests"}, value.keys())
        self.assertEqual(ordered, [item["id"] for item in value["requests"]])

        check = self.check()
        self.assertEqual(0, check.returncode, check.stderr)
        self.assertEqual(count, json.loads(check.stdout)["requestCount"])
        approval = subprocess.run([self.controller, "--profile", self.profile, "--approve-test-request", older_probe["id"]],
                                  capture_output=True, text=True, timeout=25)
        self.assertEqual(0, approval.returncode, approval.stderr)
        self.assertEqual("succeeded", json.loads(approval.stdout)["state"])
