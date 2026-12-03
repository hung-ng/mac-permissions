import base64
import concurrent.futures
import errno
import fcntl
import http.client
import http.server
import json
import os
import pathlib
import plistlib
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
import tty
import unittest
import urllib.error
import urllib.request
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]
BUILD_DIR = pathlib.Path(os.environ.get("MAC_PERMISSIONS_BUILD_DIR", ROOT / "build"))
HELPER = BUILD_DIR / "Mac Permissions Helper.app/Contents/MacOS/MacPermissionsHelper"
sys.path.insert(0, str(ROOT / "client"))
from api import APIError, Client


def eventually(predicate, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(.03)
    raise AssertionError("Timed out waiting for expected state")


def forward_to_helper(handler, port):
    length = int(handler.headers.get("Content-Length", "0"))
    body = handler.rfile.read(length) if length else None
    upstream = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        upstream.request(handler.command, handler.path, body, {
            "Authorization": handler.headers["Authorization"], "Content-Type": "application/json",
        })
        response = upstream.getresponse()
        return body, response.status, response.read()
    finally:
        upstream.close()


class Integration(unittest.TestCase):
    expect_submission_lookup = True

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="mac-permissions-tests-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.state = pathlib.Path(cls.temp.name) / "state"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0)); cls.port = sock.getsockname()[1]
        cls.endpoint = "http://127.0.0.1:" + str(cls.port)
        cls.log = open(pathlib.Path(cls.temp.name) / "helper.log", "wb")
        cls.addClassCleanup(cls.log.close)
        cls.helper = cls.start_helper()
        eventually(lambda: (cls.state / "owner.token").exists())
        cls.owner = Client(cls.endpoint, str(cls.state / "owner.token"))
        cls.launcher = Client(cls.endpoint, str(cls.state / "launcher.token"))
        def ready():
            try:
                return cls.owner.call("GET", "/v1/status")
            except APIError:
                if cls.helper.poll() is not None:
                    raise AssertionError("Helper exited during startup")
        eventually(ready)

    @classmethod
    def start_helper(cls):
        command = [str(HELPER), "--headless", "--port", str(cls.port), "--state-dir", str(cls.state)]
        process = subprocess.Popen(command, stdout=cls.log, stderr=cls.log)
        cls.addClassCleanup(cls.stop_helper, process)
        return process

    @staticmethod
    def stop_helper(process):
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

    def submit(self, args, executable="/usr/bin/python3", tty=False, cwd=None, env=None, **extra):
        return self.launcher.submit(executable, args, cwd or self.temp.name, env or {"PATH": "/usr/bin:/bin"}, tty, **extra)

    def approve(self, request):
        return self.owner.call("POST", "/v1/requests/" + request["id"] + "/approve", dict(fingerprint=request["fingerprint"]))

    def app_fixture(self, name):
        app = pathlib.Path(self.temp.name) / f"MacPermissionsFixture-{name}.app"
        resources = app / "Contents/Resources"
        resources.mkdir(parents=True)
        with (app / "Contents/Info.plist").open("wb") as file:
            plistlib.dump(dict(CFBundleIdentifier="dev.macpermissions.fixture." + name), file)
        marker = resources / "mac-permissions-marker"
        marker.write_text("mac-permissions app fixture v1\n")
        return app, marker

    def output(self, request, timeout=10):
        route = "/v1/requests/" + request["id"]
        stdout, stderr, cursor = bytearray(), bytearray(), 0
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            value = self.launcher.call("GET", route + "/events?after=" + str(cursor))
            for event in value["events"]:
                (stderr if event["stream"] == "stderr" else stdout).extend(base64.b64decode(event["data"]))
            cursor = value["next"]
            if value.get("complete"):
                return bytes(stdout), bytes(stderr), value
            time.sleep(.01)
        self.launcher.call("POST", route + "/cancel", {})
        self.fail("Target did not complete")

    def test_owner_history_cursor_survives_new_requests_and_browser_forwarding(self):
        spec = dict(operation="probe", path=self.temp.name)
        older = self.owner.call("POST", "/v1/requests", spec)
        newer = self.owner.call("POST", "/v1/requests", spec)
        first = self.owner.call("GET", "/v1/requests?limit=1")
        self.assertEqual([newer["id"]], [item["id"] for item in first["requests"]])
        self.assertEqual(newer["id"], first["nextBefore"])

        latest = self.owner.call("POST", "/v1/requests", spec)
        route = "?limit=1&before=" + first["nextBefore"]
        next_page = self.owner.call("GET", "/v1/requests" + route)
        self.assertEqual([older["id"]], [item["id"] for item in next_page["requests"]])
        self.assertEqual(first["requestCount"] + 1, next_page["requestCount"])
        self.assertEqual([latest["id"]], [item["id"] for item in self.owner.call(
            "GET", "/v1/requests?limit=1&before=00000000-0000-4000-8000-000000000000")["requests"]])
        with self.assertRaisesRegex(APIError, "Invalid request history cursor"):
            self.owner.call("GET", "/v1/requests?limit=1&before=invalid")
        with self.assertRaisesRegex(APIError, "limit must be between 1 and 50"):
            self.owner.call("GET", "/v1/requests?limit=51")
        with self.assertRaises(APIError):
            self.launcher.call("GET", "/v1/requests" + route)

        command = [sys.executable, ROOT / "client/controller.py", "--endpoint", self.endpoint, "--port", "0",
                   "--token-file", self.state / "owner.token"]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=self.log, text=True) as browser:
            try:
                ready, _, _ = select.select([browser.stdout], [], [], 5)
                self.assertTrue(ready, "Browser controller did not report its listening address")
                line = browser.stdout.readline()
                origin, key = line.removeprefix("Controller: ").strip().split("/#")
                auth = {"Authorization": "Bearer " + key}
                request = urllib.request.Request(origin + "/api/requests" + route, headers=auth)
                with urllib.request.urlopen(request, timeout=5) as response:
                    self.assertEqual(next_page, json.load(response))
                request = urllib.request.Request(origin + "/api/requests/" + older["id"], headers=auth)
                with urllib.request.urlopen(request, timeout=5) as response:
                    self.assertEqual(next_page["requests"][0], json.load(response))
            finally:
                self.stop_helper(browser)

    def test_history_capacity_preserves_unread_output_and_active_requests(self):
        fixture = pathlib.Path(self.temp.name) / "history-capacity"
        sources = [ROOT / "Sources" / name for name in ("Diagnostics.swift", "Execution.swift", "Core.swift")]
        command = ["/usr/bin/xcrun", "swiftc", "-swift-version", "5", "-module-cache-path", BUILD_DIR / "module-cache",
                   "-import-objc-header", ROOT / "Sources/Native.h", *sources,
                   ROOT / "Tests/fixtures/history_capacity.swift", BUILD_DIR / "Native.o", "-o", fixture]
        build = subprocess.run(command, capture_output=True, text=True, timeout=30)
        self.assertEqual(0, build.returncode, build.stderr)
        result = subprocess.run([fixture, self.temp.name], capture_output=True, text=True, timeout=20)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("Finished history was reclaimed", result.stdout)

    def test_launch_submission_lookup_returns_only_the_accepted_request(self):
        submission_id = str(uuid.uuid4())
        request = self.submit(["-c", "pass"], env={"FIXTURE": "owner only"}, submissionID=submission_id.upper())
        self.assertNotEqual(submission_id, request["id"])
        self.assertEqual(submission_id, request["submissionID"])
        lookup = "/v1/requests?submissionID=" + submission_id
        self.assertEqual(request, self.launcher.call("GET", lookup))
        self.assertNotIn("env", self.launcher.call("GET", lookup)["spec"])
        self.assertEqual({"FIXTURE": "owner only"}, self.owner.call("GET", lookup)["spec"]["env"])
        with self.assertRaisesRegex(APIError, "Submission ID is already in use"):
            self.submit(["-c", "pass"], submissionID=submission_id)
        with self.assertRaisesRegex(APIError, "Invalid submission ID"):
            self.submit(["-c", "pass"], submissionID="invalid")
        with self.assertRaisesRegex(APIError, "Unknown submission"):
            self.launcher.call("GET", "/v1/requests?submissionID=" + str(uuid.uuid4()))

    def test_01_roles_and_fingerprint(self):
        request = self.submit(["-c", "print('approved')"])
        for action in ("approve", "retry", "deny"):
            with self.assertRaises(APIError):
                self.launcher.call("POST", "/v1/requests/" + request["id"] + "/" + action, dict(fingerprint=request["fingerprint"]))
        with self.assertRaises(APIError):
            self.launcher.call("GET", "/v1/requests")
        with self.assertRaises(APIError):
            self.owner.call("POST", "/v1/requests/" + request["id"] + "/approve", dict(fingerprint="wrong"))
        self.assertEqual("pending", self.launcher.call("GET", "/v1/requests/" + request["id"])["state"])
        self.approve(request)
        with self.assertRaises(APIError):
            self.approve(request)
        out, err, result = self.output(request)
        self.assertEqual((b"approved\n", b"", 0), (out, err, result["exitCode"]))

    def test_02_exact_args_cwd_env_binary_input_and_exit(self):
        script = "import sys,os,json; data=sys.stdin.buffer.read(); print(json.dumps(dict(args=sys.argv[1:],cwd=os.getcwd(),value=os.environ['MP_TEST']))); sys.stdout.flush(); sys.stdout.buffer.write(data); sys.stderr.buffer.write(b'err\\x00\\xff'); sys.exit(7)"
        args = ["a b", "", "'quoted'", "$(do-not-execute)", "café", "line\nbreak"]
        request = self.submit(["-c", script] + args, env={"MP_TEST": "literal\nvalue"})
        self.approve(request)
        data = bytes(range(256)) * 16
        self.launcher.call("POST", "/v1/requests/" + request["id"] + "/input", dict(data=base64.b64encode(data).decode(), eof=True))
        out, err, result = self.output(request)
        line, binary = out.split(b"\n", 1)
        metadata = json.loads(line)
        self.assertEqual(args, metadata["args"])
        self.assertEqual(os.path.realpath(self.temp.name), metadata["cwd"])
        self.assertEqual("literal\nvalue", metadata["value"])
        self.assertEqual(data, binary); self.assertEqual(b"err\x00\xff", err)
        self.assertEqual(7, result["exitCode"])
        self.assertIn("cause-uncertain", result["diagnostic"]["classification"])

    def test_03_pty_controlling_terminal_resize_input(self):
        script = "import os,sys,fcntl,termios,struct,time; print('TTY='+str(os.isatty(0))+',CONTROL='+str(os.tcgetpgrp(0)==os.getpgrp()),flush=True); print(input(),flush=True); time.sleep(.2); print('SIZE='+str(struct.unpack('HHHH',fcntl.ioctl(0,termios.TIOCGWINSZ,b'\\0'*8))[:2]),flush=True)"
        request = self.submit(["-c", script], tty=True, rows=25, cols=90)
        self.approve(request)
        route = "/v1/requests/" + request["id"]
        self.launcher.call("POST", route + "/resize", dict(rows=40, cols=120))
        self.launcher.call("POST", route + "/input", dict(data=base64.b64encode(b"hello terminal\n").decode(), eof=False))
        out, err, result = self.output(request)
        self.assertIn(b"TTY=True,CONTROL=True", out)
        self.assertIn(b"hello terminal", out)
        self.assertIn(b"SIZE=(40, 120)", out)
        self.assertEqual(b"", err); self.assertEqual(0, result["exitCode"])
        self.assertEqual(result["ancestry"][0]["ppid"], self.helper.pid)

    def test_pty_resize_keeps_the_session_responsive_during_blocked_input(self):
        tool = (
            "import os, signal, tty\n"
            "def resized(_signum, _frame):\n"
            "    size = os.get_terminal_size(0)\n"
            "    os.write(1, f'{size.lines}x{size.columns}\\n'.encode())\n"
            "tty.setraw(0)\n"
            "signal.signal(signal.SIGWINCH, resized)\n"
            "signal.alarm(6)\n"
            "print('ready', flush=True)\n"
            "os.read(0, 1)\n"
            "print('input started', flush=True)\n"
            "while True: signal.pause()\n"
        )
        request = self.submit(["-c", tool], tty=True)
        route = "/v1/requests/" + request["id"]
        self.approve(request)

        def saw_output(marker):
            events = self.launcher.call("GET", route + "/events?after=0", timeout=1)["events"]
            return marker in b"".join(base64.b64decode(event["data"]) for event in events)

        eventually(lambda: saw_output(b"ready"), timeout=3)
        # A tool can stop reading while it prepares its next output. The PTY keeps the input frame pending.
        frame = dict(data=base64.b64encode(b"x" * 65536).decode(), eof=False)
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            sending = pool.submit(self.launcher.call, "POST", route + "/input", frame, timeout=7)
            eventually(lambda: saw_output(b"input started"), timeout=2)
            self.assertFalse(sending.done())
            resized = self.launcher.call("POST", route + "/resize", dict(rows=40, cols=120), timeout=1)
            self.assertEqual({"ok": True}, resized)
            eventually(lambda: saw_output(b"40x120"), timeout=2)
            self.assertFalse(sending.done())
            self.assertEqual({"ok": True}, self.launcher.call("POST", route + "/cancel", {}, timeout=1))
        out, _, result = self.output(request)
        self.assertIn(b"ready", out)
        self.assertEqual(143, result["exitCode"])

    def test_input_sequences_acknowledge_only_the_same_frame(self):
        request = self.submit(["-c", "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"])
        self.approve(request)
        route = "/v1/requests/" + request["id"]
        self.assertIs(self.launcher.call("GET", route)["sequencedInput"], True)

        first = {"sequence": 0, "data": base64.b64encode(b"first\x00").decode(), "eof": False}
        second = {"sequence": 1, "data": base64.b64encode(b"second\xff").decode(), "eof": False}
        eof = {"sequence": 2, "data": "", "eof": True}
        with self.assertRaisesRegex(APIError, "Invalid input sequence"):
            self.launcher.call("POST", route + "/input", dict(first, sequence=True))
        with self.assertRaisesRegex(APIError, "Unexpected input sequence"):
            self.launcher.call("POST", route + "/input", second)
        for _ in range(2):
            self.assertEqual({"ok": True, "nextSequence": 1}, self.launcher.call("POST", route + "/input", first))
        for conflict in (dict(first, data=second["data"]), dict(first, eof=True)):
            with self.assertRaisesRegex(APIError, "does not match its acknowledged sequence"):
                self.launcher.call("POST", route + "/input", conflict)
        with self.assertRaisesRegex(APIError, "Cannot mix"):
            self.launcher.call("POST", route + "/input", {"data": "", "eof": False})
        self.assertEqual(2, self.launcher.call("POST", route + "/input", second)["nextSequence"])
        with self.assertRaisesRegex(APIError, "Unexpected input sequence"):
            self.launcher.call("POST", route + "/input", first)
        for _ in range(2):
            self.assertEqual({"ok": True, "nextSequence": 3}, self.launcher.call("POST", route + "/input", eof))
        stdout, stderr, final = self.output(request)
        self.assertEqual((b"first\x00second\xff", b"", 0), (stdout, stderr, final["exitCode"]))

    def test_replayed_pty_eof_yields_one_eot(self):
        script = (
            'import os, select, tty\n'
            'tty.setraw(0)\n'
            'print("ready", flush=True)\n'
            'first = os.read(0, 1)\n'
            'extra = os.read(0, 64) if select.select([0], [], [], .7)[0] else b""\n'
            'print((first + extra).hex(), flush=True)\n'
        )
        request = self.submit(["-c", script], tty=True)
        self.approve(request)
        route = "/v1/requests/" + request["id"]

        def ready():
            page = self.launcher.call("GET", route + "/events?after=0")
            return any(b"ready" in base64.b64decode(item["data"]) for item in page["events"])

        eventually(ready)
        eof = {"data": "", "eof": True, "sequence": 0}
        for _ in range(2):
            self.assertEqual({"ok": True, "nextSequence": 1}, self.launcher.call("POST", route + "/input", eof))
        output, stderr, result = self.output(request)
        self.assertEqual([b"ready", b"04"], output.splitlines())
        self.assertEqual(b"", stderr)
        self.assertEqual(0, result["exitCode"])

    def test_04_cancel_process_group(self):
        request = self.submit(["-c", "import subprocess,time; subprocess.Popen(['/bin/sleep','60']); time.sleep(60)"])
        self.approve(request)
        time.sleep(.1)
        self.launcher.call("POST", "/v1/requests/" + request["id"] + "/cancel", {})
        _out, _err, result = self.output(request)
        self.assertEqual(143, result["exitCode"])

    def test_05_tool_replaced_after_submission(self):
        target = pathlib.Path(self.temp.name) / "updated-tool"
        source = target.with_suffix(".c")
        source.write_text("int main(void) { return 0; }\n")
        subprocess.run(["xcrun", "clang", str(source), "-o", str(target)],check=True)
        request = self.submit(["before update"], executable=str(target))
        replacement = target.with_suffix(".new")
        source.write_text("int main(void) { return 1; }\n")
        subprocess.run(["xcrun", "clang", str(source), "-o", str(replacement)],check=True); replacement.replace(target)
        with self.assertRaisesRegex(APIError, "changed"):
            self.approve(request)
        self.assertEqual("tool-changed", self.launcher.call("GET", "/v1/requests/" + request["id"])["state"])
        updated = self.submit([], executable=str(target)); self.approve(updated)
        self.assertEqual(1, self.output(updated)[2]["exitCode"])

    def test_06_symlink_retargeted_requires_new_approval(self):
        link = pathlib.Path(self.temp.name) / "tool-link"
        link.symlink_to("/bin/echo")
        request = self.submit(["pinned"], executable=str(link))
        link.unlink(); link.symlink_to("/usr/bin/false")
        with self.assertRaisesRegex(APIError, "changed"):
            self.approve(request)

    def test_07_missing_path_is_not_confirmed_privacy_denial(self):
        request = self.launcher.call("POST", "/v1/requests", dict(operation="probe", path=self.temp.name + "/missing"))
        value = self.approve(request)
        self.assertEqual("unverified", value["result"]["classification"])
        self.assertEqual(2, value["result"]["errno"])
        self.assertEqual("unverified", self.owner.call("GET", "/v1/status")["permissions"]["appManagement"])

    def test_08_cli_streaming(self):
        command = [sys.executable, str(ROOT / "client/mpctl.py"), "--endpoint", self.endpoint, "--token-file", str(self.state / "launcher.token"),
            "run", "--no-tty", "--cwd", self.temp.name, "--", "/usr/bin/python3", "-c", "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read()); sys.stderr.write('separate'); sys.exit(9)"]
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        def pending():
            values = self.owner.call("GET", "/v1/requests")["requests"]
            return next((r for r in values if r["state"] == "pending" and r["spec"].get("args", [])[-1:] == command[-1:]), None)
        self.approve(eventually(pending))
        data = b"\0literal\xff" * 8192
        out, err = process.communicate(data, timeout=15)
        self.assertEqual(data, out); self.assertIn(b"separate", err); self.assertEqual(9, process.returncode)

    def test_cli_bounds_input_acknowledgements(self):
        upstream_port = self.port
        cli = (
            "import mpctl, sys\n"
            "mpctl.RECONNECT_WINDOW = .7\n"
            "try:\n"
            "    sys.exit(mpctl.main())\n"
            "except mpctl.APIError as error:\n"
            "    print(error, file=sys.stderr)\n"
            "    sys.exit(69)\n"
        )
        tool = (
            "import pathlib, signal, sys, time\n"
            "signal.alarm(10)\n"
            "release = pathlib.Path(sys.argv[1])\n"
            "while not release.exists():\n"
            "    time.sleep(.01)\n"
            "sys.stdout.buffer.write(sys.stdin.buffer.read())\n"
            "sys.exit(7)\n"
        )
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                request = {}
                accepted = threading.Event()
                eof_acknowledged = threading.Event()
                stop_reply = threading.Event()
                connections_closed = {0: threading.Event(), 1: threading.Event(), None: threading.Event()}
                frames = []

                class SlowInput(http.server.BaseHTTPRequestHandler):
                    def log_message(self, *args):
                        pass

                    def relay(self):
                        body, status, payload = forward_to_helper(self, upstream_port)
                        if self.command == "POST" and self.path == "/v1/requests" and status == 200:
                            request.update(json.loads(payload))
                            accepted.set()
                        route = "/v1/requests/" + request.get("id", "")
                        if legacy and self.command == "GET" and self.path == route and status == 200:
                            state = json.loads(payload)
                            state.pop("sequencedInput", None)
                            payload = json.dumps(state).encode()
                        if legacy and self.path == route + "/cancel":
                            connections_closed[None].wait(3)
                        slow = False
                        if self.command == "POST" and self.path == route + "/input":
                            frame = json.loads(body)
                            sequence = frame.get("sequence")
                            slow = status == 200 and frame not in frames
                            frames.append(frame)
                            if slow:
                                payload = b" " * 256 + payload
                            elif status == 200 and frame["eof"]:
                                eof_acknowledged.set()
                        self.send_response(status)
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        if slow:
                            try:
                                for byte in payload:
                                    self.wfile.write(bytes([byte]))
                                    if stop_reply.wait(.03):
                                        return
                            except (BrokenPipeError, ConnectionResetError):
                                connections_closed[sequence].set()
                        else:
                            self.wfile.write(payload)

                    do_GET = do_POST = relay

                release = pathlib.Path(self.temp.name) / f"finish-after-input-reply-{legacy}"
                data = b"typed\x00\xff\n"
                with http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowInput) as relay:
                    thread = threading.Thread(target=relay.serve_forever, daemon=True)
                    thread.start()
                    try:
                        command = [sys.executable, "-c", cli, "--endpoint", f"http://127.0.0.1:{relay.server_port}",
                                   "--token-file", self.state / "launcher.token", "run", "--no-tty", "--",
                                   "/usr/bin/python3", "-c", tool, release]
                        env = dict(os.environ, PYTHONPATH=str(ROOT / "client"))
                        with subprocess.Popen(command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                              stderr=subprocess.PIPE) as process:
                            try:
                                self.assertTrue(accepted.wait(4), "The helper did not receive the launch")
                                self.approve(request)
                                process.stdin.write(data)
                                process.stdin.close()
                                process.stdin = None
                                self.assertTrue(connections_closed[None if legacy else 0].wait(4),
                                                "The CLI kept the stalled data reply open")
                                if not legacy:
                                    self.assertTrue(eof_acknowledged.wait(4), "The CLI did not retry EOF")
                                    self.assertTrue(connections_closed[1].wait(4), "The CLI kept the stalled EOF reply open")
                                    release.touch()
                                out, err = process.communicate(timeout=4)
                            finally:
                                stop_reply.set()
                                release.touch()
                                if process.poll() is None:
                                    process.kill()
                                    process.wait(5)
                                    if request:
                                        self.launcher.call("POST", "/v1/requests/" + request["id"] + "/cancel", {}, timeout=2)
                    finally:
                        relay.shutdown()
                        thread.join(timeout=3)
                data_frame = {"data": base64.b64encode(data).decode(), "eof": False}
                if legacy:
                    self.assertEqual(69, process.returncode, err)
                    self.assertIn(b"Could not confirm delivery of input", err)
                    self.assertEqual([data_frame], frames)
                else:
                    self.assertEqual(7, process.returncode, err)
                    self.assertEqual(data, out)
                    self.assertEqual([dict(data_frame, sequence=0)] * 2 + [{"data": "", "eof": True, "sequence": 1}] * 2,
                                     frames)

    def test_cli_resumes_the_same_request_after_lost_replies(self):
        upstream_port = self.port
        traffic = []
        dropped = {}
        input_frames = {}
        lock = threading.Lock()
        output_reply_lost = threading.Event()
        eof_acknowledged = threading.Event()

        class InterruptedConnection(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def relay(self):
                body, status, payload = forward_to_helper(self, upstream_port)
                with lock:
                    traffic.append((self.command, self.path))
                    if self.command == "POST" and self.path == "/v1/requests" and status == 200:
                        submission = json.loads(payload).get("submissionID")
                        if submission:
                            dropped["submission"] = submission
                            self.close_connection = True
                            return
                    if self.command == "GET" and self.path.startswith("/v1/requests?submissionID=") and status == 200:
                        if "lookup" not in dropped:
                            dropped["lookup"] = self.path
                            status, payload = 409, b'{"error":"Unknown submission"}'
                    if self.command == "POST" and self.path.endswith("/input"):
                        frame = json.loads(body)
                        if "sequence" in frame and status == 200:
                            frames = input_frames.setdefault(frame["sequence"], [])
                            frames.append(frame)
                            if len(frames) == 1:
                                self.close_connection = True
                                return
                            if frame["eof"]:
                                eof_acknowledged.set()
                    request_path, _, cursor = self.path.partition("/events?after=")
                    if self.command == "GET" and request_path.startswith("/v1/requests/"):
                        if not cursor and "approval" not in dropped:
                            dropped["approval"] = self.path
                            status, payload = 503, b'{"error":"Test connection interruption"}'
                        if cursor and int(cursor) > 0 and "output" not in dropped:
                            dropped["output"] = self.path
                            output_reply_lost.set()
                            self.close_connection = True
                            return
                self.send_response(status)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = relay

        release = pathlib.Path(self.temp.name) / "finish-after-lost-output-reply"
        script = (
            "import os, sys, time\n"
            "print('first', flush=True)\n"
            "deadline = time.monotonic() + 10\n"
            "while not os.path.exists(sys.argv[1]):\n"
            "    if time.monotonic() > deadline: sys.exit(10)\n"
            "    time.sleep(.01)\n"
            "sys.stdout.buffer.write(sys.stdin.buffer.read())\n"
            "sys.stdout.buffer.flush()\n"
            "print('second', flush=True)\n"
            "sys.exit(9)\n"
        )
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), InterruptedConnection) as relay:
            relay_thread = threading.Thread(target=relay.serve_forever, daemon=True)
            relay_thread.start()
            try:
                command = [sys.executable, ROOT / "client/mpctl.py", "--endpoint", f"http://127.0.0.1:{relay.server_port}",
                           "--token-file", self.state / "launcher.token", "run", "--no-tty", "--cwd", self.temp.name,
                           "--", "/usr/bin/python3", "-c", script, release]
                with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                    try:
                        def pending():
                            requests = self.owner.call("GET", "/v1/requests")["requests"]
                            return next((item for item in requests if item["spec"].get("args", [])[-1:] == [str(release)]), None)

                        approved = self.approve(eventually(pending))
                        sequenced = approved.get("sequencedInput") is True
                        data = b"typed\x00\xff\n"
                        process.stdin.write(data)
                        process.stdin.close()
                        process.stdin = None
                        self.assertTrue(output_reply_lost.wait(8), "The CLI did not poll after receiving the first batch")
                        if sequenced:
                            self.assertTrue(eof_acknowledged.wait(8), "The CLI did not recover from the lost input acknowledgements")
                        release.touch()
                        out, err = process.communicate(timeout=12)
                        self.assertEqual(b"first\n" + data + b"second\n", out, err)
                        self.assertEqual(9, process.returncode, err)
                        self.assertGreaterEqual(err.count(b"Reconnected to the same request."), 2)
                        if self.expect_submission_lookup:
                            self.assertIn(b"Launch reply unavailable.", err)
                    finally:
                        release.touch()
                        if process.poll() is None:
                            process.kill()
                            process.wait(5)
            finally:
                relay.shutdown()
                relay_thread.join(timeout=3)
        self.assertEqual(1, traffic.count(("POST", "/v1/requests")))
        self.assertGreaterEqual(traffic.count(("GET", dropped["approval"])), 2)
        self.assertGreaterEqual(traffic.count(("GET", dropped["output"])), 2)
        self.assertFalse(any(method == "POST" and path.endswith("/cancel") for method, path in traffic))
        if self.expect_submission_lookup:
            self.assertIn("submission", dropped)
            self.assertEqual("/v1/requests?submissionID=" + dropped["submission"], dropped["lookup"])
            self.assertGreaterEqual(traffic.count(("GET", dropped["lookup"])), 2)
        else:
            self.assertNotIn("submission", dropped)
        if sequenced:
            self.assertEqual({0, 1}, input_frames.keys())
            for frames in input_frames.values():
                self.assertEqual([frames[0], frames[0]], frames)

    def test_cli_recovers_slow_approval_and_output_polls(self):
        upstream_port = self.port
        cli = "import mpctl\nimport sys\nmpctl.RECONNECT_WINDOW = .7\nsys.exit(mpctl.main())"
        tool = "import sys\nprint('same output', flush=True)\nsys.exit(7)"
        for phase, suffix in (("approval", ""), ("output", "/events?after=0")):
            with self.subTest(phase=phase):
                traffic = []
                request = {}
                accepted = threading.Event()
                stalled = threading.Event()
                stop_reply = threading.Event()

                class SlowPoll(http.server.BaseHTTPRequestHandler):
                    def log_message(self, *args):
                        pass

                    def relay(self):
                        _, status, payload = forward_to_helper(self, upstream_port)
                        traffic.append((self.command, self.path))
                        if self.command == "POST" and self.path == "/v1/requests" and status == 200:
                            request.update(json.loads(payload))
                            accepted.set()
                        poll_path = "/v1/requests/" + request.get("id", "") + suffix
                        slow = self.command == "GET" and self.path == poll_path and status == 200 and not stalled.is_set()
                        if slow:
                            payload = b" " * 256 + payload
                            stalled.set()
                        self.send_response(status)
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        if slow:
                            try:
                                for byte in payload:
                                    self.wfile.write(bytes([byte]))
                                    if stop_reply.wait(.03):
                                        return
                            except (BrokenPipeError, ConnectionResetError):
                                pass
                        else:
                            self.wfile.write(payload)

                    do_GET = do_POST = relay

                with http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowPoll) as relay:
                    thread = threading.Thread(target=relay.serve_forever, daemon=True)
                    thread.start()
                    try:
                        command = [sys.executable, "-c", cli, "--endpoint", f"http://127.0.0.1:{relay.server_port}",
                                   "--token-file", self.state / "launcher.token", "run", "--no-tty", "--",
                                   "/usr/bin/python3", "-c", tool]
                        env = dict(os.environ, PYTHONPATH=str(ROOT / "client"))
                        with subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                              stderr=subprocess.PIPE) as process:
                            try:
                                self.assertTrue(accepted.wait(4), "The helper did not receive the launch")
                                if phase == "approval":
                                    self.assertTrue(stalled.wait(4), "The fixture did not hold the pending approval reply")
                                self.approve(request)
                                out, err = process.communicate(timeout=4)
                                self.assertTrue(stalled.is_set())
                                self.assertEqual(7, process.returncode, err)
                                self.assertEqual(b"same output\n", out)
                                self.assertIn(b"Reconnected to the same request.", err)
                                poll_path = "/v1/requests/" + request["id"] + suffix
                                self.assertGreaterEqual(traffic.count(("GET", poll_path)), 2)
                                self.assertEqual(1, traffic.count(("POST", "/v1/requests")))
                                self.assertFalse(any(method == "POST" and path.endswith("/cancel") for method, path in traffic))
                            finally:
                                stop_reply.set()
                                if process.poll() is None:
                                    process.kill()
                                    process.wait(5)
                    finally:
                        relay.shutdown()
                        thread.join(timeout=3)

    def test_cli_retries_stalled_final_output_acknowledgement(self):
        upstream_port = self.port
        launcher = self.launcher
        submitted = threading.Event()
        first_closed = threading.Event()
        stop_reply = threading.Event()
        request = {}
        attempts = []
        closed_before_retry = []
        ack_path = None

        class SlowFinalAck(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def relay(self):
                nonlocal ack_path
                route = "/v1/requests/" + request.get("id", "")
                first_poll = self.command == "GET" and self.path == route + "/events?after=0"
                if first_poll:
                    # Have the helper return the last output and exit code together.
                    eventually(lambda: launcher.call("GET", route)["state"] == "failed", timeout=3)
                final_ack = self.command == "GET" and self.path == ack_path
                if final_ack:
                    attempts.append(self.path)
                slow = final_ack and len(attempts) == 1
                if slow:
                    # This reply stalls before the final cursor reaches the helper.
                    status, payload = 200, b" " * 256 + b"{}"
                else:
                    if final_ack:
                        closed_before_retry.append(first_closed.wait(.2))
                    _, status, payload = forward_to_helper(self, upstream_port)
                if self.command == "POST" and self.path == "/v1/requests" and status == 200:
                    request.update(json.loads(payload))
                    submitted.set()
                if first_poll and status == 200:
                    events = json.loads(payload)
                    if events.get("complete") and events["events"]:
                        ack_path = route + "/events?after=" + str(events["next"])
                self.send_response(status)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if slow:
                    try:
                        for byte in payload:
                            self.wfile.write(bytes([byte]))
                            if stop_reply.wait(.03):
                                return
                    except (BrokenPipeError, ConnectionResetError):
                        first_closed.set()
                else:
                    self.wfile.write(payload)

            do_GET = do_POST = relay

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowFinalAck) as relay:
            thread = threading.Thread(target=relay.serve_forever, daemon=True)
            thread.start()
            try:
                command = [sys.executable, ROOT / "client/mpctl.py", "--endpoint", f"http://127.0.0.1:{relay.server_port}",
                           "--token-file", self.state / "launcher.token", "run", "--no-tty", "--",
                           "/usr/bin/python3", "-c", "import sys; print('last output', flush=True); sys.exit(7)"]
                with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        self.assertTrue(submitted.wait(4), "The helper did not receive the launch")
                        self.approve(request)
                        out, err = process.communicate(timeout=4)
                        self.assertEqual(7, process.returncode, err)
                        self.assertEqual(b"last output\n", out)
                        self.assertEqual([ack_path, ack_path], attempts)
                        self.assertEqual([True], closed_before_retry)
                    finally:
                        stop_reply.set()
                        if process.poll() is None:
                            process.kill()
                            process.wait(5)
            finally:
                relay.shutdown()
                thread.join(timeout=3)
        with self.assertRaisesRegex(APIError, "Output cursor is no longer available"):
            self.launcher.call("GET", "/v1/requests/" + request["id"] + "/events?after=0")

    def test_cli_cancels_the_same_request_when_interrupted(self):
        upstream_port = self.port
        folder = pathlib.Path(self.temp.name) / "MacPermissionsFixture-interrupted-read"
        folder.mkdir()
        marker = folder / "probe.txt"
        marker.write_bytes(b"pending read")
        launch = ("run", "--no-tty", "--", "/usr/bin/true")
        read = ("read-fixture", marker)
        probe = ("probe", folder, "--wait")
        app, app_marker = self.app_fixture("interrupted-update")
        update = ("app-fixture-update", app)
        phases = [(read, "approval", signal.SIGHUP), (probe, "approval", signal.SIGHUP)]
        if self.expect_submission_lookup:
            phases.extend([(launch, "submission", signal.SIGINT), (launch, "lookup", signal.SIGTERM),
                           (read, "submission", signal.SIGINT), (read, "lookup", signal.SIGTERM),
                           (probe, "submission", signal.SIGINT), (probe, "lookup", signal.SIGTERM),
                           (update, "submission", signal.SIGINT), (update, "lookup", signal.SIGTERM)])
        for arguments, phase, number in phases:
            with self.subTest(action=arguments[0], phase=phase):
                traffic = []
                accepted = {}
                waiting = threading.Event()
                release = threading.Event()

                class HoldRequestReply(http.server.BaseHTTPRequestHandler):
                    def log_message(self, *args):
                        pass

                    def relay(self):
                        _, status, payload = forward_to_helper(self, upstream_port)
                        traffic.append((self.command, self.path))
                        if self.command == "POST" and self.path == "/v1/requests" and status == 200:
                            accepted.update(json.loads(payload))
                            if phase == "submission":
                                waiting.set()
                                release.wait(16)
                            if phase != "approval":
                                self.close_connection = True
                                return
                        lookup = self.command == "GET" and self.path.startswith("/v1/requests?submissionID=")
                        if phase == "lookup" and lookup and traffic.count(("GET", self.path)) == 1:
                            waiting.set()
                            release.wait(8)
                        route = "/v1/requests/" + accepted.get("id", "")
                        if phase == "approval":
                            if self.command == "GET" and self.path == route:
                                waiting.set()
                                release.wait(8)
                            if self.command == "POST" and self.path == route + "/cancel" and traffic.count(("POST", self.path)) == 1:
                                self.close_connection = True
                                return
                        self.send_response(status)
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        try:
                            self.wfile.write(payload)
                        except (BrokenPipeError, ConnectionResetError):
                            pass

                    do_GET = do_POST = relay

                with http.server.ThreadingHTTPServer(("127.0.0.1", 0), HoldRequestReply) as relay:
                    relay_thread = threading.Thread(target=relay.serve_forever, daemon=True)
                    relay_thread.start()
                    try:
                        command = [sys.executable, ROOT / "client/mpctl.py", "--endpoint", f"http://127.0.0.1:{relay.server_port}",
                                   "--token-file", self.state / "launcher.token", *arguments]
                        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                            try:
                                self.assertTrue(waiting.wait(6), "The relay did not hold the requested reply")
                                process.send_signal(number)
                                if phase == "lookup" and arguments[0] == "run":
                                    release.set()
                                out, err = process.communicate(timeout=6)
                                self.assertEqual(128 + number, process.returncode, err)
                                self.assertEqual(b"", out)
                            finally:
                                release.set()
                                if process.poll() is None:
                                    process.kill()
                                    process.wait(5)
                    finally:
                        relay.shutdown()
                        relay_thread.join(timeout=3)
                route = "/v1/requests/" + accepted["id"]
                cancelled = self.owner.call("GET", route)
                self.assertEqual("cancelled", cancelled["state"])
                self.assertNotIn("pid", cancelled)
                self.assertEqual(1, traffic.count(("POST", "/v1/requests")))
                self.assertEqual(2 if phase == "approval" else 1, traffic.count(("POST", route + "/cancel")))
                if phase != "approval":
                    lookups = traffic.count(("GET", "/v1/requests?submissionID=" + accepted["submissionID"]))
                    self.assertEqual(2 if phase == "lookup" and arguments[0] != "run" else 1, lookups)
                if arguments[0] == "app-fixture-update":
                    self.assertEqual("mac-permissions app fixture v1\n", app_marker.read_text())

    def test_cli_probe_wait_returns_the_approved_request(self):
        folder = pathlib.Path(self.temp.name) / "MacPermissionsFixture-waiting-probe"
        folder.mkdir()
        marker = folder / "probe.txt"
        marker.write_bytes(b"waiting probe fixture")
        cases = ((folder, "probe", ()), (marker, "read-fixture", ("--fixture-read",)))
        for path, operation, flags in cases:
            with self.subTest(operation=operation):
                command = [sys.executable, ROOT / "client/mpctl.py", "--endpoint", self.endpoint,
                           "--token-file", self.state / "launcher.token", "probe", path, "--wait", *flags]

                def pending():
                    history = self.owner.call("GET", "/v1/requests")["requests"]
                    return next((item for item in history if item["spec"].get("path") == str(path)), None)

                with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        request = eventually(pending, timeout=4)
                        self.assertEqual(operation, request["spec"]["operation"])
                        approved = self.approve(request)
                        out, err = process.communicate(timeout=4)
                        self.assertEqual(0, process.returncode, err)
                        self.assertEqual(approved, json.loads(out))
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.wait(5)

    def test_cli_closes_stalled_cancellation_replies_and_drains_output(self):
        upstream_port = self.port
        accepted = threading.Event()
        output_ready = threading.Event()
        final_poll_waiting = threading.Event()
        cancel_started = threading.Event()
        stop_reply = threading.Event()
        poll_closed = threading.Event()
        closed = [threading.Event(), threading.Event()]
        request = {}
        traffic = []
        closed_at_readback = []

        class SlowCancel(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def relay(self):
                _, status, payload = forward_to_helper(self, upstream_port)
                traffic.append((self.command, self.path))
                if self.command == "POST" and self.path == "/v1/requests" and status == 200:
                    request.update(json.loads(payload))
                    accepted.set()
                route = "/v1/requests/" + request.get("id", "")
                is_event_poll = self.path.startswith(route + "/events?") and status == 200
                events = json.loads(payload) if is_event_poll else {}
                slow_poll = not output_ready.is_set() and bool(events.get("events"))
                hold_final_poll = events.get("complete") and not final_poll_waiting.is_set()
                cancel_path = route + "/cancel"
                attempts = traffic.count(("POST", cancel_path))
                if self.command == "GET" and self.path == route and attempts == len(closed):
                    closed_at_readback.append(all(connection.wait(.2) for connection in [poll_closed, *closed]))
                slow_cancel = (self.command == "POST" and self.path == cancel_path and status == 200
                               and attempts <= len(closed))
                slow = poll_closed if slow_poll else closed[attempts - 1] if slow_cancel else None
                if slow:
                    payload = b" " * 256 + payload
                self.send_response(status)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if hold_final_poll:
                    final_poll_waiting.set()
                    stop_reply.wait(.3)
                if slow:
                    if slow_poll:
                        output_ready.set()
                    else:
                        cancel_started.set()
                    try:
                        for byte in payload:
                            self.wfile.write(bytes([byte]))
                            if stop_reply.wait(.03):
                                return
                    except (BrokenPipeError, ConnectionResetError):
                        slow.set()
                else:
                    self.wfile.write(payload)

            do_GET = do_POST = relay

        cli = "import mpctl, sys; mpctl.RECONNECT_WINDOW = .8; sys.exit(mpctl.main())"
        tool = (
            "import signal, sys\n"
            "def stop(signum, _frame):\n"
            "    print('during cancellation', flush=True)\n"
            "    sys.exit(128 + signum)\n"
            "signal.signal(signal.SIGTERM, stop)\n"
            "signal.alarm(12)\n"
            "print('before cancellation', flush=True)\n"
            "signal.pause()\n"
        )
        env = dict(os.environ, PYTHONPATH=str(ROOT / "client"))
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowCancel) as relay:
            thread = threading.Thread(target=relay.serve_forever, daemon=True)
            thread.start()
            try:
                command = [sys.executable, "-c", cli, "--endpoint", f"http://127.0.0.1:{relay.server_port}",
                           "--token-file", self.state / "launcher.token", "run", "--no-tty", "--",
                           "/usr/bin/python3", "-c", tool]
                with subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        self.assertTrue(accepted.wait(4), "The helper did not receive the launch")
                        self.approve(request)
                        self.assertTrue(output_ready.wait(4), "The CLI did not start polling the running command")
                        process.send_signal(signal.SIGINT)
                        self.assertTrue(cancel_started.wait(.45), "Cancellation waited behind a stalled output poll")
                        self.assertTrue(all(connection.wait(3) for connection in closed),
                                        "The CLI did not close both stalled cancellation replies")
                        self.assertTrue(final_poll_waiting.wait(3), "The CLI did not poll the final output")
                        process.send_signal(signal.SIGINT)
                        out, err = process.communicate(timeout=3)
                        self.assertEqual(143, process.returncode, err)
                        self.assertEqual(b"before cancellation\nduring cancellation\n", out)
                        self.assertNotIn(b"Could not confirm cancellation", err)
                    except BaseException:
                        if request:
                            try:
                                self.launcher.call("POST", "/v1/requests/" + request["id"] + "/cancel", {}, timeout=2)
                            except APIError:
                                pass
                        raise
                    finally:
                        stop_reply.set()
                        if process.poll() is None:
                            process.kill()
                            process.wait(5)
            finally:
                relay.shutdown()
                thread.join(timeout=3)
        route = "/v1/requests/" + request["id"]
        self.assertEqual(2, traffic.count(("POST", route + "/cancel")))
        self.assertEqual([True], closed_at_readback)
        self.assertEqual("cancelled", self.owner.call("GET", route)["state"])
        audit = [json.loads(line) for line in (self.state / "audit.jsonl").read_text().splitlines()]
        self.assertEqual(1, sum(entry["request"] == request["id"] and entry["action"] == "cancelled" for entry in audit))

    def test_cli_cancels_while_downstream_output_is_blocked(self):
        produced = pathlib.Path(self.temp.name) / "blocked-stdout-fixture-written"
        byte_count = 1024 * 1024
        tool = (
            "import pathlib, signal, sys\n"
            "signal.alarm(12)\n"
            "sys.stdout.buffer.write(b'x' * int(sys.argv[1]))\n"
            "sys.stdout.buffer.flush()\n"
            "pathlib.Path(sys.argv[2]).touch()\n"
            "signal.pause()\n"
        )
        command = [sys.executable, ROOT / "client/mpctl.py", "--endpoint", self.endpoint,
                   "--token-file", self.state / "launcher.token", "run", "--no-tty", "--",
                   "/usr/bin/python3", "-c", tool, str(byte_count), produced]

        def pending():
            history = self.owner.call("GET", "/v1/requests")["requests"]
            return next((item for item in history if item["spec"].get("args", [])[-1:] == [str(produced)]), None)

        route = None
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            try:
                request = eventually(pending, timeout=4)
                route = "/v1/requests/" + request["id"]
                self.approve(request)
                eventually(produced.exists, timeout=4)
                self.assertTrue(select.select([process.stdout], [], [], 3)[0], "The CLI did not start writing stdout")
                # Leave the pipe unread and give the CLI time to fill it before sending SIGINT.
                time.sleep(.1)
                process.send_signal(signal.SIGINT)
                eventually(lambda: self.owner.call("GET", route)["state"] == "cancelled", timeout=3)
                self.assertIsNone(process.poll(), "The CLI closed before stdout was read")
                out, err = process.communicate(timeout=4)
                self.assertEqual(143, process.returncode, err)
                self.assertEqual(byte_count, len(out))
                self.assertEqual(byte_count, out.count(b"x"))
            except BaseException:
                if route is not None:
                    try:
                        self.launcher.call("POST", route + "/cancel", {}, timeout=2)
                    except APIError:
                        pass
                if process.poll() is None:
                    process.kill()
                    process.wait(5)
                raise

    def test_cli_keeps_streaming_when_terminal_resize_reply_stalls(self):
        upstream_port = self.port
        request = {}
        launch_received = threading.Event()
        first_resize = threading.Event()
        first_reply_closed = threading.Event()
        release_latest_reply = threading.Event()
        duplicate_resize = threading.Event()
        stop_reply = threading.Event()
        sizes = []

        class SlowResize(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def relay(self):
                body, status, payload = forward_to_helper(self, upstream_port)
                if self.command == "POST" and self.path == "/v1/requests" and status == 200:
                    request.update(json.loads(payload))
                    launch_received.set()
                resize = self.command == "POST" and self.path == "/v1/requests/" + request.get("id", "") + "/resize"
                if resize:
                    sizes.append(json.loads(body))
                    if len(sizes) > 2:
                        duplicate_resize.set()
                slow = resize and status == 200 and len(sizes) == 1
                if slow:
                    payload = b" " * 256 + payload
                self.send_response(status)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if slow:
                    first_resize.set()
                    try:
                        for byte in payload:
                            self.wfile.write(bytes([byte]))
                            if stop_reply.wait(.03):
                                return
                    except (BrokenPipeError, ConnectionResetError):
                        first_reply_closed.set()
                else:
                    if resize and len(sizes) == 2:
                        release_latest_reply.wait(.4)
                    self.wfile.write(payload)

            do_GET = do_POST = relay

        master, terminal = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, terminal)
        tty.setraw(terminal)
        output = bytearray()

        def set_size(rows, cols):
            fcntl.ioctl(terminal, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

        def read_until(marker, timeout):
            deadline = time.monotonic() + timeout
            while marker not in output:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([master], [], [], remaining)[0]:
                    self.fail(f"The CLI did not stream {marker!r}. Received {bytes(output)!r}")
                output.extend(os.read(master, 4096))

        tool = (
            "import os, pathlib, signal, sys, time\n"
            "signal.alarm(12)\n"
            "release = pathlib.Path(sys.argv[1])\n"
            "last = None\n"
            "while not release.exists():\n"
            "    size = os.get_terminal_size(0)\n"
            "    if size != last:\n"
            "        print(f'{size.lines}x{size.columns}', flush=True)\n"
            "        last = size\n"
            "    time.sleep(.01)\n"
            "print('finished', flush=True)\n"
            "sys.exit(7)\n"
        )
        release = pathlib.Path(self.temp.name) / "finish-after-stalled-resize"
        env = dict(os.environ)
        env.pop("LINES", None)
        env.pop("COLUMNS", None)
        set_size(25, 90)

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowResize) as relay:
            thread = threading.Thread(target=relay.serve_forever, daemon=True)
            thread.start()
            try:
                command = [sys.executable, ROOT / "client/mpctl.py", "--endpoint", f"http://127.0.0.1:{relay.server_port}",
                           "--token-file", self.state / "launcher.token", "run", "--tty", "--",
                           "/usr/bin/python3", "-c", tool, release]
                with subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=terminal,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        self.assertTrue(launch_received.wait(4), "The helper did not receive the launch")
                        self.approve(request)
                        read_until(b"25x90", 4)
                        set_size(40, 120)
                        process.send_signal(signal.SIGWINCH)
                        self.assertTrue(first_resize.wait(3), "The helper did not resize the terminal")
                        read_until(b"40x120", .6)
                        self.assertFalse(first_reply_closed.is_set())
                        for rows, cols in [(41, 130), (42, 138), (43, 144)]:
                            set_size(rows, cols)
                            process.send_signal(signal.SIGWINCH)
                        self.assertTrue(first_reply_closed.wait(3), "The CLI left the stalled resize connection open")
                        read_until(b"43x144", 3)
                        process.send_signal(signal.SIGWINCH)
                        release_latest_reply.set()
                        self.assertFalse(duplicate_resize.wait(.3), "The CLI sent the same resize again after confirmation")
                        release.touch()
                        read_until(b"finished", 3)
                        _, err = process.communicate(timeout=3)
                        self.assertEqual(7, process.returncode, err)
                    finally:
                        stop_reply.set()
                        release_latest_reply.set()
                        release.touch()
                        if process.poll() is None:
                            process.kill()
                            process.wait(5)
            finally:
                relay.shutdown()
                thread.join(timeout=3)
        self.assertEqual([{"rows": 40, "cols": 120}, {"rows": 43, "cols": 144}], sizes)

    def test_cli_recovers_submissions_when_replies_stay_open(self):
        upstream_port = self.port
        folder = pathlib.Path(self.temp.name) / "MacPermissionsFixture-stalled-reply"
        folder.mkdir()
        marker = folder / "probe.txt"
        marker.write_bytes(b"fixture result\n")
        app, app_marker = self.app_fixture("stalled-update")
        script = """
import mpctl
import sys
mpctl.RECONNECT_WINDOW = .6
try:
    sys.exit(mpctl.main())
except (mpctl.APIError, OSError, ValueError) as error:
    print(error, file=sys.stderr)
    sys.exit(69)
"""
        cases = [("launch", ["run", "--no-tty", "--", "/usr/bin/printf", "launch result"], b"launch result"),
                 ("read", ["read-fixture", marker], marker.read_bytes()),
                 ("probe", ["probe", folder], None), ("app-update", ["app-fixture-update", app], None),
                 ("report", ["report", "--pid", str(os.getpid()), "--path", folder, "--errno", "1"], None)]
        for name, arguments, expected in cases:
            with self.subTest(operation=name):
                submit_path = "/v1/reports" if name == "report" else "/v1/requests"
                initial_state = "reported" if name == "report" else "pending"
                traffic = []
                submitted = []
                submission_received = threading.Event()
                lookup_started = threading.Event()
                stop_reply = threading.Event()

                class StalledSubmission(http.server.BaseHTTPRequestHandler):
                    def log_message(self, *args):
                        pass

                    def relay(self):
                        body, status, payload = forward_to_helper(self, upstream_port)
                        traffic.append((self.command, self.path))
                        submission = self.command == "POST" and self.path == submit_path and status == 200
                        if submission:
                            submitted.append((json.loads(payload), json.loads(body).get("submissionID")))
                            submission_received.set()
                        if self.command == "GET" and self.path.startswith("/v1/requests?submissionID="):
                            lookup_started.set()
                        self.send_response(status)
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        if submission:
                            try:
                                for byte in payload:
                                    self.wfile.write(bytes([byte]))
                                    if stop_reply.wait(.03):
                                        return
                            except (BrokenPipeError, ConnectionResetError):
                                pass
                        else:
                            self.wfile.write(payload)

                    do_GET = do_POST = relay

                with http.server.ThreadingHTTPServer(("127.0.0.1", 0), StalledSubmission) as relay:
                    thread = threading.Thread(target=relay.serve_forever, daemon=True)
                    thread.start()
                    try:
                        command = [sys.executable, "-c", script, "--endpoint", f"http://127.0.0.1:{relay.server_port}",
                                   "--token-file", self.state / "launcher.token", *arguments]
                        env = dict(os.environ, PYTHONPATH=str(ROOT / "client"))
                        with subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                              stderr=subprocess.PIPE) as process:
                            try:
                                self.assertTrue(submission_received.wait(4), "The helper did not receive the request")
                                self.assertEqual(1, len(submitted))
                                request, submission_id = submitted[0]
                                self.assertIsNotNone(submission_id, "The CLI omitted the submission ID")
                                self.assertTrue(lookup_started.wait(4), "CLI stayed blocked on the submission reply")
                                self.assertIn(("GET", "/v1/requests?submissionID=" + submission_id), traffic)
                                route = "/v1/requests/" + request["id"]
                                self.assertEqual(initial_state, self.owner.call("GET", route)["state"])
                                if self.expect_submission_lookup and expected is not None:
                                    self.approve(request)
                                out, err = process.communicate(timeout=5)
                                if self.expect_submission_lookup:
                                    self.assertEqual(0, process.returncode, err)
                                    if expected is None:
                                        self.assertEqual(request, json.loads(out))
                                        self.assertEqual(initial_state, self.owner.call("GET", route)["state"])
                                    else:
                                        self.assertEqual(expected, out)
                                else:
                                    self.assertEqual(69, process.returncode, err)
                                    self.assertIn(b"Could not confirm", err)
                                    self.assertEqual(b"", out)
                                    self.assertEqual(initial_state, self.owner.call("GET", route)["state"])
                                self.assertEqual(1, traffic.count(("POST", submit_path)))
                                if name == "app-update":
                                    self.assertEqual("mac-permissions app fixture v1\n", app_marker.read_text())
                                    if self.expect_submission_lookup:
                                        approved = self.approve(json.loads(out))
                                        self.assertEqual("succeeded", approved["state"])
                                        self.assertEqual("mac-permissions app fixture v2\n", app_marker.read_text())
                            finally:
                                stop_reply.set()
                                if process.poll() is None:
                                    process.kill()
                                    process.wait(5)
                    finally:
                        relay.shutdown()
                        thread.join(timeout=3)

    def test_09_loopback_http_auth_and_browser_boundary(self):
        for headers, expected in [({},401), ({"Authorization":"Bearer " + self.owner.token,"Origin":"https://attacker.invalid"},403),
                ({"Authorization":"Bearer " + self.owner.token,"Host":"attacker.invalid"},403)]:
            request = urllib.request.Request(self.endpoint + "/v1/status",headers=headers)
            with self.assertRaises(urllib.error.HTTPError) as failure:
                urllib.request.urlopen(request, timeout=5)
            self.assertEqual(expected, failure.exception.code)

    def test_10_report_preserves_uncertainty(self):
        result = self.launcher.call("POST", "/v1/reports", dict(pid=os.getpid(), path=self.temp.name, errno=1, operation="read"))
        self.assertEqual("reported", result["state"])
        self.assertNotIn("submissionID", result)
        self.assertEqual("reported-failure-cause-uncertain", result["spec"]["classification"])
        self.assertEqual(os.getpid(), result["spec"]["observedAncestry"][0]["pid"])

    def test_report_submission_lookup_preserves_one_record(self):
        submission_id = str(uuid.uuid4())
        body = dict(pid=os.getpid(), path=self.temp.name, errno=1, operation="read", submissionID=submission_id.upper())
        report = self.launcher.call("POST", "/v1/reports", body)
        self.assertEqual(submission_id, report.get("submissionID"))
        lookup = "/v1/requests?submissionID=" + submission_id
        self.assertEqual(report, self.launcher.call("GET", lookup))
        self.assertEqual(report, self.owner.call("GET", lookup))
        with self.assertRaisesRegex(APIError, "Submission ID is already in use"):
            self.launcher.call("POST", "/v1/reports", body)
        with self.assertRaisesRegex(APIError, "Submission ID is already in use"):
            self.launcher.call("POST", "/v1/requests", dict(operation="probe", path=self.temp.name, submissionID=submission_id))
        with self.assertRaisesRegex(APIError, "Invalid submission ID"):
            self.launcher.call("POST", "/v1/reports", dict(body, submissionID="invalid"))
        history = self.owner.call("GET", "/v1/requests")["requests"]
        self.assertEqual([report], [request for request in history if request.get("submissionID") == submission_id])

    def test_cli_report_returns_the_recorded_report(self):
        command = [sys.executable, ROOT / "client/mpctl.py", "--endpoint", self.endpoint,
                   "--token-file", self.state / "launcher.token", "report", "--pid", str(os.getpid()),
                   "--path", self.temp.name, "--errno", "1", "--operation", "read"]
        cli = subprocess.run(command, capture_output=True, text=True, timeout=4)
        self.assertEqual(0, cli.returncode, cli.stderr)
        report = json.loads(cli.stdout)
        self.assertEqual("reported", report["state"])
        self.assertEqual("reported-failure-cause-uncertain", report["spec"]["classification"])
        self.assertEqual(report, self.launcher.call("GET", "/v1/requests/" + report["id"]))
        self.assertEqual(self.expect_submission_lookup, "submissionID" in report)

    def test_11_live_protected_directory_probe_records_ancestry(self):
        path = str(pathlib.Path.home() / "Library/Mail")
        request = self.launcher.call("POST", "/v1/requests", dict(operation="probe", path=path))
        result = self.approve(request)["result"]
        self.assertEqual(self.helper.pid, result["ancestry"][0]["pid"])
        if result["errno"] in (1,13):
            self.assertEqual("confirmed-denial-cause-uncertain", result["classification"])
        elif result["errno"] == 0:
            self.assertEqual("operation-succeeded", result["classification"])
        else:
            self.assertEqual("unverified", result["classification"])
        evidence = BUILD_DIR / "evidence/integration-protected-directory.json"
        evidence.parent.mkdir(parents=True,exist_ok=True); evidence.write_text(json.dumps(result,indent=2))

    def test_12_argv0_is_preserved(self):
        target = pathlib.Path(self.temp.name) / "argv0-tool"
        source = target.with_suffix('.c')
        source.write_text('#include <stdio.h>\nint main(int argc, char **argv) { puts(argv[0]); return 0; }\n')
        subprocess.run(['xcrun','clang',str(source),'-o',str(target)],check=True)
        request = self.submit([],executable=str(target),argv0='custom argv zero')
        self.approve(request)
        self.assertEqual(b'custom argv zero\n',self.output(request)[0])

    def test_13_disposable_app_update_is_an_actual_write(self):
        app, marker = self.app_fixture("test")
        command = [sys.executable, ROOT / "client/mpctl.py", "--endpoint", self.endpoint,
                   "--token-file", self.state / "launcher.token", "app-fixture-update", app]
        cli = subprocess.run(command, capture_output=True, text=True, timeout=4)
        self.assertEqual(0, cli.returncode, cli.stderr)
        request = json.loads(cli.stdout)
        self.assertEqual("pending", request["state"])
        self.assertEqual("mac-permissions app fixture v1\n", marker.read_text())
        result=self.approve(request)
        self.assertEqual('succeeded',result['state'])
        self.assertEqual('mac-permissions app fixture v2\n',marker.read_text())
        self.assertEqual('operation-succeeded-permission-unverified',result['result']['classification'])
        self.assertEqual('grant-unverified',self.owner.call('GET','/v1/status')['permissions']['appManagement']['status'])

    def test_14_blocked_fixture_read_resumes_after_real_filesystem_repair(self):
        folder=pathlib.Path(self.temp.name)/'MacPermissionsFixture-resume';folder.mkdir()
        marker=folder/'probe.txt';marker.write_bytes(b'mac-permissions disposable fixture\n');marker.chmod(0)
        process=subprocess.Popen([sys.executable,str(ROOT/'client/mpctl.py'),'--endpoint',self.endpoint,'--token-file',str(self.state/'launcher.token'),
            'read-fixture',str(marker)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            def pending():
                return next((r for r in self.owner.call('GET','/v1/requests')['requests'] if r['state']=='pending' and r['spec'].get('path')==str(marker)),None)
            request=eventually(pending);result=self.approve(request)
            self.assertEqual('blocked',result['state']);self.assertEqual(13,result['result']['errno'])
            self.assertIsNone(process.poll())
            marker.chmod(0o600)
            self.owner.call('POST','/v1/requests/'+request['id']+'/retry',dict(fingerprint=request['fingerprint']))
            out,err=process.communicate(timeout=10)
            self.assertEqual(marker.read_bytes(),out);self.assertEqual(0,process.returncode)
        finally:
            if process.poll() is None:process.kill();process.wait()

    def test_read_fixture_releases_repeated_stalled_polls(self):
        upstream_port = self.port
        folder = pathlib.Path(self.temp.name) / "MacPermissionsFixture-repeated-polls"
        folder.mkdir()
        marker = folder / "probe.txt"
        marker.write_bytes(b"read after stalled polls\n")
        request = {}
        stalled = []
        closed = [threading.Event() for _ in range(3)]
        lock = threading.Lock()
        stop = threading.Event()
        cli = "import mpctl\nimport sys\nmpctl.RECONNECT_WINDOW = .5\nsys.exit(mpctl.main())"

        class RepeatedStalls(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def relay(self):
                _, status, payload = forward_to_helper(self, upstream_port)
                stall = None
                with lock:
                    if self.command == "POST" and self.path == "/v1/requests" and status == 200:
                        request.update(json.loads(payload))
                    if (self.command == "GET" and self.path == "/v1/requests/" + request.get("id", "")
                            and status == 200 and len(stalled) < len(closed)):
                        stall = closed[len(stalled)]
                        stalled.append(self.path)
                self.send_response(status)
                self.send_header("Content-Length", str(len(payload) if stall is None else 65_536))
                self.end_headers()
                if stall is None:
                    self.wfile.write(payload)
                    return
                try:
                    while not stop.wait(.03):
                        self.wfile.write(b" ")
                except (BrokenPipeError, ConnectionResetError):
                    stall.set()

            do_GET = do_POST = relay

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), RepeatedStalls) as relay:
            thread = threading.Thread(target=relay.serve_forever, daemon=True)
            thread.start()
            try:
                command = [sys.executable, "-c", cli, "--endpoint", f"http://127.0.0.1:{relay.server_port}",
                           "--token-file", self.state / "launcher.token", "read-fixture", marker]
                env = dict(os.environ, PYTHONPATH=str(ROOT / "client"))
                with subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as process:
                    try:
                        for dropped in closed:
                            self.assertTrue(dropped.wait(4), "A timed-out poll left its connection open")
                        self.assertIsNone(process.poll())
                        self.approve(request)
                        out, err = process.communicate(timeout=4)
                        self.assertEqual(0, process.returncode, err)
                        self.assertEqual(marker.read_bytes(), out)
                        self.assertEqual(["/v1/requests/" + request["id"]] * len(closed), stalled)
                    finally:
                        stop.set()
                        if process.poll() is None:
                            process.kill()
                            process.wait(5)
            finally:
                relay.shutdown()
                thread.join(timeout=3)

    def test_15_read_reconnects_after_helper_restart_with_fresh_approval(self):
        folder=pathlib.Path(self.temp.name)/'MacPermissionsFixture-reconnect';folder.mkdir()
        marker=folder/'probe.txt';marker.write_bytes(b'mac-permissions disposable fixture\n');marker.chmod(0)
        process=subprocess.Popen([sys.executable,str(ROOT/'client/mpctl.py'),'--endpoint',self.endpoint,'--token-file',str(self.state/'launcher.token'),
            'read-fixture',str(marker)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            def pending():
                return next((r for r in self.owner.call('GET','/v1/requests')['requests'] if r['state']=='pending' and r['spec'].get('path')==str(marker)),None)
            first=eventually(pending);self.assertEqual('blocked',self.approve(first)['state'])
            self.helper.terminate();self.helper.wait(6);time.sleep(.3)
            self.assertIsNone(process.poll())
            type(self).helper = self.start_helper()
            def restarted():
                try:return self.owner.call('GET','/v1/status')
                except APIError:return None
            eventually(restarted)
            second=eventually(pending);self.assertNotEqual(first['id'],second['id'])
            marker.chmod(0o600);self.approve(second)
            out,err=process.communicate(timeout=10)
            self.assertEqual(marker.read_bytes(),out);self.assertEqual(0,process.returncode)
            self.assertIn(b'fresh owner approval',err)
        finally:
            if process.poll() is None:process.kill();process.wait()

    def test_read_fixture_recovers_an_accepted_request_after_a_lost_reply(self):
        folder = pathlib.Path(self.temp.name) / "MacPermissionsFixture-lost-reply"
        folder.mkdir()
        marker = folder / "probe.txt"
        marker.write_bytes(b"disposable read\n")
        upstream_port = self.port
        traffic = []
        submitted = []
        followup = threading.Event()

        class DropReadReply(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def relay(self):
                body, status, payload = forward_to_helper(self, upstream_port)
                traffic.append((self.command, self.path))
                if self.command == "POST" and self.path == "/v1/requests" and status == 200:
                    submitted.append((json.loads(payload), json.loads(body).get("submissionID")))
                    if len(submitted) == 1:
                        self.close_connection = True
                        return
                    followup.set()
                if self.command == "GET" and self.path.startswith("/v1/requests?submissionID="):
                    followup.set()
                self.send_response(status)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = relay

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), DropReadReply) as relay:
            thread = threading.Thread(target=relay.serve_forever, daemon=True)
            thread.start()
            try:
                command = [sys.executable, ROOT / "client/mpctl.py", "--endpoint", f"http://127.0.0.1:{relay.server_port}",
                           "--token-file", self.state / "launcher.token", "read-fixture", marker]
                with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                    try:
                        self.assertTrue(followup.wait(6), "The CLI did not respond to the dropped reply")
                        self.assertEqual(1, len(submitted), "The CLI submitted a second read for approval")
                        first, submission_id = submitted[0]
                        self.assertIsInstance(submission_id, str)
                        self.assertIn(("GET", "/v1/requests?submissionID=" + submission_id), traffic)
                        if self.expect_submission_lookup:
                            self.assertEqual("succeeded", self.approve(first)["state"])
                        out, err = process.communicate(timeout=6)
                        if self.expect_submission_lookup:
                            self.assertEqual(0, process.returncode, err)
                            self.assertEqual(marker.read_bytes(), out)
                        else:
                            self.assertEqual(69, process.returncode, err)
                            self.assertEqual(b"", out)
                            self.assertIn(b"Could not confirm read submission", err)
                            request = self.owner.call("GET", "/v1/requests/" + first["id"])
                            self.assertEqual("pending", request["state"])
                        self.assertEqual(1, traffic.count(("POST", "/v1/requests")))
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.wait(5)
            finally:
                relay.shutdown()
                thread.join(timeout=3)

    def test_16_late_cancel_preserves_completed_and_denied_requests(self):
        for state, code in (("succeeded", 0), ("failed", 7), ("denied", None)):
            with self.subTest(state=state):
                request = self.submit(["-c", f"raise SystemExit({code})"])
                route = "/v1/requests/" + request["id"]
                if code is None:
                    self.owner.call("POST", route + "/deny", dict(fingerprint=request["fingerprint"]))
                else:
                    self.approve(request)
                    self.assertEqual(code, self.output(request)[2]["exitCode"])

                self.assertEqual({"ok": True}, self.launcher.call("POST", route + "/cancel", {}))
                result = self.owner.call("GET", route)
                self.assertEqual(state, result["state"])
                self.assertEqual(code, result.get("exitCode"))

    def test_cli_recovers_recorded_actions_after_lost_replies(self):
        upstream_port = self.port
        traffic = []
        action_route = None
        stale_view = None
        trickle_reply = False
        stop_reply = threading.Event()

        class DropActionReply(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def relay(self):
                nonlocal stale_view
                _, status, payload = forward_to_helper(self, upstream_port)
                traffic.append((self.command, self.path))
                action_reply = self.command == "POST" and self.path == action_route and status == 200
                if action_reply and not trickle_reply:
                    self.close_connection = True
                    return
                if (stale_view is not None and self.command == "GET" and
                        self.path + "/approve" == action_route and ("POST", action_route) in traffic):
                    payload = json.dumps(stale_view).encode()
                    stale_view = None
                self.send_response(status)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if action_reply:
                    try:
                        for byte in payload:
                            self.wfile.write(bytes([byte]))
                            if stop_reply.wait(.03):
                                return
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                else:
                    self.wfile.write(payload)

            do_GET = do_POST = relay

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), DropActionReply) as relay:
            thread = threading.Thread(target=relay.serve_forever, daemon=True)
            thread.start()
            try:
                cases = [("approve", "succeeded", False), ("deny", "denied", False), ("retry", "blocked", False),
                         ("cancel", "cancelled", False), ("approve", "succeeded", True)]
                for action, state, trickle_reply in cases:
                    with self.subTest(action=action, slow_reply=trickle_reply):
                        path = self.temp.name + "/missing" if action == "retry" else self.temp.name
                        request = self.owner.call("POST", "/v1/requests", {"operation": "probe", "path": path})
                        if action == "retry":
                            request = self.approve(request)
                            self.assertEqual("blocked", request["state"])
                        route = "/v1/requests/" + request["id"]
                        action_route = route + "/" + action
                        stale_view = request if action == "approve" else None
                        traffic.clear()
                        token = "launcher.token" if action == "cancel" else "owner.token"
                        command = [sys.executable, ROOT / "client/mpctl.py"]
                        if trickle_reply:
                            script = "import mpctl\nimport sys\nmpctl.RECONNECT_WINDOW = .6\nsys.exit(mpctl.main())"
                            command = [sys.executable, "-c", script]
                        command.extend(["--endpoint", f"http://127.0.0.1:{relay.server_port}",
                                        "--token-file", self.state / token, action, request["id"]])
                        env = dict(os.environ, PYTHONPATH=str(ROOT / "client")) if trickle_reply else None
                        result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=4 if trickle_reply else 15)
                        self.assertEqual(1, traffic.count(("POST", action_route)))
                        actual = self.owner.call("GET", route)
                        self.assertEqual(state, actual["state"])
                        self.assertEqual(0, result.returncode, result.stderr)
                        expected = {"ok": True} if action in ("deny", "cancel") else actual
                        self.assertEqual(expected, json.loads(result.stdout))
                        if action == "approve":
                            self.assertIsNone(stale_view)
                            self.assertEqual(3, traffic.count(("GET", route)))
                        if action == "retry":
                            self.assertGreater(actual["result"]["time"], request["result"]["time"])
            finally:
                stop_reply.set()
                relay.shutdown()
                thread.join(timeout=3)

    def test_17_repeated_cancel_records_one_decision(self):
        request = self.submit(["-c", "raise AssertionError('should not run')"])
        route = "/v1/requests/" + request["id"]
        for _ in range(2):
            self.assertEqual({"ok": True}, self.launcher.call("POST", route + "/cancel", {}))
        self.assertEqual("cancelled", self.owner.call("GET", route)["state"])
        events = [json.loads(line) for line in (self.state / "audit.jsonl").read_text().splitlines()]
        self.assertEqual(["requested", "cancelled"], [e["action"] for e in events if e["request"] == request["id"]])

    def test_18_oversized_fixture_reports_validation_error_and_can_be_retried(self):
        folder = pathlib.Path(self.temp.name) / "MacPermissionsFixture-size"
        folder.mkdir()
        marker = folder / "probe.txt"
        marker.write_bytes(b"x" * 257)
        request = self.launcher.call("POST", "/v1/requests", {"operation": "read-fixture", "path": str(marker)})

        blocked = self.approve(request)
        result = blocked["result"]
        self.assertEqual("blocked", blocked["state"])
        self.assertEqual(errno.EINVAL, result["errno"])
        self.assertEqual(os.strerror(errno.EINVAL), result["error"])
        self.assertEqual("unverified", result["classification"])
        self.assertNotIn("data", result)

        fixture_bytes = bytes(range(256))
        marker.write_bytes(fixture_bytes)
        route = "/v1/requests/" + request["id"]
        retried = self.owner.call("POST", route + "/retry", {"fingerprint": request["fingerprint"]})
        self.assertEqual("succeeded", retried["state"])
        self.assertEqual(0, retried["result"]["errno"])
        self.assertEqual(fixture_bytes, base64.b64decode(retried["result"]["data"]))
        evidence = self.owner.call("GET", "/v1/status")["permissions"]["fullDiskAccess"]
        self.assertEqual("unverified-global", evidence["status"])
        self.assertEqual(retried["result"], evidence["lastOperation"])

    def test_19_open_only_diagnostics_do_not_wait_for_a_pipe_writer(self):
        pipe = pathlib.Path(self.temp.name) / "diagnostic-pipe"
        os.mkfifo(pipe, 0o600)
        request = self.launcher.call("POST", "/v1/requests", {"operation": "probe", "path": str(pipe)})
        result = self.approve(request)
        self.assertEqual("succeeded", result["state"])
        self.assertEqual(0, result["result"]["errno"])
        self.assertNotIn("data", result["result"])

        command = [sys.executable, str(ROOT / "client/mpctl.py"), "--endpoint", self.endpoint,
                   "--token-file", str(self.state / "launcher.token"), "diagnose", str(pipe)]
        local = subprocess.run(command, capture_output=True, text=True, timeout=4)
        self.assertEqual(0, local.returncode, local.stderr)
        self.assertEqual(0, json.loads(local.stdout)["errno"])

    def test_20_pty_can_be_cancelled_immediately_after_approval(self):
        request = self.submit(["10"], executable="/bin/sleep", tty=True)
        route = "/v1/requests/" + request["id"]
        self.approve(request)
        self.launcher.call("POST", route + "/cancel", {})
        self.assertEqual(143, self.output(request, timeout=4)[2]["exitCode"])
        self.assertEqual("cancelled", self.owner.call("GET", route)["state"])

    def test_21_finished_command_completes_when_descendant_holds_output_open(self):
        descendant = (
            "import signal, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "print('descendant ready', flush=True)\n"
            "time.sleep(15)\n"
        )
        target = (
            "import subprocess, sys\n"
            "child = subprocess.Popen([sys.executable, '-c', sys.argv[1]], stdout=subprocess.PIPE)\n"
            "sys.stdout.buffer.write(child.stdout.readline())\n"
        )
        request = self.submit(["-c", target, descendant])
        self.approve(request)
        stdout, stderr, completed = self.output(request, timeout=6)
        self.assertEqual((b"descendant ready\n", b"", 0), (stdout, stderr, completed["exitCode"]))

    def test_22_cancel_escalates_after_output_closes(self):
        heartbeat = pathlib.Path(self.temp.name) / "cancel-heartbeat"
        descendant = (
            "import pathlib, signal, sys, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "heartbeat = pathlib.Path(sys.argv[1])\n"
            "deadline = time.monotonic() + 15\n"
            "while time.monotonic() < deadline and not heartbeat.with_suffix('.stop').exists():\n"
            "    with heartbeat.open('ab') as file:\n"
            "        file.write(b'.')\n"
            "    time.sleep(.05)\n"
        )
        target = (
            "import subprocess, sys, time\n"
            "subprocess.Popen([sys.executable, '-c', *sys.argv[1:]],\n"
            "                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
            "time.sleep(15)\n"
        )
        request = self.submit(["-c", target, descendant, str(heartbeat)])
        try:
            self.approve(request)
            eventually(heartbeat.exists)
            route = "/v1/requests/" + request["id"]
            self.launcher.call("POST", route + "/cancel", {})
            self.assertEqual(143, self.output(request, timeout=6)[2]["exitCode"])
            size = heartbeat.stat().st_size
            time.sleep(.25)
            self.assertEqual(size, heartbeat.stat().st_size)
        finally:
            heartbeat.with_suffix(".stop").touch()


if __name__ == "__main__":
    unittest.main(verbosity=2)
