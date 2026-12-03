import base64
import io
import pathlib
import signal
import socket
import sys
import threading
import time
import unittest
from argparse import Namespace
from threading import Thread
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "client"))
from api import Client, InvalidResponse
from mpctl import (APIError, PathRequest, Unavailable, acknowledge_output, bounded_request, perform_request_action,
                   probe, read_existing_request, read_fixture, recover_submission, run, send_input, submit_with_receipt)


class RequestActions(unittest.TestCase):
    def setUp(self):
        self.client = mock.Mock()
        self.request_id = "6ec81331-a0e8-437a-a886-d2f1e3a01eef"
        self.route = "/v1/requests/" + self.request_id
        self.request = {"id": self.request_id, "fingerprint": "a" * 64, "state": "pending"}
        capture = mock.patch.object(sys, "stderr", io.StringIO())
        capture.start()
        self.addCleanup(capture.stop)

    def test_leaves_a_definitive_rejection_to_the_helper(self):
        rejection = APIError("Approval expired or already used", 409)
        self.client.call.side_effect = [self.request, rejection]
        with self.assertRaises(APIError) as failure:
            perform_request_action(self.client, self.request_id, "approve")
        self.assertIs(rejection, failure.exception)
        self.assertEqual(2, self.client.call.call_count)

    def test_malformed_acknowledgement_is_checked_against_history(self):
        self.client.call.side_effect = [self.request, {"ok": "true"}, dict(self.request, state="denied")]
        self.assertEqual({"ok": True}, perform_request_action(self.client, self.request_id, "deny"))
        self.assertEqual([
            mock.call("GET", self.route, timeout=mock.ANY),
            mock.call("POST", self.route + "/deny", {"fingerprint": self.request["fingerprint"]}, timeout=mock.ANY),
            mock.call("GET", self.route, timeout=2),
        ], self.client.call.call_args_list)

    def test_does_not_accept_an_approval_recorded_before_the_action(self):
        self.client.call.side_effect = [dict(self.request, state="succeeded"), Unavailable("Reply lost")]
        with self.assertRaisesRegex(Unavailable, "prior state was succeeded"):
            perform_request_action(self.client, self.request_id, "approve")
        self.assertEqual(2, self.client.call.call_count)

    def test_cancel_distinguishes_acknowledged_and_unconfirmed_no_ops(self):
        cancelled = dict(self.request, state="cancelled")
        self.client.call.side_effect = [cancelled, {"ok": True}, cancelled, Unavailable("Reply lost")]
        self.assertEqual({"ok": True}, perform_request_action(self.client, self.request_id, "cancel"))
        with self.assertRaisesRegex(Unavailable, "prior state was cancelled"):
            perform_request_action(self.client, self.request_id, "cancel")
        self.assertEqual([
            mock.call("GET", self.route, timeout=mock.ANY),
            mock.call("POST", self.route + "/cancel", {}, timeout=mock.ANY),
            mock.call("GET", self.route, timeout=mock.ANY),
            mock.call("POST", self.route + "/cancel", {}, timeout=mock.ANY),
        ], self.client.call.call_args_list)

    def test_expired_action_worker_does_not_start_a_request(self):
        request = mock.Mock()
        with mock.patch("mpctl.RECONNECT_WINDOW", .05), mock.patch("mpctl.threading.Thread") as worker:
            with self.assertRaisesRegex(Unavailable, "Timed out waiting for the action reply"):
                bounded_request(request, "Timed out waiting for the action reply.", request_timeout=2)
        worker.call_args.kwargs["target"]()
        request.assert_not_called()

    def test_initial_read_deadline_prevents_an_unverified_action(self):
        release = threading.Event()
        completed = threading.Event()

        def slow_read(*args, **options):
            try:
                release.wait(.7)
                return self.request
            finally:
                completed.set()

        self.client.call.side_effect = slow_read
        try:
            with mock.patch("mpctl.RECONNECT_WINDOW", .1):
                with self.assertRaisesRegex(Unavailable, "Timed out reading the request before sending the action"):
                    perform_request_action(self.client, self.request_id, "approve")
            self.assertFalse(completed.is_set())
            self.client.call.assert_called_once_with("GET", self.route, timeout=mock.ANY)
        finally:
            release.set()
            completed.wait(1)

    def test_rejects_a_different_fingerprint_during_recovery(self):
        self.client.call.side_effect = [self.request, Unavailable("Reply lost"),
                                        dict(self.request, fingerprint="b" * 64, state="succeeded")]
        with self.assertRaisesRegex(Unavailable, "did not return matching request evidence"):
            perform_request_action(self.client, self.request_id, "approve")
        self.assertEqual(3, self.client.call.call_count)

    def test_retry_requires_a_new_result_when_it_stays_blocked(self):
        blocked = dict(self.request, state="blocked", result={"time": 100.0, "errno": 1})
        malformed = dict(blocked, result={"time": float("inf"), "errno": 1})
        self.client.call.side_effect = [blocked, Unavailable("Reply lost"), malformed]
        with mock.patch("mpctl.bounded_request_lookup", side_effect=lambda lookup, *args, **options: lookup(timeout=2)):
            with self.assertRaisesRegex(Unavailable, "Could not confirm retry"):
                perform_request_action(self.client, self.request_id, "retry")
        self.assertEqual(["GET", "POST", "GET"], [call.args[0] for call in self.client.call.call_args_list])


class RunCLI(unittest.TestCase):
    def setUp(self):
        self.client = mock.Mock()
        self.client.submit.return_value = {"id": "test-request"}
        self.route = "/v1/requests/test-request"
        self.submission_id = "6ec81331-a0e8-437a-a886-d2f1e3a01eef"
        self.submission_lookup = "/v1/requests?submissionID=" + self.submission_id
        self.options = Namespace(command=["/usr/bin/true"], cwd="/", tty=False,
                                 no_tty=True, failure_json=None)

    @staticmethod
    def inline_thread(*, target, daemon, name=None):
        if name == "mpctl-cancellation":
            return Thread(target=target, daemon=daemon, name=name)
        return SimpleNamespace(start=target, join=lambda timeout: None)

    def test_drains_output_when_launch_has_already_stopped(self):
        cases = [("succeeded", 0, False, {}), ("failed", 9, False, APIError("Connection closed")),
                 ("failed", 9, False, RuntimeError("Could not decode the final acknowledgement")),
                 ("cancelled", 143, True, {})]
        for state, code, tty, acknowledgement in cases:
            with self.subTest(state=state, acknowledgement=type(acknowledgement).__name__):
                self.options.tty = tty
                self.options.no_tty = not tty
                chunks = [("stdout", b"finished\xff")]
                if not tty:
                    chunks.append(("stderr", b"child diagnostic"))
                events = [{"stream": stream, "data": base64.b64encode(data).decode()} for stream, data in chunks]
                self.client.reset_mock()
                self.client.call.side_effect = [
                    {"state": state, "pid": 1234},
                    {"events": events, "next": len(events), "complete": True, "exitCode": code},
                    acknowledgement,
                    {"ok": True},
                ]
                stdout = io.TextIOWrapper(io.BytesIO(), write_through=True)
                stderr = io.TextIOWrapper(io.BytesIO(), write_through=True)
                stdin = mock.Mock()
                with stdout, stderr, mock.patch.multiple(sys, stdin=stdin, stdout=stdout, stderr=stderr):
                    with mock.patch("mpctl.termios.tcgetattr") as terminal, \
                            mock.patch("mpctl.threading.Thread", wraps=threading.Thread) as thread:
                        self.assertEqual(run(self.client, self.options), code)
                    self.assertEqual(stdout.buffer.getvalue(), b"finished\xff")
                    if not tty:
                        self.assertIn(b"child diagnostic", stderr.buffer.getvalue())
                terminal.assert_not_called()
                unnamed = mock.call(target=mock.ANY, daemon=True)
                dispatcher = mock.call(target=mock.ANY, name="mpctl-cancellation", daemon=True)
                self.assertEqual([unnamed, dispatcher, unnamed, unnamed, unnamed], thread.call_args_list)
                self.assertEqual(self.client.call.call_args_list, [
                    mock.call("GET", self.route, abort=mock.ANY, timeout=mock.ANY),
                    mock.call("GET", self.route + "/events?after=0", abort=mock.ANY, timeout=mock.ANY),
                    mock.call("GET", self.route + "/events?after=" + str(len(events)), abort=mock.ANY, timeout=mock.ANY),
                ])

    def test_final_ack_wait_has_a_deadline(self):
        with mock.patch("mpctl.time.monotonic", return_value=40), \
                mock.patch("mpctl.read_reply", side_effect=Unavailable("Reply lost")) as poll:
            acknowledge_output(self.client, self.route, 4)
        self.assertEqual([mock.call(self.client, self.route + "/events?after=4", timeout=.5, deadline=41)] * 2,
                         poll.call_args_list)

    def test_unreadable_launch_reply_recovers_the_same_accepted_request(self):
        self.client.submit.side_effect = InvalidResponse("Helper returned an invalid JSON response")
        self.client.call.side_effect = [
            {"id": "test-request", "submissionID": self.submission_id},
            {"state": "failed", "pid": 1234},
            {"events": [], "next": 0, "complete": True, "exitCode": 9},
        ]
        with mock.patch("mpctl.uuid.uuid4", return_value=self.submission_id), \
                mock.patch.object(sys, "stderr", io.StringIO()):
            self.assertEqual(9, run(self.client, self.options))
        self.client.submit.assert_called_once()
        self.assertEqual(self.submission_id, self.client.submit.call_args.kwargs["submissionID"])
        self.assertEqual(self.client.call.call_args_list, [
            mock.call("GET", self.submission_lookup, abort=mock.ANY, timeout=2),
            mock.call("GET", self.route, abort=mock.ANY, timeout=mock.ANY),
            mock.call("GET", self.route + "/events?after=0", abort=mock.ANY, timeout=mock.ANY),
        ])

    def test_lost_launch_reply_against_a_legacy_helper_never_reposts(self):
        self.client.submit.side_effect = Unavailable("Connection reset")
        self.client.call.side_effect = APIError("Unknown route or request", 409)
        with mock.patch("mpctl.uuid.uuid4", return_value=self.submission_id), \
                mock.patch.object(sys, "stderr", io.StringIO()):
            with self.assertRaisesRegex(Unavailable, "Could not confirm launch submission"):
                run(self.client, self.options)
        self.client.submit.assert_called_once()
        self.client.call.assert_called_once_with("GET", self.submission_lookup, abort=mock.ANY, timeout=2)

    def test_empty_fixture_request_id_recovers_the_accepted_read(self):
        accepted = {"id": "test-request", "submissionID": self.submission_id}
        self.client.call.side_effect = [{"id": ""}, accepted]
        with mock.patch("mpctl.uuid.uuid4", return_value=self.submission_id), \
                mock.patch.object(sys, "stderr", io.StringIO()):
            self.assertEqual(accepted, PathRequest(self.client, "read-fixture", "/fixture/probe.txt").submit())
        self.assertEqual([
            mock.call("POST", "/v1/requests", {"operation": "read-fixture", "path": "/fixture/probe.txt",
                                               "submissionID": self.submission_id}, before_transmit=mock.ANY,
                      abort=mock.ANY, timeout=mock.ANY),
            mock.call("GET", self.submission_lookup, abort=mock.ANY, timeout=2),
        ], self.client.call.call_args_list)

    def test_report_recovers_after_a_receipt_with_the_wrong_state(self):
        body = dict(pid=1234, path="/fixture", errno=1, submissionID=self.submission_id)
        accepted = {"id": "test-request", "submissionID": self.submission_id, "state": "reported"}
        self.client.call.side_effect = [dict(accepted, state="pending"), accepted]
        with mock.patch.object(sys, "stderr", io.StringIO()):
            self.assertEqual(accepted, submit_with_receipt(self.client, "/v1/reports", body,
                                                           kind="report", expected_state="reported"))
        self.assertEqual([
            mock.call("POST", "/v1/reports", body, before_transmit=None, abort=mock.ANY, timeout=mock.ANY),
            mock.call("GET", self.submission_lookup, abort=mock.ANY, timeout=2),
        ], self.client.call.call_args_list)

    def test_interrupt_while_fixture_read_is_prepared_does_not_dispatch(self):
        release = threading.Event()
        finished = threading.Event()
        dispatched = threading.Event()
        previous = signal.getsignal(signal.SIGINT)

        def call(method, path, body=None, **options):
            if path == "/v1/status":
                return {}
            self.assertEqual(("POST", "/v1/requests"), (method, path))
            try:
                signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)
                self.assertTrue(release.wait(3))
                options["before_transmit"]()
                dispatched.set()
                return {"id": "test-request"}
            finally:
                finished.set()

        self.client.call.side_effect = call
        try:
            self.assertEqual(130, read_fixture(self.client, "/fixture/probe.txt"))
        finally:
            release.set()
            self.assertTrue(finished.wait(3))
        self.assertFalse(dispatched.is_set())
        self.assertEqual(previous, signal.getsignal(signal.SIGINT))
        self.assertEqual(["/v1/status", "/v1/requests"], [entry.args[1] for entry in self.client.call.call_args_list])

    def test_interrupted_fixture_read_against_a_legacy_helper_never_reposts(self):
        def call(method, path, body=None, **options):
            if path == "/v1/status":
                return {}
            if method == "POST":
                options["before_transmit"]()
                signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
            self.assertEqual(self.submission_lookup, path)
            raise APIError("Unknown route or request", 409)

        self.client.call.side_effect = call
        with mock.patch("mpctl.uuid.uuid4", return_value=self.submission_id), \
                mock.patch.object(sys, "stderr", io.StringIO()):
            with self.assertRaisesRegex(Unavailable, "Could not confirm cancellation of read submission"):
                read_fixture(self.client, "/fixture/probe.txt")
        self.assertEqual(["/v1/status", "/v1/requests", self.submission_lookup],
                         [entry.args[1] for entry in self.client.call.call_args_list])

    def test_interrupt_during_fixture_read_connect_does_not_lookup_unsent_request(self):
        with mock.patch("api.credential", return_value="a" * 64):
            client = Client("http://127.0.0.1:43187", "unused")
        open_http = client.opener.open
        release = threading.Event()
        lookups = []

        def open_request(request, **options):
            if request.selector == "/v1/status":
                return io.BytesIO(b"{}")
            if request.get_method() == "GET":
                lookups.append(request.selector)
                raise APIError("Unknown route or request", 409)
            return open_http(request, **options)

        connection, peer = socket.socketpair()
        with connection, peer:
            def connect(*args, **options):
                signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)
                self.assertTrue(release.wait(3))
                return connection

            try:
                with mock.patch.object(client.opener, "open", side_effect=open_request), \
                        mock.patch("api.socket.create_connection", side_effect=connect), \
                        mock.patch.object(sys, "stderr", io.StringIO()):
                    self.assertEqual(130, read_fixture(client, "/fixture/probe.txt"))
            finally:
                release.set()
            peer.settimeout(2)
            self.assertEqual(b"", peer.recv(1))
        self.assertEqual([], lookups)

    def test_completed_fixture_read_ignores_signal_during_handler_restoration(self):
        numbers = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
        original_handlers = {number: signal.getsignal(number) for number in numbers}
        install = signal.signal
        delivered = False

        def install_handler(number, handler):
            nonlocal delivered
            old = install(number, handler)
            if number == signal.SIGINT and handler == original_handlers[number]:
                delivered = True
                signal.raise_signal(signal.SIGTERM)
            return old

        self.client.call.side_effect = [{}, {"id": "test-request"},
                                       {"state": "succeeded", "result": {"data": "b2s="}}]
        stdout = io.TextIOWrapper(io.BytesIO(), write_through=True)
        try:
            with stdout, mock.patch("mpctl.signal.signal", side_effect=install_handler), \
                    mock.patch.multiple(sys, stdout=stdout, stderr=io.StringIO()):
                self.assertEqual(0, read_fixture(self.client, "/fixture/probe.txt"))
                self.assertEqual(b"ok", stdout.buffer.getvalue())
            self.assertTrue(delivered)
            self.assertEqual(original_handlers, {number: signal.getsignal(number) for number in numbers})
        finally:
            for number, handler in original_handlers.items():
                install(number, handler)

    def test_completed_fixture_read_keeps_exit_status_when_return_is_interrupted(self):
        previous_trace = sys.gettrace()
        delivered = False

        def signal_on_return(frame, event, result):
            nonlocal delivered
            if (not delivered and event == "return" and result == 0
                    and frame.f_globals.get("__name__") == "mpctl" and frame.f_code.co_name == "read"):
                delivered = True
                signal.raise_signal(signal.SIGTERM)
            return signal_on_return

        self.client.call.side_effect = [{}, {"id": "test-request"},
                                       {"state": "succeeded", "result": {"data": "b2s="}}, {"ok": True}]
        stdout = io.TextIOWrapper(io.BytesIO(), write_through=True)
        with stdout, mock.patch.multiple(sys, stdout=stdout, stderr=io.StringIO()):
            try:
                sys.settrace(signal_on_return)
                self.assertEqual(0, read_fixture(self.client, "/fixture/probe.txt"))
            finally:
                sys.settrace(previous_trace)
            self.assertEqual(b"ok", stdout.buffer.getvalue())
        self.assertTrue(delivered)
        self.assertEqual(["/v1/status", "/v1/requests", self.route],
                         [entry.args[1] for entry in self.client.call.call_args_list])

    def test_submission_lookup_rejects_an_empty_request_id(self):
        self.client.call.return_value = {"id": "", "submissionID": self.submission_id}
        with self.assertRaisesRegex(APIError, "did not return the matching submission"):
            recover_submission(self.client, self.submission_id)

    def test_probe_wait_failure_cancels_the_known_request(self):
        self.client.call.side_effect = [{"id": "test-request", "state": "pending"}, {"ok": True}]
        failure = Unavailable("Approval poll timed out")
        with mock.patch("mpctl.wait_request", side_effect=failure):
            with self.assertRaises(Unavailable) as raised:
                probe(self.client, "/fixture", fixture_read=False, wait=True)
        self.assertIs(failure, raised.exception)
        self.assertEqual([("POST", "/v1/requests"), ("POST", self.route + "/cancel")],
                         [entry.args[:2] for entry in self.client.call.call_args_list])

    def test_probe_interrupted_while_flushing_its_receipt_cancels_pending_request(self):
        request = {"id": "test-request", "state": "pending"}
        self.client.call.side_effect = [request, {"ok": True}]
        stdout = io.StringIO()
        with mock.patch.object(sys, "stdout", stdout), \
                mock.patch.object(stdout, "flush", side_effect=lambda: signal.raise_signal(signal.SIGTERM)):
            self.assertEqual(143, probe(self.client, "/fixture", fixture_read=False, wait=False))
        self.assertEqual([("POST", "/v1/requests"), ("POST", self.route + "/cancel")],
                         [entry.args[:2] for entry in self.client.call.call_args_list])

    def test_interrupt_during_submission_cancels_the_recovered_request(self):
        previous = signal.getsignal(signal.SIGINT)

        def interrupt_submit(*args, **options):
            options["before_transmit"]()
            signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
            self.fail("The interrupt did not stop waiting for the launch reply")

        self.client.submit.side_effect = interrupt_submit
        self.client.call.side_effect = [
            {"id": "test-request", "submissionID": self.submission_id},
            {"ok": True},
            {"state": "cancelled"},
        ]
        with mock.patch("mpctl.uuid.uuid4", return_value=self.submission_id), \
                mock.patch.object(sys, "stderr", io.StringIO()):
            self.assertEqual(130, run(self.client, self.options))
        self.assertEqual(previous, signal.getsignal(signal.SIGINT))
        self.client.submit.assert_called_once()
        self.assertEqual(self.client.call.call_args_list, [
            mock.call("GET", self.submission_lookup, abort=mock.ANY, timeout=2),
            mock.call("POST", self.route + "/cancel", {}, abort=mock.ANY, timeout=mock.ANY),
            mock.call("GET", self.route, abort=mock.ANY, timeout=mock.ANY),
        ])

    def test_uses_terminal_readback_after_both_cancellation_replies_are_lost(self):
        def interrupt_submit(*args, **options):
            options["before_transmit"]()
            signal.getsignal(signal.SIGINT)(signal.SIGINT, None)

        cases = (({"state": "cancelled"}, 130), ({"state": "succeeded", "pid": 1234}, 0),
                 ({"state": "failed", "pid": 1234}, 7))
        for terminal, exit_status in cases:
            with self.subTest(state=terminal["state"]):
                self.client.reset_mock()
                self.client.submit.side_effect = interrupt_submit
                replies = [
                    {"id": "test-request", "submissionID": self.submission_id, "state": "pending"},
                    Unavailable("First cancellation reply lost"),
                    Unavailable("Second cancellation reply lost"),
                    dict(terminal, id="test-request"),
                ]
                calls = [
                    mock.call("GET", self.submission_lookup, abort=mock.ANY, timeout=2),
                    mock.call("POST", self.route + "/cancel", {}, abort=mock.ANY, timeout=mock.ANY),
                    mock.call("POST", self.route + "/cancel", {}, abort=mock.ANY, timeout=mock.ANY),
                    mock.call("GET", self.route, abort=mock.ANY, timeout=mock.ANY),
                ]
                if "pid" in terminal:
                    event = {"stream": "stdout", "data": base64.b64encode(b"finished\n").decode()}
                    replies.extend([{"events": [event], "next": 1, "complete": True, "exitCode": exit_status}, {}])
                    calls.extend([mock.call("GET", self.route + "/events?after=0", abort=mock.ANY, timeout=mock.ANY),
                                  mock.call("GET", self.route + "/events?after=1", abort=mock.ANY, timeout=mock.ANY)])
                self.client.call.side_effect = replies
                stdout = io.TextIOWrapper(io.BytesIO(), write_through=True)
                with stdout, mock.patch("mpctl.uuid.uuid4", return_value=self.submission_id), \
                        mock.patch.multiple(sys, stdout=stdout, stderr=io.StringIO()):
                    self.assertEqual(exit_status, run(self.client, self.options))
                    self.assertEqual(b"finished\n" if "pid" in terminal else b"", stdout.buffer.getvalue())
                self.assertEqual(calls, self.client.call.call_args_list)

    def test_interrupt_during_worker_start_prevents_late_launch_dispatch(self):
        def interrupt_start():
            signal.getsignal(signal.SIGINT)(signal.SIGINT, None)

        with mock.patch("mpctl.threading.Thread") as worker:
            worker.return_value.start.side_effect = interrupt_start
            self.assertEqual(130, run(self.client, self.options))
        worker.assert_called_once()
        worker.call_args.kwargs["target"]()
        self.client.submit.assert_not_called()
        self.client.call.assert_not_called()

    def test_interrupt_while_request_is_prepared_skips_dispatch_and_lookup(self):
        preparing, proceed, finished, sent = (threading.Event() for _ in range(4))
        start_thread = threading.Thread.start
        workers = 0

        def prepare(*args, **options):
            try:
                preparing.set()
                self.assertTrue(proceed.wait(3))
                before_transmit = options.get("before_transmit")
                if before_transmit is not None:
                    before_transmit()
                sent.set()
                return {"id": "test-request"}
            finally:
                finished.set()

        def start(worker):
            nonlocal workers
            start_thread(worker)
            workers += 1
            if workers == 1:
                try:
                    self.assertTrue(preparing.wait(3))
                    signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
                finally:
                    proceed.set()

        self.client.submit.side_effect = prepare
        self.client.call.side_effect = APIError("No launch receipt", 409)
        with mock.patch("mpctl.threading.Thread.start", autospec=True, side_effect=start), \
                mock.patch.object(sys, "stderr", io.StringIO()):
            self.assertEqual(130, run(self.client, self.options))
        self.assertTrue(finished.wait(3))
        self.assertFalse(sent.is_set())
        self.client.call.assert_not_called()

    def test_lost_early_cancellation_reply_recovers_and_drains_running_tool(self):
        def interrupt_submit(*args, **options):
            options["before_transmit"]()
            signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)

        self.client.submit.side_effect = interrupt_submit
        output = {"stream": "stdout", "data": base64.b64encode(b"before cancellation\n").decode()}
        self.client.call.side_effect = [
            {"id": "test-request", "submissionID": self.submission_id, "state": "running", "pid": 1234},
            Unavailable("Cancellation reply lost"),
            {"ok": True},
            {"state": "cancelled", "pid": 1234},
            {"events": [output], "next": 1, "complete": True, "exitCode": 143},
            {},
        ]
        stdout = io.TextIOWrapper(io.BytesIO(), write_through=True)
        with stdout, mock.patch("mpctl.uuid.uuid4", return_value=self.submission_id), \
                mock.patch.multiple(sys, stdout=stdout, stderr=io.StringIO()):
            self.assertEqual(143, run(self.client, self.options))
            self.assertEqual(b"before cancellation\n", stdout.buffer.getvalue())
        self.client.submit.assert_called_once()
        self.assertEqual(self.client.call.call_args_list, [
            mock.call("GET", self.submission_lookup, abort=mock.ANY, timeout=2),
            mock.call("POST", self.route + "/cancel", {}, abort=mock.ANY, timeout=mock.ANY),
            mock.call("POST", self.route + "/cancel", {}, abort=mock.ANY, timeout=mock.ANY),
            mock.call("GET", self.route, abort=mock.ANY, timeout=mock.ANY),
            mock.call("GET", self.route + "/events?after=0", abort=mock.ANY, timeout=mock.ANY),
            mock.call("GET", self.route + "/events?after=1", abort=mock.ANY, timeout=mock.ANY),
        ])

    def test_later_signal_can_cancel_after_the_connection_recovers(self):
        cancellations = 0
        polls = 0

        def workers(**options):
            if options.get("name") == "mpctl-cancellation":
                return Thread(**options)
            return mock.Mock()

        def call(method, path, body=None, *, abort=None, timeout=None):
            nonlocal cancellations, polls
            if path == self.route:
                return {"state": "running", "pid": 1234}
            if path.endswith("/cancel"):
                self.assertIsNot(threading.main_thread(), threading.current_thread())
                cancellations += 1
                if cancellations < 3:
                    raise Unavailable("Connection interrupted")
                return {"ok": True}
            self.assertEqual(self.route + "/events?after=0", path)
            polls += 1
            self.assertLessEqual(polls, 3)
            if cancellations < 3:
                signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
                return {"events": [], "next": 0, "complete": False}
            return {"events": [], "next": 0, "complete": True, "exitCode": 143}

        self.client.call.side_effect = call
        with mock.patch("mpctl.threading.Thread", side_effect=workers), mock.patch("mpctl.time.sleep"), \
                mock.patch("mpctl.bounded_request", side_effect=lambda request, *args, **options: request(timeout=10)), \
                mock.patch.object(sys, "stderr", io.StringIO()):
            self.assertEqual(143, run(self.client, self.options))
        self.assertEqual(3, cancellations)
        self.assertEqual(3, polls)

    def test_signal_cancels_pending_launch_while_an_approval_poll_is_blocked(self):
        release_poll = threading.Event()
        poll_returned = threading.Event()
        status_reads = 0

        def call(method, path, body=None, **options):
            nonlocal status_reads
            if method == "POST":
                self.assertEqual(self.route + "/cancel", path)
                self.assertFalse(poll_returned.is_set(), "Cancellation waited for the blocked poll")
                return {"ok": True}
            self.assertEqual(self.route, path)
            status_reads += 1
            if status_reads == 1:
                signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)
                release_poll.wait(2)
                poll_returned.set()
                return {"state": "pending"}
            return {"state": "cancelled"}

        self.client.call.side_effect = call
        try:
            with mock.patch.object(sys, "stderr", io.StringIO()), mock.patch("mpctl.RECONNECT_WINDOW", .8):
                self.assertEqual(130, run(self.client, self.options))
            self.assertEqual(2, status_reads)
        finally:
            release_poll.set()
            self.assertTrue(poll_returned.wait(2))

    def test_submission_lookup_deadline_bounds_a_slow_response(self):
        release = threading.Event()
        completed = threading.Event()

        def slow_lookup(*args, **options):
            try:
                release.wait(.7)
                return {"id": "test-request", "submissionID": self.submission_id}
            finally:
                completed.set()

        self.client.call.side_effect = slow_lookup
        try:
            with mock.patch("mpctl.RECONNECT_WINDOW", .1):
                with self.assertRaisesRegex(Unavailable, "Timed out looking up the submitted request"):
                    recover_submission(self.client, self.submission_id)
            self.assertFalse(completed.is_set())
            self.client.call.assert_called_once()
        finally:
            release.set()
            completed.wait(1)

    def test_missing_request_after_disconnect_ends_recovery_without_replay(self):
        self.client.call.side_effect = [Unavailable("Connection reset"),
                                        APIError("Unknown route or request", 409)]
        with mock.patch("mpctl.time.sleep"), mock.patch.object(sys, "stderr", io.StringIO()):
            with self.assertRaisesRegex(APIError, "Unknown route or request"):
                read_existing_request(self.client, self.route)
        self.assertEqual(self.client.call.call_args_list, [
            mock.call("GET", self.route, abort=mock.ANY, timeout=mock.ANY),
            mock.call("GET", self.route, abort=mock.ANY, timeout=mock.ANY),
        ])

    def test_recovery_stops_at_the_approval_deadline(self):
        now = 0

        def sleep(delay):
            nonlocal now
            now += delay

        clock = SimpleNamespace(monotonic=lambda: now, sleep=sleep)
        self.client.call.side_effect = Unavailable("Connection reset")
        with mock.patch("mpctl.time", clock), mock.patch.object(sys, "stderr", io.StringIO()):
            with self.assertRaisesRegex(Unavailable, "Could not reconnect to the same request"):
                read_existing_request(self.client, self.route, deadline=.4)
        self.assertEqual(.4, now)
        self.assertEqual(self.client.call.call_args_list, [
            mock.call("GET", self.route, abort=mock.ANY, timeout=.4),
            mock.call("GET", self.route, abort=mock.ANY, timeout=.2),
        ])

    def test_in_progress_poll_respects_the_approval_deadline(self):
        release = threading.Event()
        completed = threading.Event()

        def slow_poll(*args, **options):
            try:
                release.wait(1)
                return {"state": "pending"}
            finally:
                completed.set()

        self.client.call.side_effect = slow_poll
        try:
            with mock.patch.object(sys, "stderr", io.StringIO()):
                with self.assertRaisesRegex(Unavailable, "Could not reconnect to the same request"):
                    read_existing_request(self.client, self.route, deadline=time.monotonic() + .1)
            self.assertFalse(completed.is_set())
            self.client.call.assert_called_once_with("GET", self.route, abort=mock.ANY, timeout=mock.ANY)
            self.assertLessEqual(self.client.call.call_args.kwargs["timeout"], .1)
        finally:
            release.set()
            completed.wait(1)

    def test_retries_the_same_sequenced_input_frame_after_a_lost_reply(self):
        self.client.call.side_effect = [Unavailable("Input reply lost"), {"ok": True, "nextSequence": 1}]
        path = self.route + "/input"
        body = {"sequence": 0, "data": "dHlwZWQ=", "eof": False}
        with mock.patch("mpctl.time.sleep"), mock.patch.object(sys, "stderr", io.StringIO()):
            send_input(self.client, path, b"typed", 0, threading.Event())
        self.assertEqual(self.client.call.call_args_list, [
            mock.call("POST", path, body, abort=mock.ANY, timeout=mock.ANY),
            mock.call("POST", path, body, abort=mock.ANY, timeout=mock.ANY),
        ])
        self.assertLessEqual(self.client.call.call_args.kwargs["timeout"], 2)

    def test_invalid_sequence_acknowledgement_does_not_retry_input(self):
        self.client.call.return_value = {"ok": True, "nextSequence": True}
        with self.assertRaisesRegex(Unavailable, "did not acknowledge"):
            send_input(self.client, self.route + "/input", b"typed", 0, threading.Event())
        self.client.call.assert_called_once()

    def test_unreadable_sequence_acknowledgement_is_reported_as_uncertain(self):
        with mock.patch("api.credential", return_value="a" * 64):
            client = Client("http://127.0.0.1:43187", "unused")
        with mock.patch.object(client.opener, "open", return_value=io.BytesIO(b"[]")) as reply:
            with self.assertRaisesRegex(Unavailable, "Could not confirm delivery"):
                send_input(client, self.route + "/input", b"typed", 0, threading.Event())
        reply.assert_called_once()

    def test_invalid_legacy_acknowledgement_is_reported_without_retry(self):
        self.client.call.return_value = {"ok": False}
        with self.assertRaisesRegex(Unavailable, "Could not confirm delivery of the input frame"):
            send_input(self.client, self.route + "/input", b"typed", None, threading.Event())
        self.client.call.assert_called_once()

    def test_partial_input_write_is_reported_as_uncertain(self):
        self.client.call.side_effect = APIError("The input frame was partially delivered", 409)
        with self.assertRaisesRegex(Unavailable, "Could not confirm delivery"):
            send_input(self.client, self.route + "/input", b"typed", 0, threading.Event())
        self.client.call.assert_called_once()

    def test_definite_closed_input_keeps_the_tool_running(self):
        failure = APIError("Target input closed", 409)
        self.client.call.side_effect = failure
        with self.assertRaises(APIError) as raised:
            send_input(self.client, self.route + "/input", b"typed", 0, threading.Event())
        self.assertIs(failure, raised.exception)
        self.client.call.assert_called_once()

    def test_uncertain_input_is_reported_and_not_retransmitted(self):
        self.client.call.side_effect = [
            {"state": "running", "pid": 1234},
            Unavailable("Input reply lost"),
            {"events": [], "next": 0, "complete": False},
            {"ok": True},
        ]

        with mock.patch("mpctl.threading.Thread", side_effect=self.inline_thread), \
                mock.patch("mpctl.os.read", return_value=b"some input"), \
                mock.patch.object(sys, "stdin", mock.Mock()), mock.patch.object(sys, "stderr", io.StringIO()):
            with self.assertRaisesRegex(APIError, "Could not confirm delivery of input"):
                run(self.client, self.options)
        self.assertEqual(self.client.call.call_args_list, [
            mock.call("GET", self.route, abort=mock.ANY, timeout=mock.ANY),
            mock.call("POST", self.route + "/input", {"data": "c29tZSBpbnB1dA==", "eof": False},
                      abort=mock.ANY, timeout=mock.ANY),
            mock.call("GET", self.route + "/events?after=0", abort=mock.ANY, timeout=mock.ANY),
            mock.call("POST", self.route + "/cancel", {}, abort=mock.ANY, timeout=mock.ANY),
        ])

    def test_uncertain_input_still_drains_all_output_after_exit(self):
        first = {"stream": "stdout", "data": base64.b64encode(b"first\n").decode()}
        second = {"stream": "stdout", "data": base64.b64encode(b"second\n").decode()}
        self.client.call.side_effect = [
            {"state": "running", "pid": 1234},
            Unavailable("Input reply lost"),
            {"events": [first], "next": 1, "complete": False, "exitCode": 9},
            {"events": [second], "next": 2, "complete": True, "exitCode": 9},
            {},
        ]
        stdout = io.TextIOWrapper(io.BytesIO(), write_through=True)
        with stdout, mock.patch.multiple(sys, stdin=mock.Mock(), stdout=stdout, stderr=io.StringIO()), \
                mock.patch("mpctl.threading.Thread", side_effect=self.inline_thread), \
                mock.patch("mpctl.os.read", return_value=b"some input"):
            self.assertEqual(9, run(self.client, self.options))
            self.assertEqual(b"first\nsecond\n", stdout.buffer.getvalue())
        self.assertEqual(self.client.call.call_args_list, [
            mock.call("GET", self.route, abort=mock.ANY, timeout=mock.ANY),
            mock.call("POST", self.route + "/input", {"data": "c29tZSBpbnB1dA==", "eof": False},
                      abort=mock.ANY, timeout=mock.ANY),
            mock.call("GET", self.route + "/events?after=0", abort=mock.ANY, timeout=mock.ANY),
            mock.call("GET", self.route + "/events?after=1", abort=mock.ANY, timeout=mock.ANY),
            mock.call("GET", self.route + "/events?after=2", abort=mock.ANY, timeout=mock.ANY),
        ])

    def test_uncertain_input_checks_for_exit_after_a_stale_output_poll(self):
        feed = None

        def worker(*, target, daemon, name=None):
            nonlocal feed
            if getattr(target, "__name__", None) == "feed":
                feed = target
                return SimpleNamespace(start=lambda: None)
            return self.inline_thread(target=target, daemon=daemon, name=name)

        first = {"stream": "stdout", "data": base64.b64encode(b"first\n").decode()}
        second = {"stream": "stdout", "data": base64.b64encode(b"second\n").decode()}

        def poll(_client, path, **options):
            if path == self.route:
                return {"state": "running", "pid": 1234}
            if path.endswith("after=0"):
                feed()
                return {"events": [first], "next": 1}
            self.assertEqual(self.route + "/events?after=1", path)
            return {"events": [second], "next": 2, "complete": True, "exitCode": 9}

        self.client.call.side_effect = [Unavailable("Input reply timed out"), {"ok": True}]
        stdout = io.TextIOWrapper(io.BytesIO(), write_through=True)
        with stdout, mock.patch.multiple(sys, stdin=mock.Mock(), stdout=stdout, stderr=io.StringIO()), \
                mock.patch("mpctl.threading.Thread", side_effect=worker), \
                mock.patch("mpctl.os.read", return_value=b"some input"), \
                mock.patch("mpctl.read_existing_request", side_effect=poll):
            self.assertEqual(9, run(self.client, self.options))
            self.assertEqual(b"first\nsecond\n", stdout.buffer.getvalue())
        self.assertEqual([self.route + "/input", self.route + "/events?after=2"],
                         [call.args[1] for call in self.client.call.call_args_list])

    def test_still_rejects_unlaunched_requests(self):
        for state in ("denied", "cancelled"):
            with self.subTest(state=state):
                self.client.reset_mock()
                self.client.call.side_effect = [{"state": state}, {"ok": True}]
                with mock.patch.object(sys, "stderr", io.StringIO()):
                    with self.assertRaisesRegex(APIError, "Launch did not start: " + state):
                        run(self.client, self.options)
                self.assertEqual(self.client.call.call_args_list, [
                    mock.call("GET", self.route, abort=mock.ANY, timeout=mock.ANY),
                    mock.call("POST", self.route + "/cancel", {}, abort=mock.ANY, timeout=mock.ANY),
                ])
