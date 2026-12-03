import base64
import io
import pathlib
import sys
import threading
import unittest
from argparse import Namespace
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "client"))
from mpctl import APIError, acknowledge_output, run


class RunCLI(unittest.TestCase):
    def setUp(self):
        self.client = mock.Mock()
        self.client.submit.return_value = {"id": "test-request"}
        self.route = "/v1/requests/test-request"
        self.options = Namespace(command=["/usr/bin/true"], cwd="/", tty=False,
                                 no_tty=True, failure_json=None)

    def test_drains_output_when_launch_has_already_stopped(self):
        cases = [("succeeded", 0, False, {}), ("failed", 9, False, APIError("Connection closed")),
                 ("cancelled", 143, True, {})]
        for state, code, tty, acknowledgement in cases:
            with self.subTest(state=state):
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
                thread.assert_called_once_with(target=mock.ANY, daemon=True)
                self.assertEqual(self.client.call.call_args_list, [
                    mock.call("GET", self.route),
                    mock.call("GET", self.route + "/events?after=0"),
                    mock.call("GET", self.route + "/events?after=" + str(len(events)), timeout=1),
                ])

    def test_final_ack_wait_has_a_deadline(self):
        with mock.patch("mpctl.threading.Thread") as worker:
            acknowledge_output(self.client, self.route, 4)
        worker.assert_called_once_with(target=mock.ANY, daemon=True)
        worker.return_value.start.assert_called_once_with()
        worker.return_value.join.assert_called_once_with(timeout=1)

    def test_still_rejects_unlaunched_requests(self):
        for state in ("denied", "cancelled"):
            with self.subTest(state=state):
                self.client.reset_mock()
                self.client.call.side_effect = [{"state": state}, {"ok": True}]
                with mock.patch.object(sys, "stderr", io.StringIO()):
                    with self.assertRaisesRegex(APIError, "Launch did not start: " + state):
                        run(self.client, self.options)
                self.assertEqual(self.client.call.call_args_list, [
                    mock.call("GET", self.route),
                    mock.call("POST", self.route + "/cancel", {}),
                ])
