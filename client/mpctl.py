#!/usr/bin/env python3
import argparse
import base64
import json
import os
import pathlib
import queue
import shutil
import signal
import sys
import threading
import time
import termios
import tty
import uuid
from functools import partial

from api import APIError, InvalidResponse, Unavailable, Client, RequestAbort, default_token

RECONNECT_WINDOW = 10
RESIZE_REPLY_TIMEOUT = 1
OUTPUT_ACK_TIMEOUT = 1
REQUEST_ACTION_STATES = {
    "approve": (("pending",), ("running", "succeeded", "blocked", "failed")),
    "deny": (("pending", "blocked"), ("denied",)),
    "retry": (("blocked",), ("succeeded", "blocked")),
    "cancel": (("pending", "blocked", "running"), ("cancelled",)),
}


class SubmissionInterrupted(Exception):
    pass


class PathRequestInterrupted(Exception):
    pass


class PollInterrupted(Exception):
    pass


class RequestSubmission:
    def __init__(self, interrupted):
        self.id = str(uuid.uuid4())
        self._interrupted = interrupted
        self._lock = threading.Lock()
        self._started = False

    def begin(self):
        with self._lock:
            if self._interrupted.is_set():
                raise SubmissionInterrupted()
            self._started = True

    def started(self):
        with self._lock:
            return self._started


def connection_interrupted(error):
    return isinstance(error, Unavailable) or error.status in (502, 503, 504)


def reply_unavailable(error):
    return connection_interrupted(error) or isinstance(error, InvalidResponse)


def retry_session_operation(operation, *, interrupted=None, deadline=None, report_reconnect=True):
    recover_until = None
    last_error = None
    while True:
        options = {}
        if recover_until is not None:
            if interrupted is not None and interrupted.is_set():
                raise last_error
            remaining = recover_until - time.monotonic()
            if remaining <= 0:
                raise Unavailable("Could not reconnect to the same request.") from last_error
            options["timeout"] = min(2, remaining)
        try:
            value = operation(**options)
        except APIError as error:
            if not connection_interrupted(error) or (interrupted is not None and interrupted.is_set()):
                raise
            last_error = error
            if recover_until is None:
                recover_until = time.monotonic() + RECONNECT_WINDOW
                if deadline is not None:
                    recover_until = min(recover_until, deadline)
                if report_reconnect:
                    print("Helper connection interrupted. Waiting for the same request.", file=sys.stderr)
            remaining = recover_until - time.monotonic()
            if remaining > 0:
                time.sleep(min(.2, remaining))
        else:
            if report_reconnect and recover_until is not None and (interrupted is None or not interrupted.is_set()):
                print("Reconnected to the same request.", file=sys.stderr)
            return value


def bounded_http_request(request, *, timeout=None, deadline=None, await_reply=None):
    timeout = RECONNECT_WINDOW if timeout is None else timeout
    reply_deadline = time.monotonic() + timeout
    if deadline is not None:
        reply_deadline = min(reply_deadline, deadline)
    abort = RequestAbort()
    try:
        return bounded_request(partial(request, abort=abort),
                               "Timed out waiting for the helper reply.", request_timeout=timeout,
                               deadline=reply_deadline, await_reply=await_reply)
    finally:
        abort.abort()


def read_reply(client, path, *, timeout=None, deadline=None):
    return bounded_http_request(partial(client.call, "GET", path), timeout=timeout, deadline=deadline)


def read_existing_request(client, path, *, interrupted=None, deadline=None, await_reply=None):
    get = partial(client.call, "GET", path)

    def poll(**options):
        return bounded_http_request(get, deadline=deadline, await_reply=await_reply, **options)

    return retry_session_operation(poll, interrupted=interrupted, deadline=deadline)


def has_request_id(request):
    request_id = request.get("id")
    return isinstance(request_id, str) and bool(request_id)


def bounded_request(request, timeout_message, *, request_timeout, deadline=None, retry_reads=False,
                    report_reconnect=True, await_reply=None):
    if deadline is None:
        deadline = time.monotonic() + RECONNECT_WINDOW
    stopped = threading.Event()
    outcome = queue.SimpleQueue()

    def attempt(**_options):
        remaining = deadline - time.monotonic()
        if stopped.is_set() or remaining <= 0:
            raise Unavailable(timeout_message)
        return request(timeout=min(request_timeout, remaining))

    def receive_reply():
        try:
            if retry_reads:
                value = retry_session_operation(attempt, interrupted=stopped, deadline=deadline,
                                                report_reconnect=report_reconnect)
            else:
                value = attempt()
        except Exception as failure:
            outcome.put(failure)
        else:
            outcome.put(value)

    try:
        # A reply that arrives in small chunks can outlast the socket timeout.
        threading.Thread(target=receive_reply, daemon=True).start()
        receive = outcome.get if await_reply is None else partial(await_reply, outcome)
        result = receive(timeout=max(0, deadline - time.monotonic()))
    except queue.Empty:
        raise Unavailable(timeout_message) from None
    finally:
        stopped.set()
    if isinstance(result, Exception):
        raise result
    return result


def bounded_request_lookup(lookup, timeout_message, *, request_timeout=2, report_reconnect=True):
    return bounded_request(lookup, timeout_message, request_timeout=request_timeout,
                           retry_reads=True, report_reconnect=report_reconnect)


def recover_submission(client, submission_id):
    path = "/v1/requests?submissionID=" + submission_id
    abort = RequestAbort()

    def lookup(**options):
        try:
            request = client.call("GET", path, abort=abort, **options)
        except APIError as error:
            if error.status == 409 and str(error) == "Unknown submission":
                raise Unavailable(str(error), error.status) from error
            raise
        if request.get("submissionID") != submission_id or not has_request_id(request):
            raise APIError("The helper did not return the matching submission.")
        return request

    try:
        return bounded_request_lookup(lookup, "Timed out looking up the submitted request.")
    finally:
        abort.abort()


def submit_with_receipt(client, path, body, *, kind, before_transmit=None, expected_state=None):
    submission_id = body["submissionID"]
    post = partial(client.call, "POST", path, body, before_transmit=before_transmit)

    def validate(request):
        if not has_request_id(request):
            raise InvalidResponse("The helper did not return a request ID.")
        if request.get("submissionID", submission_id) != submission_id:
            raise InvalidResponse("The helper did not return the matching submission.")
        if expected_state is not None and request.get("state") != expected_state:
            raise InvalidResponse(f"The helper did not return a request in the {expected_state} state.")
        return request

    try:
        return validate(bounded_http_request(post))
    except APIError as error:
        if not reply_unavailable(error):
            raise
    print(f"{kind.capitalize()} request reply unavailable. Looking up submission {submission_id}", file=sys.stderr)
    try:
        return validate(recover_submission(client, submission_id))
    except APIError as error:
        raise Unavailable(f"Could not confirm {kind} submission {submission_id}. {error}") from error


def has_new_attempt(before, current):
    before_result, current_result = before.get("result"), current.get("result")
    if not isinstance(before_result, dict) or not isinstance(current_result, dict):
        return False
    previous_time, current_time = before_result.get("time"), current_result.get("time")
    return (type(previous_time) in (int, float) and type(current_time) in (int, float)
            and 0 < previous_time < current_time < float("inf"))


def perform_request_action(client, request_id, action):
    request_id = str(uuid.UUID(request_id))
    route = "/v1/requests/" + request_id
    before = bounded_request_lookup(lambda **options: client.call("GET", route, **options),
                                    "Timed out reading the request before sending the action.",
                                    request_timeout=RECONNECT_WINDOW)
    fingerprint, before_state = before.get("fingerprint"), before.get("state")
    if (before.get("id") != request_id or not isinstance(fingerprint, str) or not fingerprint
            or not isinstance(before_state, str)):
        raise InvalidResponse("The helper did not return the matching request, fingerprint, and state.")
    body = {} if action == "cancel" else {"fingerprint": fingerprint}

    initial_states, outcome_states = REQUEST_ACTION_STATES[action]
    returns_acknowledgement = action in ("cancel", "deny")

    def matches_request(value):
        return value.get("id") == request_id and value.get("fingerprint") == fingerprint

    try:
        response = bounded_request(lambda **options: client.call("POST", route + "/" + action, body, **options),
                                   "Timed out waiting for the action reply.", request_timeout=RECONNECT_WINDOW)
        if returns_acknowledgement:
            confirmed = response.get("ok") is True
        else:
            confirmed = matches_request(response) and response.get("state") in outcome_states
        if not confirmed:
            raise InvalidResponse("The helper returned an invalid action response.")
        return response
    except APIError as error:
        if not reply_unavailable(error):
            raise
        if before_state not in initial_states:
            raise Unavailable(f"Could not confirm {action} for request {request_id}. "
                              f"The prior state was {before_state}.") from error

    def lookup(**options):
        current = client.call("GET", route, **options)
        state = current.get("state")
        if not matches_request(current) or not isinstance(state, str):
            raise InvalidResponse("The helper did not return matching request evidence.")
        if state in outcome_states:
            if action != "retry" or state != "blocked" or has_new_attempt(before, current):
                return {"ok": True} if returns_acknowledgement else current
        if state in initial_states:
            raise Unavailable(f"The helper still reports {state}.")
        raise APIError(f"The helper recorded {state}.")

    print(f"Reply to {action} unavailable. Checking request {request_id}.", file=sys.stderr)
    try:
        return bounded_request_lookup(lookup, "Timed out looking up the action outcome.", report_reconnect=False)
    except APIError as error:
        raise Unavailable(f"Could not confirm {action} for request {request_id}. {error}") from error


def send_input(client, path, data, sequence, interrupted):
    body = dict(data=base64.b64encode(data).decode(), eof=not data)
    post = partial(client.call, "POST", path, body)
    if sequence is None:
        try:
            if bounded_http_request(post).get("ok") is not True:
                raise InvalidResponse("The helper did not acknowledge the input frame.")
        except APIError as error:
            if not reply_unavailable(error):
                raise
            raise Unavailable("Could not confirm delivery of the input frame.") from error
        return

    body["sequence"] = sequence
    delivery_uncertain = False

    def send(**options):
        nonlocal delivery_uncertain
        try:
            return bounded_http_request(post, **options)
        except APIError as error:
            delivery_uncertain = delivery_uncertain or connection_interrupted(error)
            raise

    try:
        acknowledgement = retry_session_operation(send, interrupted=interrupted)
    except APIError as error:
        input_closed = error.status == 409 and str(error) in ("Input is closed", "Target input closed")
        if input_closed and not delivery_uncertain:
            raise
        raise Unavailable("Could not confirm delivery of the sequenced input frame.") from error
    next_sequence = acknowledgement.get("nextSequence")
    if type(next_sequence) is not int or next_sequence != sequence + 1:
        raise Unavailable("The helper did not acknowledge the input sequence.")


class PathRequest:
    def __init__(self, client, operation, path):
        self.client = client
        self.operation = operation
        self.path = path
        self.kind = {"read-fixture": "read", "app-management-fixture": "app fixture update"}.get(operation, operation)
        self.request = None
        self._submission = None
        self._interrupted = threading.Event()
        self._cancel_signal = 0
        self._handling_interrupts = False

    def submit(self):
        submission = RequestSubmission(self._interrupted)
        self._submission = submission
        body = dict(operation=self.operation, path=self.path, submissionID=submission.id)
        request = submit_with_receipt(self.client, "/v1/requests", body, kind=self.kind, before_transmit=submission.begin)
        self.request = request
        self._submission = None
        return request

    def _interrupt(self, signum, _frame):
        if self._handling_interrupts and not self._cancel_signal:
            self._cancel_signal = signum
            self._interrupted.set()
            raise PathRequestInterrupted()

    def _cancel_interrupted_request(self):
        submission = self._submission
        if self.request is None and submission is not None and submission.started():
            print(f"{self.kind.capitalize()} interrupted. Looking up submission {submission.id}", file=sys.stderr)
            try:
                self.request = recover_submission(self.client, submission.id)
            except APIError as error:
                raise Unavailable(f"Could not confirm cancellation of {self.kind} submission {submission.id}. {error}") from error
        if self.request is not None and cancel_request(self.client, self.request["id"]) is None:
            raise Unavailable(f"Could not confirm cancellation of request {self.request['id']}.")
        return 128 + self._cancel_signal

    def finish(self):
        self._handling_interrupts = False
        return 0

    def run(self, consume):
        previous = {}
        self._handling_interrupts = True
        try:
            for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                previous[number] = signal.getsignal(number)
                signal.signal(number, self._interrupt)
            return consume(self)
        except (PathRequestInterrupted, SubmissionInterrupted):
            return self._cancel_interrupted_request()
        except BaseException:
            self._handling_interrupts = False
            if self.request is not None:
                try:
                    cancel_request(self.client, self.request["id"])
                except Exception:
                    pass
            raise
        finally:
            self._handling_interrupts = False
            for number, handler in previous.items():
                signal.signal(number, handler)


def read_fixture(client, path):
    def read(pending):
        last_state = None
        while True:
            # Check availability before sending a new read request.
            request = pending.request
            route = "/v1/status" if request is None else "/v1/requests/" + request["id"]
            try:
                value = read_reply(client, route)
            except APIError as error:
                if connection_interrupted(error):
                    if last_state != "disconnected":
                        print("Helper disconnected. Waiting for the same read operation to reconnect.", file=sys.stderr)
                    last_state = "disconnected"
                elif request is not None and error.status == 409 and str(error) == "Unknown route or request":
                    pending.request = None
                    print("The previous request is no longer available. The same read needs fresh owner approval.", file=sys.stderr)
                else:
                    raise
            else:
                if request is None:
                    request = pending.submit()
                    print("Waiting for owner approval of request " + request["id"], file=sys.stderr)
                    continue
                state = value["state"]
                if state == "succeeded":
                    sys.stdout.buffer.write(base64.b64decode(value["result"]["data"]))
                    sys.stdout.buffer.flush()
                    return pending.finish()
                if state not in ("pending", "blocked"):
                    raise APIError("Read did not succeed: " + state)
                if state == "blocked" and last_state != state:
                    print("The real read is blocked. Repair macOS access and retry in the controller.", file=sys.stderr)
                last_state = state
            time.sleep(.2)

    return PathRequest(client, "read-fixture", path).run(read)


def report_path_request(client, operation, path, *, wait=False):
    def report(pending):
        request = pending.submit()
        dump(wait_request(client, request) if wait else request)
        sys.stdout.flush()
        return pending.finish()

    return PathRequest(client, operation, path).run(report)


def probe(client, path, *, fixture_read, wait):
    operation = "read-fixture" if fixture_read else "probe"
    return report_path_request(client, operation, path, wait=wait)


def dump(value):
    print(json.dumps(value, indent=2, sort_keys=True))


def wait_request(client, request, *, poll=None):
    request_id = request["id"]
    print("Waiting for owner approval of request " + request_id, file=sys.stderr)
    deadline = time.monotonic() + 610
    if poll is None:
        poll = partial(read_existing_request, client)
    while True:
        value = poll("/v1/requests/" + request_id, deadline=deadline)
        state = value["state"]
        if state != "pending":
            return value
        if time.monotonic() > deadline:
            raise APIError("Approval expired")
        time.sleep(.15)


def acknowledge_output(client, route, cursor):
    path = route + "/events?after=" + str(cursor)
    deadline = time.monotonic() + OUTPUT_ACK_TIMEOUT
    for _ in range(2):
        try:
            read_reply(client, path, timeout=OUTPUT_ACK_TIMEOUT / 2, deadline=deadline)
        except APIError as error:
            if reply_unavailable(error):
                continue
        except Exception:
            # The command result survives errors reading this optional reply.
            return
        return


def cancel_request(client, request_id):
    """Return a terminal view, an empty acknowledgement, or None if unconfirmed."""
    route = "/v1/requests/" + request_id
    post = partial(client.call, "POST", route + "/cancel", {})
    for _ in range(2):
        try:
            if bounded_http_request(post, timeout=RECONNECT_WINDOW / 2).get("ok") is not True:
                raise InvalidResponse("The helper did not acknowledge cancellation.")
        except APIError as error:
            if not reply_unavailable(error):
                return None
        else:
            return {}
    try:
        observed = read_reply(client, route)
    except APIError:
        return None
    if observed.get("id") == request_id and observed.get("state") in ("cancelled", "succeeded", "failed"):
        return observed
    return None


class CancellationAttempt:
    def __init__(self):
        self.finished = threading.Event()
        self.result = None

    def wait(self):
        self.finished.wait()
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result


class LaunchCancellation:
    def __init__(self, client, request_id):
        self.attempt = None
        self._queued = queue.SimpleQueue()
        send = partial(cancel_request, client, request_id)
        threading.Thread(target=partial(self._dispatch, send), name="mpctl-cancellation", daemon=True).start()

    def request(self):
        attempt = self.attempt
        if attempt is None or (attempt.finished.is_set() and attempt.result is None):
            attempt = CancellationAttempt()
            self.attempt = attempt
            self._queued.put(attempt)
        return attempt

    def _dispatch(self, send):
        confirmed = None
        while True:
            attempt = self._queued.get()
            if attempt is None:
                return
            try:
                if confirmed is None:
                    confirmed = send()
                attempt.result = confirmed
            except BaseException as error:
                attempt.result = error
            finally:
                attempt.finished.set()

    def close(self):
        self._queued.put(None)


class TerminalResize:
    def __init__(self, client, route):
        self._updates = queue.SimpleQueue()
        self._pending = False
        self._closed = False
        threading.Thread(target=partial(self._send_updates, client, route + "/resize"),
                         name="mpctl-resize", daemon=True).start()

    def request(self, _signum, _frame):
        if not self._pending:
            self._pending = True
            self._updates.put(True)

    def _send_updates(self, client, path):
        confirmed_size = None
        while self._updates.get() and not self._closed:
            # Read the current size after clearing the pending update so a newer signal can queue one more.
            self._pending = False
            size = shutil.get_terminal_size((80, 24))
            if size == confirmed_size:
                continue
            # The helper may apply a different size even if its reply is lost.
            confirmed_size = None
            post = partial(client.call, "POST", path, dict(rows=size.lines, cols=size.columns))
            try:
                if bounded_http_request(post, timeout=RESIZE_REPLY_TIMEOUT).get("ok") is True:
                    confirmed_size = size
            except Exception:
                pass

    def close(self):
        self._closed = True
        self._updates.put(False)


def run(client, options):
    command = options.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        raise APIError("Supply a command after --")
    executable = shutil.which(command[0]) if not os.path.isabs(command[0]) else command[0]
    if not executable:
        raise APIError("Executable not found")
    terminal = options.tty or (not options.no_tty and sys.stdin.isatty() and sys.stdout.isatty())
    size = shutil.get_terminal_size((80, 24))
    interrupted = threading.Event()
    submission = RequestSubmission(interrupted)
    extra = dict(argv0=command[0], rows=size.lines, cols=size.columns, submissionID=submission.id,
                 context=dict(launcherPID=os.getpid(), launcherPPID=os.getppid()))
    if options.failure_json:
        extra["failure"] = json.loads(pathlib.Path(options.failure_json).read_text())
    launch_args = (os.path.abspath(executable), command[1:], os.path.abspath(options.cwd), dict(os.environ), terminal)

    route = None
    submitting = False
    cancellation = None
    handled_cancellation = None
    cancellation_view = None
    poll_outcome = None
    poll_wakeup = object()
    early_cancel_failed = False
    cancel_signal = 0
    previous = {}
    saved_terminal = None
    terminal_resize = None
    input_stop = threading.Event()
    input_interrupted = threading.Event()

    def submit_launch(**request_options):
        return client.submit(*launch_args, before_transmit=submission.begin, **request_options, **extra)

    def observe_cancellation(attempt):
        nonlocal handled_cancellation, cancellation_view
        handled_cancellation = attempt
        observed = attempt.wait()
        cancellation_view = observed or None
        return observed is not None

    def cancellation_pending():
        return cancellation.attempt is not handled_cancellation

    def process_cancellation():
        if cancellation_pending() and not observe_cancellation(cancellation.attempt):
            print(f"Could not confirm cancellation of request {request['id']}.", file=sys.stderr)

    def await_poll(outcome, *, timeout):
        nonlocal poll_outcome
        poll_outcome = outcome
        try:
            if not cancellation_pending():
                reply = outcome.get(timeout=timeout)
                if reply is not poll_wakeup and not cancellation_pending():
                    return reply
            raise PollInterrupted()
        finally:
            poll_outcome = None

    def poll_session(path, *, deadline=None):
        while True:
            process_cancellation()
            if path == route and cancellation_view is not None:
                return cancellation_view
            try:
                return read_existing_request(client, path, interrupted=interrupted, deadline=deadline, await_reply=await_poll)
            except PollInterrupted:
                continue
            except APIError:
                if not cancellation_pending():
                    raise

    def cancel(signum, _frame):
        nonlocal cancel_signal
        first_signal = cancel_signal == 0
        if first_signal:
            cancel_signal = signum
            interrupted.set()
        if cancellation is not None:
            # Queue cancellation even if the main thread is blocked writing output.
            cancellation.request()
            if poll_outcome is not None and cancellation_pending():
                poll_outcome.put(poll_wakeup)
        elif submitting and first_signal:
            raise SubmissionInterrupted()

    def feed():
        sequence = 0 if value.get("sequencedInput") is True else None
        try:
            while not input_stop.is_set() and not interrupted.is_set():
                data = os.read(sys.stdin.fileno(), 32768)
                if input_stop.is_set() or interrupted.is_set():
                    return
                send_input(client, route + "/input", data, sequence, interrupted)
                if sequence is not None:
                    sequence += 1
                if not data:
                    break
        except APIError as error:
            if connection_interrupted(error):
                input_interrupted.set()
        except OSError:
            pass

    try:
        for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            previous[number] = signal.signal(number, cancel)
        request = None
        try:
            try:
                submitting = True
                if interrupted.is_set():
                    return 128 + cancel_signal
                candidate = bounded_http_request(submit_launch)
                if not has_request_id(candidate):
                    raise InvalidResponse("The helper did not return a request ID.")
                request = candidate
            finally:
                submitting = False
        except SubmissionInterrupted:
            # The signal can interrupt the inner cleanup before it clears this flag.
            submitting = False
            if not submission.started():
                return 128 + cancel_signal
        except APIError as error:
            if not reply_unavailable(error):
                raise
        if request is None:
            reason = "Launch interrupted." if interrupted.is_set() else "Launch reply unavailable."
            print(f"{reason} Looking up submission {submission.id}", file=sys.stderr)
            try:
                request = recover_submission(client, submission.id)
            except APIError as lookup_error:
                action = "cancellation of" if interrupted.is_set() else "launch"
                raise Unavailable(f"Could not confirm {action} submission {submission.id}: {lookup_error}") from lookup_error
        route = "/v1/requests/" + request["id"]
        cancellation = LaunchCancellation(client, request["id"])
        if interrupted.is_set():
            attempt = cancellation.attempt or cancellation.request()
            if not observe_cancellation(attempt):
                early_cancel_failed = True
                raise Unavailable(f"Could not confirm cancellation of request {request['id']}.")
        value = wait_request(client, request, poll=poll_session)
        running = value["state"] == "running"
        if not running and value.get("pid") is None:
            if interrupted.is_set() and value["state"] == "cancelled":
                return 128 + cancel_signal
            raise APIError("Launch did not start: " + value["state"])
        if running:
            if terminal and sys.stdin.isatty():
                saved_terminal = termios.tcgetattr(sys.stdin.fileno())
                tty.setraw(sys.stdin.fileno())
            if terminal:
                terminal_resize = TerminalResize(client, route)
                previous[signal.SIGWINCH] = signal.signal(signal.SIGWINCH, terminal_resize.request)
            threading.Thread(target=feed, daemon=True).start()
        cursor = 0
        while True:
            # A poll already in flight when input fails can still report the tool as running.
            confirm_input_failure = input_interrupted.is_set()
            result = poll_session(route + "/events?after=" + str(cursor))
            for event in result["events"]:
                output = sys.stderr.buffer if event["stream"] == "stderr" else sys.stdout.buffer
                output.write(base64.b64decode(event["data"])); output.flush()
            cursor = result["next"]
            if result.get("complete"):
                if result["events"]:
                    acknowledge_output(client, route, cursor)
                if result.get("problem"):
                    print(result["problem"], file=sys.stderr)
                    return 74
                return result["exitCode"]
            if confirm_input_failure and "exitCode" not in result and not interrupted.is_set():
                raise APIError("Could not confirm delivery of input to the running tool.")
            time.sleep(.03)
    except BaseException:
        if not early_cancel_failed:
            if cancellation is not None:
                cancellation.request().wait()
            elif route is not None:
                cancel_request(client, request["id"])
        raise
    finally:
        input_stop.set()
        try:
            if saved_terminal:
                termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, saved_terminal)
        finally:
            for number, handler in previous.items():
                signal.signal(number, handler)
            if cancellation is not None:
                cancellation.close()
            if terminal_resize is not None:
                terminal_resize.close()


def main():
    parser = argparse.ArgumentParser(description="Integrate a native session launcher with Mac Permissions")
    parser.add_argument("--endpoint", default=os.environ.get("MAC_PERMISSIONS_ENDPOINT", "http://127.0.0.1:43187"))
    parser.add_argument("--token-file", default=os.environ.get("MAC_PERMISSIONS_TOKEN_FILE"))
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("status")
    sub.add_parser("requests")
    launch = sub.add_parser("run")
    launch.add_argument("--cwd", default=os.getcwd())
    launch.add_argument("--tty", action="store_true")
    launch.add_argument("--no-tty", action="store_true")
    launch.add_argument("--failure-json")
    launch.add_argument("command", nargs=argparse.REMAINDER)
    for action in ("approve", "deny", "retry", "cancel", "get"):
        command = sub.add_parser(action)
        command.add_argument("id")
    check = sub.add_parser("probe")
    check.add_argument("path")
    check.add_argument("--fixture-read", action="store_true")
    check.add_argument("--wait", action="store_true")
    read = sub.add_parser("read-fixture")
    read.add_argument("path")
    app_update = sub.add_parser("app-fixture-update")
    app_update.add_argument("path")
    diagnostic = sub.add_parser("diagnose")
    diagnostic.add_argument("path")
    diagnostic.add_argument("--pid", type=int, default=os.getpid())
    report = sub.add_parser("report")
    report.add_argument("--pid", type=int, required=True)
    report.add_argument("--path", required=True)
    report.add_argument("--errno", type=int, required=True)
    report.add_argument("--operation", default="unknown")
    options = parser.parse_args()
    owner = options.action in ("requests", "approve", "deny", "retry")
    client = Client(options.endpoint, options.token_file or default_token("owner" if owner else "launcher"))
    if options.action == "run":
        return run(client, options)
    if options.action == "report":
        body = dict(pid=options.pid, path=os.path.abspath(options.path), errno=options.errno,
                    operation=options.operation, submissionID=str(uuid.uuid4()))
        dump(submit_with_receipt(client, "/v1/reports", body, kind="report", expected_state="reported"))
        return 0
    if options.action == "app-fixture-update":
        return report_path_request(client, "app-management-fixture", os.path.abspath(options.path))
    if options.action == "read-fixture":
        return read_fixture(client, os.path.abspath(options.path))
    if options.action == "requests":
        dump(client.requests())
    elif options.action == "status":
        dump(client.call("GET", "/v1/status"))
    elif options.action in ("probe", "diagnose"):
        if options.action == "diagnose":
            try:
                fd = os.open(options.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                os.close(fd); error = 0
            except OSError as failure:
                error = failure.errno
            dump(dict(context="CLI process; supplied PID does not change where the probe runs", pid=os.getpid(), reportedPID=options.pid,
                path=options.path, operation="open-readonly-no-content", errno=error, cause="uncertain", helper=client.call("GET", "/v1/status")))
        else:
            return probe(client, os.path.abspath(options.path), fixture_read=options.fixture_read, wait=options.wait)
    elif options.action == "get":
        dump(client.call("GET", "/v1/requests/" + options.id))
    else:
        dump(perform_request_action(client, options.id, options.action))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (APIError, OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(69)
