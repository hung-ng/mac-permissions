"""Small client for session services. The helper owns execution and consent evidence."""
import json
import http.client
import ipaddress
import os
import pathlib
import socket
import stat
import threading
import urllib.error
import urllib.parse
import urllib.request
from functools import partial


class APIError(RuntimeError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class Unavailable(APIError):
    pass


class InvalidResponse(APIError):
    pass


class RequestAbort:
    def __init__(self):
        self._lock = threading.Lock()
        self._socket = None
        self._aborted = False

    def attach(self, connected_socket):
        with self._lock:
            if self._aborted:
                raise Unavailable("The helper request was interrupted.")
            # urllib and TLS can take ownership of the original socket.
            self._socket = socket.socket(fileno=os.dup(connected_socket.fileno()))

    def abort(self):
        with self._lock:
            self._aborted = True
            connection, self._socket = self._socket, None
        if connection is not None:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            finally:
                connection.close()

    def release(self):
        with self._lock:
            connection, self._socket = self._socket, None
        if connection is not None:
            connection.close()


def interruptible_connection(factory, abort, before_transmit, host, **options):
    connection = factory(host, **options)
    if abort is not None:
        create_socket = connection._create_connection

        def connect(*args, **kwargs):
            connected_socket = create_socket(*args, **kwargs)
            try:
                abort.attach(connected_socket)
            except BaseException:
                connected_socket.close()
                raise
            return connected_socket

        # Attach to TCP before TLS wraps the socket.
        connection._create_connection = connect
    if before_transmit is not None:
        send_data = connection.send

        def send(data):
            nonlocal before_transmit
            if before_transmit is not None:
                if connection.sock is None:
                    connection.connect()
                # Connection setup, including the TLS handshake, cannot submit a request.
                before_transmit()
                before_transmit = None
            return send_data(data)

        connection.send = send
    return connection


class InterruptibleHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, request):
        abort = getattr(request, "abort", None)
        before_transmit = getattr(request, "before_transmit", None)
        if abort is None and before_transmit is None:
            return super().http_open(request)
        return self.do_open(partial(interruptible_connection, http.client.HTTPConnection, abort, before_transmit), request)


class InterruptibleHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, request):
        abort = getattr(request, "abort", None)
        before_transmit = getattr(request, "before_transmit", None)
        if abort is None and before_transmit is None:
            return super().https_open(request)
        return self.do_open(partial(interruptible_connection, http.client.HTTPSConnection, abort, before_transmit),
                            request, context=self._context)


def has_invalid_url_text(value, delimiters):
    return any(char in delimiters or char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value)


def credential(path):
    fd = os.open(os.path.expanduser(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise APIError("Credential must be a regular file owned by you, mode 0600")
        value = os.read(fd, 256).decode().strip()
        if len(value) != 64 or any(c not in "0123456789abcdefABCDEF" for c in value):
            raise APIError("Invalid credential")
        return value
    finally:
        os.close(fd)


class Client:
    def __init__(self, endpoint, token_file):
        origin_error = "Endpoint must be an HTTP or HTTPS origin without credentials, a path, query, or fragment"
        if has_invalid_url_text(endpoint, "?#\\"):
            raise APIError(origin_error)
        try:
            parsed = urllib.parse.urlsplit(endpoint)
            port = parsed.port
            host = urllib.parse.unquote(parsed.hostname or "", errors="strict")
            if "[" in parsed.netloc:
                ipaddress.IPv6Address(host)
            else:
                host = host.encode("idna").decode("ascii")
        except ValueError as error:
            raise APIError(origin_error) from error
        authority = parsed.netloc
        if has_invalid_url_text(host, "/?#\\@[]"):
            raise APIError(origin_error)
        if "[" in authority:
            suffix = authority.partition("]")[2]
            if not authority.startswith("[") or (suffix and not suffix.startswith(":")):
                raise APIError(origin_error)
        elif ":" in host or "%" in host:
            raise APIError(origin_error)
        if (parsed.scheme not in ("http", "https") or not host or port == 0
                or parsed.username is not None or parsed.path not in ("", "/") or authority.endswith(":")):
            raise APIError(origin_error)
        if parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost"):
            raise APIError("Plain HTTP is limited to loopback. Forward through an authenticated transport or use HTTPS")
        self.endpoint = parsed.geturl().rstrip("/")
        self.token = credential(token_file)
        # No environment proxy can intercept bearer credentials or local helper traffic.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                                  InterruptibleHTTPHandler(), InterruptibleHTTPSHandler())

    def call(self, method, path, body=None, *, timeout=10, before_send=None, before_transmit=None, abort=None):
        if not path.startswith("/v1/"):
            raise APIError("Only version 1 API paths are supported")
        data = None if body is None else json.dumps(body, separators=(",", ":")).encode()
        request = urllib.request.Request(self.endpoint + path, data=data, method=method, headers={
            "Authorization": "Bearer " + self.token, "Content-Type": "application/json"})
        request.abort = abort
        request.before_transmit = before_transmit
        if before_send is not None:
            before_send()
        try:
            with self.opener.open(request, timeout=timeout) as response:
                try:
                    value = json.load(response)
                except ValueError as error:
                    raise InvalidResponse("Helper returned an invalid JSON response") from error
                if not isinstance(value, dict):
                    raise InvalidResponse("Helper returned an invalid JSON response")
                return value
        except urllib.error.HTTPError as error:
            message = str(error)
            try:
                with error:
                    value = json.load(error)
                if isinstance(value, dict) and isinstance(value.get("error"), str):
                    message = value["error"]
            except (ValueError, OSError, http.client.HTTPException):
                pass
            raise APIError(message, error.code) from error
        except urllib.error.URLError as error:
            raise Unavailable(str(error.reason)) from error
        except (OSError, http.client.HTTPException) as error:
            raise Unavailable(str(error)) from error
        finally:
            if abort is not None:
                abort.release()

    def requests(self):
        history = []
        seen = set()
        cursor = None
        restarted = False
        while True:
            query = {"limit": 50}
            if cursor is not None:
                query["before"] = cursor
            page = self.call("GET", "/v1/requests?" + urllib.parse.urlencode(query))
            requests = page.get("requests")
            if not isinstance(requests, list):
                raise InvalidResponse("Helper returned an invalid request list")
            if {"requestCount", "before", "nextBefore"}.isdisjoint(page):
                # Older helpers ignore pagination and return the complete list.
                return page

            count = page.get("requestCount")
            if type(count) is not int or count < len(requests):
                raise InvalidResponse("Helper returned an invalid request count")
            before = page.get("before")
            if before != cursor:
                if before is not None:
                    raise InvalidResponse("Helper returned an unexpected request history cursor")
                if restarted:
                    raise InvalidResponse("Request history changed twice while reading it. Try again")
                # A missing cursor means the helper sent its first page again.
                restarted = True
                history.clear()
                seen.clear()

            for request in requests:
                request_id = request.get("id") if isinstance(request, dict) else None
                if not isinstance(request_id, str) or not request_id or request_id in seen:
                    raise InvalidResponse("Helper returned an invalid or repeated request ID")
                seen.add(request_id)
            history.extend(requests)

            cursor = page.get("nextBefore")
            if cursor is None:
                return {"requests": history}
            if not requests or cursor != requests[-1]["id"]:
                raise InvalidResponse("Helper returned an invalid next request history cursor")

    def submit(self, executable, args, cwd, env, tty=False, *, timeout=10, before_send=None, before_transmit=None,
               abort=None, **extra):
        return self.call("POST", "/v1/requests", dict(operation="launch", executable=executable,
            args=args, cwd=cwd, env=env, tty=tty, **extra), timeout=timeout, before_send=before_send,
            before_transmit=before_transmit, abort=abort)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise APIError("Helper redirects are refused to protect credentials")


def default_token(role):
    return str(pathlib.Path.home() / "Library/Application Support/MacPermissions" / (role + ".token"))
