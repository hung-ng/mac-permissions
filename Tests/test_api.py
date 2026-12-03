import io
import pathlib
import sys
import unittest
import urllib.error
from unittest import mock


sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "client"))
from api import APIError, Client


class ClientInput(unittest.TestCase):
    def test_only_accepts_an_origin_before_reading_the_token(self):
        invalid = (
            "https://localhost/?tab=recent",
            "https://localhost/#section",
            "https://localhost?",
            "https://@localhost",
            "http://localhost:broken",
            "https://localhost:",
            "https://bad host",
            "https://bad\x7fhost",
            "https://[::1]suffix",
            "https://prefix[::1]",
            "https://[not-an-ip]",
            "https://[127.0.0.1]",
            "http://[localhost]",
            "https://bad%20host",
            "https://host%0d%0a",
            "https://host%2fpath",
            "https://user%40host",
            "https://host%3a43187",
            "https://host%FF",
            "https://host%EF%BC%8Fpath",
            "https://user%EF%BC%A0host",
            "https://host%EF%BC%9A443",
        )
        with mock.patch("api.credential", return_value="a" * 64) as credential:
            for endpoint in invalid:
                with self.subTest(endpoint=endpoint), self.assertRaisesRegex(APIError, "HTTP or HTTPS origin"):
                    Client(endpoint, "unused")
            credential.assert_not_called()

    def test_normalizes_a_trailing_slash(self):
        with mock.patch("api.credential", return_value="a" * 64):
            client = Client("http://127.0.0.1:43187/", "unused")
        self.assertEqual("http://127.0.0.1:43187", client.endpoint)

    def test_accepts_a_bracketed_ipv6_https_origin(self):
        with mock.patch("api.credential", return_value="a" * 64):
            for endpoint in ("https://[::1]", "https://[::1]:43187", "https://[fe80::1%25en0]"):
                with self.subTest(endpoint=endpoint):
                    self.assertEqual(endpoint, Client(endpoint, "unused").endpoint)

    def test_accepts_an_internationalized_https_origin(self):
        with mock.patch("api.credential", return_value="a" * 64):
            for endpoint in ("https://bücher.example", "https://b%C3%BCcher.example"):
                with self.subTest(endpoint=endpoint):
                    self.assertEqual(endpoint, Client(endpoint, "unused").endpoint)


class ClientResponse(unittest.TestCase):
    def setUp(self):
        with mock.patch("api.credential", return_value="a" * 64):
            self.client = Client("http://127.0.0.1:43187", "unused")

    def test_uses_api_error_for_malformed_success_body(self):
        for body in (b"[]", b"not JSON"):
            with self.subTest(body=body):
                with mock.patch.object(self.client.opener, "open", return_value=io.BytesIO(body)):
                    with self.assertRaisesRegex(APIError, "invalid JSON response"):
                        self.client.call("GET", "/v1/status")

    def test_keeps_http_status_for_non_object_error_body(self):
        error = urllib.error.HTTPError(self.client.endpoint + "/v1/status", 409, "Rejected", {}, io.BytesIO(b"[]"))
        with mock.patch.object(self.client.opener, "open", side_effect=error):
            with self.assertRaisesRegex(APIError, "HTTP Error 409") as failure:
                self.client.call("GET", "/v1/status")
        self.assertEqual(409, failure.exception.status)
