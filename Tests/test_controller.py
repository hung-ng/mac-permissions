import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]


class ControllerBoundary(unittest.TestCase):
    def test_private_browser_session_and_csrf(self):
        with tempfile.TemporaryDirectory() as tmp:
            token=pathlib.Path(tmp)/"owner.token"; token.write_text("a"*64); token.chmod(0o600)
            process=subprocess.Popen([sys.executable,str(ROOT/'client/controller.py'),'--token-file',str(token),'--port','0'],stdout=subprocess.PIPE,text=True)
            try:
                url=process.stdout.readline().strip().split('Controller: ')[1]
                origin,key=url.split('/#')
                page=urllib.request.urlopen(origin+'/').read().decode()
                self.assertNotIn(key,page)
                self.assertNotIn('a'*64,page)
                auth = {"Authorization": "Bearer " + key}
                request_path = "/api/requests/00000000-0000-4000-8000-000000000000"
                rejected_headers = [({}, 401), ({**auth, "Origin": "https://attacker.invalid"}, 403),
                                    ({**auth, "Host": "attacker.invalid"}, 403)]
                for path in ("/api/status", request_path):
                    for headers, code in rejected_headers:
                        with self.subTest(path=path, code=code):
                            request = urllib.request.Request(origin + path, headers=headers)
                            with self.assertRaises(urllib.error.HTTPError) as error:
                                urllib.request.urlopen(request, timeout=5)
                            self.assertEqual(code, error.exception.code)
                request = urllib.request.Request(origin + "/api/requests/" + "0" * 36, headers=auth)
                with self.assertRaises(urllib.error.HTTPError) as error:
                    urllib.request.urlopen(request, timeout=5)
                self.assertEqual(409, error.exception.code)
                self.assertEqual({"error": "Invalid request"}, json.load(error.exception))
                for value in ([], None, "action"):
                    with self.subTest(invalid_body=value):
                        request = urllib.request.Request(origin + "/api/action", data=json.dumps(value).encode(),
                                                         headers=auth)
                        with self.assertRaises(urllib.error.HTTPError) as error:
                            urllib.request.urlopen(request, timeout=5)
                        self.assertEqual(409, error.exception.code)
                        self.assertEqual({"error": "Action body must be a JSON object"}, json.load(error.exception))
            finally:
                process.terminate(); process.wait(5); process.stdout.close()


if __name__=='__main__':
    unittest.main(verbosity=2)
