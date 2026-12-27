import contextlib
import io
import json
import os
import socket
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

import local_proxy  # noqa: E402
import proxy_checker as pc  # noqa: E402


class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"ip": "203.0.113.7", "country": "DE", "city": "Köln"}).encode()
        self.send_response(503 if self.path == "/down" else 200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class ParseTest(unittest.TestCase):
    def test_formats(self):
        cases = {
            "1.2.3.4:80": pc.Proxy("1.2.3.4", 80),
            "h.example:7777:user:pa:ss": pc.Proxy("h.example", 7777, "user", "pa:ss"),
            "h.example:7777:user:p@ss:1": pc.Proxy("h.example", 7777, "user", "p@ss:1"),
            "user:pa:ss@h.example:80": pc.Proxy("h.example", 80, "user", "pa:ss"),
            "user:p@ss@h.example:1080": pc.Proxy("h.example", 1080, "user", "p@ss"),
            "socks5h://u:p%40ss@h.example:1080/": pc.Proxy("h.example", 1080, "u", "p@ss", "socks5"),
            " http://h.example:8080 ": pc.Proxy("h.example", 8080, scheme="http"),
        }
        for line, expected in cases.items():
            with self.subTest(line):
                self.assertEqual(pc.parse_proxy(line), expected)

    def test_invalid(self):
        for line in ("host", "host:abc", "host:0", "host:70000", "a:1:b", "ftp://h:21", ":80", "u:p@h"):
            with self.subTest(line), self.assertRaises(ValueError):
                pc.parse_proxy(line)


class CheckTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proxy = local_proxy.start()
        cls.page = ThreadingHTTPServer(("127.0.0.1", 0), Page)
        threading.Thread(target=cls.page.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.page.server_port}/"

    @classmethod
    def tearDownClass(cls):
        for server in (cls.proxy, cls.page):
            server.shutdown()
            server.server_close()

    def check(self, scheme="", password=local_proxy.PASSWORD, path="", user=local_proxy.USER):
        port = self.proxy.server_address[1]
        return pc.check(pc.Proxy("127.0.0.1", port, user, password, scheme), self.url + path, 5)

    def test_working(self):
        for scheme in ("http", "socks5"):
            with self.subTest(scheme):
                r = self.check(scheme)
                self.assertEqual((r.ok, r.protocol, r.ip, r.city, r.error), (True, scheme, "203.0.113.7", "Köln", ""))

    def test_automatic(self):
        self.assertEqual(self.check().protocol, "http")

    def test_wrong_password(self):
        for scheme in ("http", "socks5", ""):
            with self.subTest(scheme):
                self.assertEqual(self.check(scheme, "nope").error, "wrong username or password")

    def test_socks_without_login(self):
        self.assertIn("needs a username", self.check("socks5", "", user="").error)

    def test_page_down(self):
        self.assertEqual(self.check("http", path="down").error, "test page answered 503")

    def test_silent_server_times_out(self):
        with socket.create_server(("127.0.0.1", 0)) as server:
            r = pc.check(pc.Proxy("127.0.0.1", server.getsockname()[1], scheme="http"), self.url, 0.3)
        self.assertEqual((r.ok, r.error), (False, "timeout"))

    def test_command_line_hides_logins(self):
        port = self.proxy.server_address[1]
        good = f"127.0.0.1:{port}:{local_proxy.USER}:{local_proxy.PASSWORD}"
        for output in ("table", "json", "csv"):
            out = io.StringIO()
            with self.subTest(output), contextlib.redirect_stdout(out):
                code = pc.main([good, "bad:line:secret123", "--url", self.url, "-o", output])
            self.assertEqual(code, 1)
            self.assertIn("203.0.113.7", out.getvalue())
            for secret in (local_proxy.USER, local_proxy.PASSWORD, "secret123"):
                self.assertNotIn(secret, out.getvalue())


if __name__ == "__main__":
    unittest.main()
