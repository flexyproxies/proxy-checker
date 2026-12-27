"""Tiny HTTP and SOCKS5 proxy with a login, for tests on this computer only."""
import base64
import select
import socket
import socketserver
import struct
import threading

USER, PASSWORD = "user-country-de", "p:ss@word"


def _pipe(a, b):
    while True:
        ready, _, _ = select.select([a, b], [], [], 20)
        if not ready:
            return
        for source in ready:
            data = source.recv(65536)
            if not data:
                return
            (b if source is a else a).sendall(data)


class Handler(socketserver.StreamRequestHandler):
    rbufsize = 0

    def handle(self):
        try:
            first = self.connection.recv(1, socket.MSG_PEEK)
            self.socks() if first == b"\x05" else self.http()
        except OSError:
            pass

    def http(self):
        method, target, _ = self.rfile.readline().decode().split()
        headers = {}
        while (line := self.rfile.readline().strip()):
            key, _, value = line.decode().partition(":")
            headers[key.lower()] = value.strip()
        wanted = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
        if headers.get("proxy-authorization") != wanted:
            self.wfile.write(b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                             b'Proxy-Authenticate: Basic realm="test"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            return
        if method != "CONNECT":
            self.wfile.write(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        host, port = target.rsplit(":", 1)
        with socket.create_connection((host, int(port)), 10) as remote:
            self.wfile.write(b"HTTP/1.1 200 OK\r\n\r\n")
            _pipe(self.connection, remote)

    def socks(self):
        methods = self.rfile.read(self.rfile.read(2)[1])
        if 2 not in methods:
            self.wfile.write(b"\x05\xff")
            return
        self.wfile.write(b"\x05\x02")
        self.rfile.read(1)
        user = self.rfile.read(self.rfile.read(1)[0]).decode()
        password = self.rfile.read(self.rfile.read(1)[0]).decode()
        good = (user, password) == (USER, PASSWORD)
        self.wfile.write(b"\x01" + (b"\x00" if good else b"\x01"))
        if not good:
            return
        kind = self.rfile.read(4)[3]
        host = socket.inet_ntoa(self.rfile.read(4)) if kind == 1 else self.rfile.read(self.rfile.read(1)[0]).decode()
        port = struct.unpack(">H", self.rfile.read(2))[0]
        with socket.create_connection((host, port), 10) as remote:
            self.wfile.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            _pipe(self.connection, remote)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def start(port=0):
    server = Server(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
